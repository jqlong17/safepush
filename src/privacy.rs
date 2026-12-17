use crate::config::{
    is_allowed_demo_or_loopback_ip, is_known_consumer_email, is_safe_placeholder_email, Profile,
};
use crate::rules::{has_inline_ignore, redact_secret, Severity};

#[derive(Debug, Clone)]
pub struct PrivacyMatch {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub redacted: String,
    pub hint: String,
}

fn is_path_boundary_after(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(c) => {
            c == '/'
                || c == '\\'
                || c.is_whitespace()
                || matches!(c, '"' | '\'' | '`' | ',' | ';' | ':' | ')' | ']' | '}' | '>')
        }
    }
}

fn is_path_boundary_before(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(c) => {
            c.is_whitespace()
                || matches!(c, '"' | '\'' | '`' | '=' | ':' | '(' | '[' | '{' | '<' | ',')
        }
    }
}

fn is_ip_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == ':'
}

fn is_domain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-'
}

fn is_allowed_demo_domain(domain: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    d == "example.com"
        || d.ends_with(".example.com")
        || d == "example.org"
        || d.ends_with(".example.org")
        || d == "example.net"
        || d.ends_with(".example.net")
        || d == "localhost"
        || d == "users.noreply.github.com"
}

fn find_substring_with_boundaries<F1, F2>(
    haystack: &str,
    needle: &str,
    case_insensitive: bool,
    ok_before: F1,
    ok_after: F2,
) -> bool
where
    F1: Fn(Option<char>) -> bool,
    F2: Fn(Option<char>) -> bool,
{
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let (h, n) = if case_insensitive {
        (haystack.to_ascii_lowercase(), needle.to_ascii_lowercase())
    } else {
        (haystack.to_string(), needle.to_string())
    };
    let mut start = 0;
    while let Some(rel) = h[start..].find(&n) {
        let idx = start + rel;
        let end = idx + n.len();
        let before = h[..idx].chars().next_back();
        let after = h[end..].chars().next();
        if ok_before(before) && ok_after(after) {
            return true;
        }
        start = idx + n.len().max(1);
    }
    false
}

pub fn scan_line_privacy(line: &str, profile: &Profile) -> Vec<PrivacyMatch> {
    if has_inline_ignore(line) {
        return Vec::new();
    }

    let mut out = Vec::new();

    // 1. Local username home paths
    for path in &profile.home_paths {
        if path.len() < 4 {
            continue;
        }
        let case_insensitive = path.starts_with("C:") || path.starts_with("c:");
        if find_substring_with_boundaries(
            line,
            path,
            case_insensitive,
            is_path_boundary_before,
            is_path_boundary_after,
        ) {
            out.push(PrivacyMatch {
                rule_id: "privacy.local_user_path",
                title: "Local Username Home Path Leak",
                severity: Severity::High,
                redacted: redact_path(path),
                hint: "Replace local home path with `~`, `$HOME`, or `/home/alice`.".to_string(),
            });
            break;
        }
    }

    // 2. Real LAN / VPN / Public IPs
    for ip in &profile.ips {
        if is_allowed_demo_or_loopback_ip(ip) {
            continue;
        }
        if find_substring_with_boundaries(
            line,
            ip,
            true,
            |c| c.map(|ch| !is_ip_char(ch)).unwrap_or(true),
            |c| c.map(|ch| !is_ip_char(ch)).unwrap_or(true),
        ) {
            out.push(PrivacyMatch {
                rule_id: "privacy.personal_ip",
                title: "Personal LAN / VPN / Public IP Leak",
                severity: Severity::High,
                redacted: redact_ip(ip),
                hint: "Replace real IP with RFC 5737 / demo IP (`192.168.10.x` or `203.0.113.10`)."
                    .to_string(),
            });
        }
    }

    // 3. Personal domains
    for domain in &profile.domains {
        if domain.len() < 3 || is_allowed_demo_domain(domain) {
            continue;
        }
        if find_substring_with_boundaries(
            line,
            domain,
            true,
            |c| c.map(|ch| !is_domain_char(ch)).unwrap_or(true),
            |c| c.map(|ch| !is_domain_char(ch) && ch != '.').unwrap_or(true),
        ) {
            out.push(PrivacyMatch {
                rule_id: "privacy.personal_domain",
                title: "Personal Domain Leak",
                severity: Severity::High,
                redacted: redact_domain(domain),
                hint: "Replace personal domain with `home.example.com`.".to_string(),
            });
        }
    }

    // 4. Personal emails in file content
    for email in &profile.emails {
        if is_safe_placeholder_email(email) {
            continue;
        }
        if find_substring_with_boundaries(
            line,
            email,
            true,
            |c| c.map(|ch| !ch.is_ascii_alphanumeric() && ch != '.' && ch != '_' && ch != '-').unwrap_or(true),
            |c| c.map(|ch| !ch.is_ascii_alphanumeric() && ch != '-' && ch != '.').unwrap_or(true),
        ) {
            out.push(PrivacyMatch {
                rule_id: "privacy.personal_email",
                title: "Personal Email Leak",
                severity: Severity::High,
                redacted: redact_email(email),
                hint: "Replace with `alice@home.example.com` or `<id>@users.noreply.github.com`."
                    .to_string(),
            });
        }
    }

    // 5. Custom sensitive words
    for word in &profile.words {
        if word.len() < 2 {
            continue;
        }
        if line.contains(word.as_str()) {
            out.push(PrivacyMatch {
                rule_id: "privacy.custom_word",
                title: "Custom Sensitive Keyword Leak",
                severity: Severity::High,
                redacted: redact_secret(word),
                hint: "Remove custom sensitive keyword or mark intentional line with `# safepush:ignore`."
                    .to_string(),
            });
        }
    }

    out
}

pub fn check_commit_email(email: &str, profile: &Profile) -> Option<PrivacyMatch> {
    let trimmed = email.trim();
    if is_safe_placeholder_email(trimmed) {
        return None;
    }

    let in_profile = profile
        .emails
        .iter()
        .any(|e| e.eq_ignore_ascii_case(trimmed));

    if in_profile || is_known_consumer_email(trimmed) {
        return Some(PrivacyMatch {
            rule_id: "privacy.commit_author_email",
            title: "Personal Email Exposed in Git Commit Metadata",
            severity: Severity::High,
            redacted: redact_email(trimmed),
            hint: "Switch to GitHub noreply email: `safepush init --noreply <github_user>` or `git config user.email \"<id>@users.noreply.github.com\"`, then amend/rewrite commits."
                .to_string(),
        });
    }

    None
}

fn redact_path(path: &str) -> String {
    if let Some((prefix, user)) = path.rsplit_once(['/', '\\']) {
        let sep = if path.contains('\\') { '\\' } else { '/' };
        format!("{}{}{}", prefix, sep, redact_secret(user))
    } else {
        redact_secret(path)
    }
}

fn redact_ip(ip: &str) -> String {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 {
        format!("{}.{}.***.***", parts[0], parts[1])
    } else {
        redact_secret(ip)
    }
}

fn redact_domain(domain: &str) -> String {
    if let Some((head, tld)) = domain.rsplit_once('.') {
        let masked = if head.len() <= 2 {
            "**".to_string()
        } else {
            let first: String = head.chars().take(2).collect();
            format!("{}***", first)
        };
        format!("{}.{}", masked, tld)
    } else {
        redact_secret(domain)
    }
}

pub fn redact_email(email: &str) -> String {
    if let Some((user, dom)) = email.split_once('@') {
        let u_head: String = user.chars().take(2).collect();
        format!("{}***@{}", u_head, redact_domain(dom))
    } else {
        redact_secret(email)
    }
}
