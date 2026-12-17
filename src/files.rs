use crate::config::Profile;
use crate::rules::Severity;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DangerousFileMatch {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub hint: String,
    pub suggested_key: Option<&'static str>,
}

#[derive(Debug, Default, Clone)]
pub struct IgnoreRules {
    patterns: Vec<String>,
}

impl IgnoreRules {
    pub fn load_from_dir(root: &Path) -> Self {
        let ignore_file = root.join(".safepushignore");
        let Ok(content) = fs::read_to_string(ignore_file) else {
            return Self::default();
        };
        let mut patterns = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            patterns.push(trimmed.trim_start_matches("./").to_string());
        }
        Self { patterns }
    }

    pub fn is_ignored(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        let file_name = norm.rsplit('/').next().unwrap_or(&norm);
        for pat in &self.patterns {
            let p = pat.trim_end_matches('/');
            if glob_match(p, &norm)
                || glob_match(p, file_name)
                || norm.starts_with(&format!("{}/", p))
            {
                return true;
            }
        }
        false
    }
}

pub fn normalize_rel_path(path: &str) -> String {
    path.replace('\\', "/").trim_start_matches("./").to_string()
}

pub fn check_dangerous_file(rel_path: &str, profile: &Profile) -> Option<DangerousFileMatch> {
    let norm = normalize_rel_path(rel_path);
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    let lower_name = file_name.to_ascii_lowercase();

    // 1. .env / .env.* (allow .env.example / .env.sample / .env.template / .env.dist / .env.schema)
    if lower_name == ".env" || lower_name.starts_with(".env.") {
        let allowed = matches!(
            lower_name.as_str(),
            ".env.example"
                | ".env.sample"
                | ".env.template"
                | ".env.dist"
                | ".env.schema"
                | ".env.defaults"
        ) || lower_name.ends_with(".example")
            || lower_name.ends_with(".sample")
            || lower_name.ends_with(".template");

        if !allowed {
            return Some(DangerousFileMatch {
                rule_id: "file.dotenv",
                title: "Dotenv Secret File Committed",
                severity: Severity::Critical,
                hint: "Remove `.env` from Git (`git rm --cached`), add it to `.gitignore`, and store secrets in `allkey` (`allkey set <KEY>` + `allkey run`)."
                    .to_string(),
                suggested_key: Some("APP_SECRET"),
            });
        }
    }

    // 2. Private key / certificate files
    for ext in [".pem", ".p8", ".key", ".p12", ".pfx", ".jks", ".keystore"] {
        if lower_name.ends_with(ext) {
            return Some(DangerousFileMatch {
                rule_id: "file.private_key_ext",
                title: "Private Key / Certificate File Detected",
                severity: Severity::Critical,
                hint: "Never commit private key files (`.pem`/`.p8`/`.key`). Encrypt them with `allkey set-file <NAME> --file <path>` and remove from Git."
                    .to_string(),
                suggested_key: Some("PRIVATE_KEY_FILE"),
            });
        }
    }

    // 3. SSH private keys (exact names, excluding .pub)
    if matches!(
        lower_name.as_str(),
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa"
    ) {
        return Some(DangerousFileMatch {
            rule_id: "file.ssh_private_key",
            title: "SSH Private Key File Detected",
            severity: Severity::Critical,
            hint: "Remove SSH private key from Git immediately and manage it via `allkey import ssh`."
                .to_string(),
            suggested_key: Some("SSH_PRIVATE_KEY"),
        });
    }

    // 4. Credential stores
    if matches!(
        lower_name.as_str(),
        ".git-credentials" | ".netrc" | ".npmrc" | ".pypirc"
    ) {
        return Some(DangerousFileMatch {
            rule_id: "file.credential_store",
            title: "Plaintext Credential File Detected",
            severity: Severity::Critical,
            hint: "Remove credential store from Git and manage it encrypted via `allkey`."
                .to_string(),
            suggested_key: Some("GITHUB_TOKEN"),
        });
    }

    // 5. Promo vertical posters (*-poster-3x4*)
    if lower_name.contains("-poster-3x4") {
        return Some(DangerousFileMatch {
            rule_id: "file.promo_poster",
            title: "Local Promotional Poster Should Not Be Committed",
            severity: Severity::Medium,
            hint: "Remove `*-poster-3x4*` from Git (`git rm --cached`) and keep promotional posters in local notes/Downloads."
                .to_string(),
            suggested_key: None,
        });
    }

    // 6. User custom deny_files globs
    for pattern in &profile.deny_files {
        if glob_match(pattern, &norm) || glob_match(pattern, file_name) {
            return Some(DangerousFileMatch {
                rule_id: "file.custom_deny",
                title: "File Blocked by Custom Deny Rule",
                severity: Severity::High,
                hint: format!(
                    "Matched custom rule `{}` in `~/.config/safepush/profile.json`. Unstage or remove the file.",
                    pattern
                ),
                suggested_key: None,
            });
        }
    }

    None
}

pub fn is_jpeg_filename(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".jpg") || lower.ends_with(".jpeg")
}

/// Pure-Rust glob matcher supporting `*`, `?`, and `**`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    if p.len() >= 2 && p[0] == '*' && p[1] == '*' {
        // Skip consecutive '*'
        let mut next = 2;
        while next < p.len() && p[next] == '*' {
            next += 1;
        }
        // Optional '/' after '**'
        let rest = if next < p.len() && p[next] == '/' {
            &p[next + 1..]
        } else {
            &p[next..]
        };
        for i in 0..=t.len() {
            if glob_match_slice(rest, &t[i..]) {
                return true;
            }
        }
        return false;
    }
    match p[0] {
        '*' => {
            for i in 0..=t.len() {
                if i > 0 && t[i - 1] == '/' {
                    break;
                }
                if glob_match_slice(&p[1..], &t[i..]) {
                    return true;
                }
            }
            false
        }
        '?' => !t.is_empty() && t[0] != '/' && glob_match_slice(&p[1..], &t[1..]),
        c => !t.is_empty() && t[0] == c && glob_match_slice(&p[1..], &t[1..]),
    }
}
