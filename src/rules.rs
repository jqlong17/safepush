use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone)]
pub struct SecretRule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub suggested_key: &'static str,
    pub regex: Regex,
    pub capture_group: usize,
}

#[derive(Debug, Clone)]
pub struct SecretMatch {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub suggested_key: &'static str,
    pub redacted: String,
}

fn build_rules() -> Vec<SecretRule> {
    let defs: &[(&str, &str, Severity, &str, &str, usize)] = &[
        // 1-6: GitHub tokens
        (
            "secret.github_pat_classic",
            "GitHub Personal Access Token (Classic)",
            Severity::Critical,
            "GITHUB_TOKEN",
            r"\bghp_[A-Za-z0-9]{36}\b",
            0,
        ),
        (
            "secret.github_oauth",
            "GitHub OAuth Access Token",
            Severity::Critical,
            "GITHUB_TOKEN",
            r"\bgho_[A-Za-z0-9]{36}\b",
            0,
        ),
        (
            "secret.github_user_to_server",
            "GitHub User-to-Server Token",
            Severity::Critical,
            "GITHUB_TOKEN",
            r"\bghu_[A-Za-z0-9]{36}\b",
            0,
        ),
        (
            "secret.github_server_to_server",
            "GitHub Server-to-Server Token",
            Severity::Critical,
            "GITHUB_TOKEN",
            r"\bghs_[A-Za-z0-9]{36}\b",
            0,
        ),
        (
            "secret.github_refresh",
            "GitHub Refresh Token",
            Severity::Critical,
            "GITHUB_TOKEN",
            r"\bghr_[A-Za-z0-9]{36,76}\b",
            0,
        ),
        (
            "secret.github_fine_grained_pat",
            "GitHub Fine-Grained Personal Access Token",
            Severity::Critical,
            "GITHUB_TOKEN",
            r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
            0,
        ),
        // 7-8: Cloudflare
        (
            "secret.cloudflare_user_token",
            "Cloudflare API / User Token",
            Severity::Critical,
            "CLOUDFLARE_API_TOKEN",
            r"\bcfut_[A-Za-z0-9_-]{20,}\b",
            0,
        ),
        (
            "secret.cloudflare_origin_ca",
            "Cloudflare Origin CA Key",
            Severity::Critical,
            "CLOUDFLARE_ORIGIN_CA_KEY",
            r"\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b",
            0,
        ),
        // 9-14: AI / LLM API Keys
        (
            "secret.anthropic_api_key",
            "Anthropic Claude API Key",
            Severity::Critical,
            "ANTHROPIC_API_KEY",
            r"\bsk-ant-api[0-9]{2}-[A-Za-z0-9_-]{20,}\b",
            0,
        ),
        (
            "secret.openrouter_api_key",
            "OpenRouter API Key",
            Severity::Critical,
            "OPENROUTER_API_KEY",
            r"\bsk-or-v1-[a-f0-9]{48,}\b",
            0,
        ),
        (
            "secret.openai_api_key",
            "OpenAI / Compatible API Key",
            Severity::Critical,
            "OPENAI_API_KEY",
            r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{24,}\b",
            0,
        ),
        (
            "secret.google_gemini_api_key",
            "Google / Gemini API Key",
            Severity::Critical,
            "GEMINI_API_KEY",
            r"\bAIza[0-9A-Za-z_-]{35}\b",
            0,
        ),
        (
            "secret.google_oauth_secret",
            "Google OAuth Client Secret",
            Severity::Critical,
            "GOOGLE_CLIENT_SECRET",
            r"\bGOCSPX-[A-Za-z0-9_-]{28}\b",
            0,
        ),
        (
            "secret.huggingface_token",
            "Hugging Face Access Token",
            Severity::Critical,
            "HF_TOKEN",
            r"\bhf_[A-Za-z0-9]{30,}\b",
            0,
        ),
        (
            "secret.groq_api_key",
            "Groq API Key",
            Severity::Critical,
            "GROQ_API_KEY",
            r"\bgsk_[A-Za-z0-9]{40,}\b",
            0,
        ),
        (
            "secret.xai_api_key",
            "xAI API Key",
            Severity::Critical,
            "XAI_API_KEY",
            r"\bxai-[A-Za-z0-9]{40,}\b",
            0,
        ),
        // 17-20: Cloud Providers
        (
            "secret.aws_access_key_id",
            "AWS Access Key ID",
            Severity::Critical,
            "AWS_ACCESS_KEY_ID",
            r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
            0,
        ),
        (
            "secret.aws_secret_access_key",
            "AWS Secret Access Key",
            Severity::Critical,
            "AWS_SECRET_ACCESS_KEY",
            r#"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"#,
            1,
        ),
        (
            "secret.aliyun_access_key",
            "Alibaba Cloud AccessKey ID",
            Severity::Critical,
            "ALIBABA_CLOUD_ACCESS_KEY_ID",
            r"\bLTAI[A-Za-z0-9]{16,24}\b",
            0,
        ),
        (
            "secret.digitalocean_token",
            "DigitalOcean Personal Access Token",
            Severity::Critical,
            "DIGITALOCEAN_TOKEN",
            r"\bdop_v1_[a-f0-9]{64}\b",
            0,
        ),
        // 21-25: Package Registries & SaaS
        (
            "secret.resend_api_key",
            "Resend API Key",
            Severity::Critical,
            "RESEND_API_KEY",
            r"\bre_[A-Za-z0-9_]{20,}\b",
            0,
        ),
        (
            "secret.npm_access_token",
            "NPM Access Token",
            Severity::Critical,
            "NPM_TOKEN",
            r"\bnpm_[A-Za-z0-9]{36}\b",
            0,
        ),
        (
            "secret.pypi_upload_token",
            "PyPI Upload Token",
            Severity::Critical,
            "PYPI_TOKEN",
            r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b",
            0,
        ),
        (
            "secret.gitlab_pat",
            "GitLab Personal Access Token",
            Severity::Critical,
            "GITLAB_TOKEN",
            r"\bglpat-[A-Za-z0-9_-]{20,}\b",
            0,
        ),
        (
            "secret.stripe_live_key",
            "Stripe Live API Key",
            Severity::Critical,
            "STRIPE_SECRET_KEY",
            r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b",
            0,
        ),
        (
            "secret.sendgrid_api_key",
            "SendGrid API Key",
            Severity::Critical,
            "SENDGRID_API_KEY",
            r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
            0,
        ),
        (
            "secret.supabase_token",
            "Supabase Access Token",
            Severity::Critical,
            "SUPABASE_ACCESS_TOKEN",
            r"\bsbp_[a-f0-9]{40}\b",
            0,
        ),
        (
            "secret.linear_api_key",
            "Linear API Key",
            Severity::Critical,
            "LINEAR_API_KEY",
            r"\blin_api_[A-Za-z0-9]{40}\b",
            0,
        ),
        (
            "secret.notion_token",
            "Notion Integration Token",
            Severity::Critical,
            "NOTION_TOKEN",
            r"\bntn_[A-Za-z0-9]{40,}\b",
            0,
        ),
        (
            "secret.shopify_token",
            "Shopify Access Token",
            Severity::Critical,
            "SHOPIFY_TOKEN",
            r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
            0,
        ),
        // 31-36: Chat / Bot / VPN / Proxy Tokens
        (
            "secret.telegram_bot_token",
            "Telegram Bot Token",
            Severity::Critical,
            "TELEGRAM_BOT_TOKEN",
            r"\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b",
            0,
        ),
        (
            "secret.feishu_webhook",
            "Feishu / Lark Bot Webhook URL",
            Severity::High,
            "FEISHU_WEBHOOK_URL",
            r"https://open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/[0-9a-fA-F-]{16,}",
            0,
        ),
        (
            "secret.wecom_webhook",
            "WeCom (Enterprise WeChat) Bot Webhook URL",
            Severity::High,
            "WECOM_WEBHOOK_URL",
            r"https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[0-9a-fA-F-]{16,}",
            0,
        ),
        (
            "secret.slack_token",
            "Slack Bot / User / App Token",
            Severity::Critical,
            "SLACK_BOT_TOKEN",
            r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b",
            0,
        ),
        (
            "secret.slack_webhook",
            "Slack Incoming Webhook URL",
            Severity::High,
            "SLACK_WEBHOOK_URL",
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
            0,
        ),
        (
            "secret.discord_webhook",
            "Discord Webhook URL",
            Severity::High,
            "DISCORD_WEBHOOK_URL",
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{20,}",
            0,
        ),
        (
            "secret.tailscale_authkey",
            "Tailscale Auth / API Key",
            Severity::Critical,
            "TS_AUTHKEY",
            r"\btskey-(?:auth|api|client)-[A-Za-z0-9_-]{16,}\b",
            0,
        ),
        (
            "secret.proxy_subscription_url",
            "Proxy Subscription URL with Token",
            Severity::High,
            "CLASH_SUB_URL",
            r#"https?://[^\s"'<>]+/(?:api/v1/client/subscribe|link|sub)\?[^\s"'<>]*token=[A-Za-z0-9_-]{12,}"#,
            0,
        ),
        // 39-44: Private Key Blocks, age, WireGuard, DB URIs, JWT
        (
            "secret.pem_private_key",
            "PEM / SSH Private Key Block",
            Severity::Critical,
            "SSH_PRIVATE_KEY",
            r"-{5}BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-{5}",
            0,
        ),
        (
            "secret.pgp_private_key",
            "PGP Private Key Block",
            Severity::Critical,
            "PGP_PRIVATE_KEY",
            r"-{5}BEGIN PGP PRIVATE KEY BLOCK-{5}",
            0,
        ),
        (
            "secret.age_secret_key",
            "age Private Secret Key",
            Severity::Critical,
            "AGE_SECRET_KEY",
            r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b",
            0,
        ),
        (
            "secret.wireguard_private_key",
            "WireGuard PrivateKey",
            Severity::Critical,
            "WIREGUARD_CONF",
            r"(?i)^\s*PrivateKey\s*=\s*([A-Za-z0-9+/]{42,43}=)\s*$",
            1,
        ),
        (
            "secret.wireguard_preshared_key",
            "WireGuard PresharedKey",
            Severity::Critical,
            "WIREGUARD_CONF",
            r"(?i)^\s*PresharedKey\s*=\s*([A-Za-z0-9+/]{42,43}=)\s*$",
            1,
        ),
        (
            "secret.database_uri_password",
            "Database Connection URI with Password",
            Severity::Critical,
            "DATABASE_URL",
            r#"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^\s:/@"'<>]+:([^\s/@"'<>]{4,})@[^\s/"'<>]+"#,
            0,
        ),
        (
            "secret.hardcoded_jwt",
            "Hardcoded JWT Token",
            Severity::High,
            "AUTH_JWT_TOKEN",
            r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{20,}\b",
            0,
        ),
    ];

    defs.iter()
        .map(|(id, title, sev, key, pat, grp)| SecretRule {
            id,
            title,
            severity: *sev,
            suggested_key: key,
            regex: Regex::new(pat).expect("built-in regex must compile"),
            capture_group: *grp,
        })
        .collect()
}

pub fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(build_rules)
}

pub fn has_inline_ignore(line: &str) -> bool {
    line.contains("safepush:ignore")
}

pub fn is_placeholder_value(val: &str) -> bool {
    let upper = val.to_ascii_uppercase();
    const MARKERS: &[&str] = &[
        "FAKE_",
        "FAKE-",
        "_FAKE",
        "EXAMPLE_",
        "EXAMPLE-",
        "_EXAMPLE",
        "EXAMPLE.COM",
        "YOUR_",
        "YOUR-",
        "PLACEHOLDER",
        "DUMMY_",
        "DUMMY-",
        "SAMPLE_",
        "REDACTED",
        "CHANGEME",
        "REPLACE_ME",
        "REPLACEME",
        "INSERT_HERE",
        "XXXXXXX",
        "0000000000",
        "1111111111",
        "AAAAAAAAAA",
        "TEST_KEY",
        "TEST_TOKEN",
        "NOT_A_REAL",
        "NOTAREAL",
    ];
    if MARKERS.iter().any(|m| upper.contains(m)) {
        return true;
    }

    // Detect trivial repeated-character dummy tokens (e.g. sk-xxxxxxxxxxxxxxxxxxxxxxxx)
    let tail = val
        .rsplit_once(['_', '-'])
        .map(|(_, r)| r)
        .unwrap_or(val);
    if tail.len() >= 12 {
        let mut distinct = std::collections::HashSet::new();
        for ch in tail.chars() {
            distinct.insert(ch);
            if distinct.len() > 3 {
                break;
            }
        }
        if distinct.len() <= 3 {
            return true;
        }
    }

    false
}

fn is_example_database_uri(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    let is_local_or_example_host = lower.contains("@localhost")
        || lower.contains("@127.0.0.1")
        || lower.contains("@example.com")
        || lower.contains("@db:")
        || lower.contains("@postgres:")
        || lower.contains("@redis:")
        || lower.contains("@192.168.10.");
    if !is_local_or_example_host {
        return false;
    }
    // Extract password between first `://user:` and `@`
    if let Some(after_scheme) = lower.split("://").nth(1) {
        if let Some(creds) = after_scheme.split('@').next() {
            if let Some((_, pass)) = creds.split_once(':') {
                return matches!(
                    pass,
                    "password"
                        | "pass"
                        | "secret"
                        | "changeme"
                        | "example"
                        | "postgres"
                        | "mysql"
                        | "redis"
                        | "test"
                        | "dev"
                        | "local"
                        | "123456"
                ) || pass.contains("example")
                    || pass.contains("placeholder")
                    || pass.contains("your_");
            }
        }
    }
    false
}

pub fn redact_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let len = chars.len();
    if len <= 8 {
        return "****".to_string();
    }
    if len <= 16 {
        let head: String = chars[..3].iter().collect();
        let tail: String = chars[len - 2..].iter().collect();
        return format!("{}****{}", head, tail);
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[len - 4..].iter().collect();
    format!("{}****...****{}", head, tail)
}

pub fn scan_line_secrets(line: &str) -> Vec<SecretMatch> {
    if has_inline_ignore(line) {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let mut matched_spans: Vec<(usize, usize)> = Vec::new();

    for rule in secret_rules() {
        for cap in rule.regex.captures_iter(line) {
            let Some(m) = cap.get(rule.capture_group).or_else(|| cap.get(0)) else {
                continue;
            };
            let span = (m.start(), m.end());
            // Avoid double-reporting overlapping matches (e.g. sk-ant-api03 matching both Anthropic & OpenAI)
            if matched_spans
                .iter()
                .any(|(s, e)| span.0 < *e && *s < span.1)
            {
                continue;
            }
            let raw = m.as_str();
            if is_placeholder_value(raw) {
                continue;
            }
            // For PEM/PGP blocks, don't filter out just because line has "KEY"
            if rule.id == "secret.database_uri_password" && is_example_database_uri(raw) {
                continue;
            }
            // Also skip if full line explicitly says FAKE_ / EXAMPLE_ / YOUR_ right before an assigned value
            if let Some(full) = cap.get(0) {
                if full.as_str() != raw && is_placeholder_value(full.as_str()) {
                    continue;
                }
            }
            matched_spans.push(span);
            matches.push(SecretMatch {
                rule_id: rule.id,
                title: rule.title,
                severity: rule.severity,
                suggested_key: rule.suggested_key,
                redacted: redact_secret(raw),
            });
        }
    }

    matches
}
