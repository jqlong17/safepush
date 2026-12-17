use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub usernames: Vec<String>,
    #[serde(default)]
    pub home_paths: Vec<String>,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub words: Vec<String>,
    #[serde(default)]
    pub deny_files: Vec<String>,
    #[serde(default)]
    pub previous_global_hooks_path: Option<String>,
}

fn default_version() -> u32 {
    1
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            version: 1,
            updated_at: Utc::now().to_rfc3339(),
            usernames: Vec::new(),
            home_paths: Vec::new(),
            ips: Vec::new(),
            domains: Vec::new(),
            emails: Vec::new(),
            words: Vec::new(),
            deny_files: Vec::new(),
            previous_global_hooks_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SniffSummary {
    pub usernames: Vec<String>,
    pub home_paths: Vec<String>,
    pub ips: Vec<String>,
    pub detected_git_email: Option<String>,
    pub git_email_is_personal: bool,
}

pub fn config_dir() -> Result<PathBuf, String> {
    if let Ok(override_dir) = std::env::var("SAFEPUSH_CONFIG_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = dirs::home_dir().ok_or_else(|| "Unable to resolve user home directory".to_string())?;
    Ok(home.join(".config").join("safepush"))
}

pub fn profile_path() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("profile.json"))
}

pub fn hooks_dir() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("hooks"))
}

pub fn load_profile() -> Result<Profile, String> {
    let path = profile_path()?;
    if !path.exists() {
        return Ok(Profile::default());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Failed to read profile {}: {}", path.display(), e))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("Failed to parse profile {}: {}", path.display(), e))
}

pub fn save_profile(profile: &mut Profile) -> Result<PathBuf, String> {
    let dir = config_dir()?;
    fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed to create config dir {}: {}", dir.display(), e))?;
    set_dir_permissions_0700(&dir);

    profile.updated_at = Utc::now().to_rfc3339();
    dedup_profile(profile);

    let path = dir.join("profile.json");
    let tmp = dir.join("profile.json.tmp");
    let serialized = serde_json::to_string_pretty(profile)
        .map_err(|e| format!("Failed to serialize profile: {}", e))?;

    fs::write(&tmp, serialized)
        .map_err(|e| format!("Failed to write temp profile {}: {}", tmp.display(), e))?;
    set_file_permissions_0600(&tmp);
    fs::rename(&tmp, &path)
        .map_err(|e| format!("Failed to save profile {}: {}", path.display(), e))?;
    set_file_permissions_0600(&path);
    Ok(path)
}

pub fn dedup_profile(p: &mut Profile) {
    dedup_vec(&mut p.usernames, false);
    dedup_vec(&mut p.home_paths, false);
    dedup_vec(&mut p.ips, false);
    dedup_vec(&mut p.domains, true);
    dedup_vec(&mut p.emails, true);
    dedup_vec(&mut p.words, false);
    dedup_vec(&mut p.deny_files, false);
}

fn dedup_vec(v: &mut Vec<String>, lowercase: bool) {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(v.len());
    for item in v.drain(..) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = if lowercase {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_string()
        };
        if seen.insert(val.clone()) {
            out.push(val);
        }
    }
    *v = out;
}

#[cfg(unix)]
pub fn set_file_permissions_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn set_file_permissions_0600(_path: &Path) {}

#[cfg(unix)]
pub fn set_dir_permissions_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub fn set_dir_permissions_0700(_path: &Path) {}

#[cfg(unix)]
pub fn set_file_permissions_0755(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
}

#[cfg(not(unix))]
pub fn set_file_permissions_0755(_path: &Path) {}

#[cfg(unix)]
pub fn file_mode_string(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path).ok()?;
    Some(format!("{:04o}", meta.permissions().mode() & 0o7777))
}

#[cfg(not(unix))]
pub fn file_mode_string(_path: &Path) -> Option<String> {
    None
}

pub fn is_allowed_demo_or_loopback_ip(ip: &str) -> bool {
    let s = ip.trim().to_ascii_lowercase();
    if s.is_empty() {
        return true;
    }
    if s == "::1" || s == "::" || s.starts_with("fe80:") || s.starts_with("2001:db8:") {
        return true;
    }
    if let Ok(parsed) = s.parse::<IpAddr>() {
        match parsed {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                // 127.0.0.0/8 loopback, 0.0.0.0/8 unspecified, 169.254.0.0/16 link-local
                if o[0] == 127 || o[0] == 0 || (o[0] == 169 && o[1] == 254) {
                    return true;
                }
                // RFC 5737 documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
                if (o[0] == 192 && o[1] == 0 && o[2] == 2)
                    || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                    || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                {
                    return true;
                }
                // Standard documentation LAN range: 192.168.10.0/24
                if o[0] == 192 && o[1] == 168 && o[2] == 10 {
                    return true;
                }
                // Broadcast / netmask
                if o[0] == 255 || o[3] == 255 {
                    return true;
                }
                false
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || s.starts_with("fe80:")
                    || s.starts_with("2001:db8:")
            }
        }
    } else {
        true
    }
}

pub fn is_safe_placeholder_email(email: &str) -> bool {
    let e = email.trim().to_ascii_lowercase();
    if e.is_empty() || !e.contains('@') {
        return true;
    }
    let domain = e.rsplit('@').next().unwrap_or("");
    domain == "users.noreply.github.com"
        || domain.ends_with(".users.noreply.github.com")
        || domain == "example.com"
        || domain.ends_with(".example.com")
        || domain == "example.org"
        || domain.ends_with(".example.org")
        || domain == "example.net"
        || domain.ends_with(".example.net")
        || domain == "localhost"
        || domain.ends_with(".local")
}

pub fn is_known_consumer_email(email: &str) -> bool {
    let e = email.trim().to_ascii_lowercase();
    if is_safe_placeholder_email(&e) {
        return false;
    }
    let domain = e.rsplit('@').next().unwrap_or("");
    matches!(
        domain,
        "gmail.com"
            | "googlemail.com"
            | "qq.com"
            | "163.com"
            | "126.com"
            | "icloud.com"
            | "me.com"
            | "mac.com"
            | "outlook.com"
            | "hotmail.com"
            | "live.com"
            | "foxmail.com"
            | "yahoo.com"
            | "proton.me"
            | "protonmail.com"
            | "sina.com"
            | "yeah.net"
    )
}

pub fn sniff_local_environment(git_global_email: Option<String>) -> SniffSummary {
    let mut usernames = BTreeSet::new();
    let mut home_paths = BTreeSet::new();

    for key in ["USER", "USERNAME", "LOGNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if trimmed.len() >= 2 && trimmed != "root" && trimmed != "nobody" {
                usernames.insert(trimmed.to_string());
            }
        }
    }

    if let Some(home) = dirs::home_dir() {
        if let Some(name) = home.file_name().and_then(|n| n.to_str()) {
            if name.len() >= 2 && name != "root" && name != "nobody" {
                usernames.insert(name.to_string());
            }
        }
        let home_str = home.to_string_lossy().to_string();
        if home_str.len() > 3 && home_str != "/root" {
            home_paths.insert(home_str);
        }
    }

    for u in &usernames {
        home_paths.insert(format!("/Users/{}", u));
        home_paths.insert(format!("/home/{}", u));
        home_paths.insert(format!("C:\\Users\\{}", u));
        home_paths.insert(format!("C:/Users/{}", u));
    }

    let ips = sniff_local_ips();

    let git_email_is_personal = git_global_email
        .as_deref()
        .map(|e| !is_safe_placeholder_email(e))
        .unwrap_or(false);

    SniffSummary {
        usernames: usernames.into_iter().collect(),
        home_paths: home_paths.into_iter().collect(),
        ips,
        detected_git_email: git_global_email,
        git_email_is_personal,
    }
}

pub fn sniff_local_ips() -> Vec<String> {
    let mut ips = BTreeSet::new();

    // 1. Linux: `ip -o -4 addr show`
    if let Ok(out) = Command::new("ip").args(["-o", "-4", "addr", "show"]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(idx) = line.find("inet ") {
                    let rest = &line[idx + 5..];
                    if let Some(token) = rest.split_whitespace().next() {
                        let ip = token.split('/').next().unwrap_or("");
                        if !is_allowed_demo_or_loopback_ip(ip) {
                            ips.insert(ip.to_string());
                        }
                    }
                }
            }
        }
    }

    // 2. macOS / BSD fallback: `ifconfig`
    if ips.is_empty() {
        if let Ok(out) = Command::new("ifconfig").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("inet ") {
                        if let Some(ip) = rest.split_whitespace().next() {
                            let clean = ip.strip_prefix("addr:").unwrap_or(ip);
                            if !is_allowed_demo_or_loopback_ip(clean) {
                                ips.insert(clean.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Windows fallback: `ipconfig`
    #[cfg(windows)]
    if ips.is_empty() {
        if let Ok(out) = Command::new("ipconfig").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if line.contains("IPv4") {
                        if let Some(val) = line.rsplit(':').next() {
                            let ip = val.trim().trim_end_matches("(Preferred)").trim();
                            if !is_allowed_demo_or_loopback_ip(ip) {
                                ips.insert(ip.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Pure-Rust UDP route probe (no packet sent)
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.0.2.1:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if !is_allowed_demo_or_loopback_ip(&ip) {
                    ips.insert(ip);
                }
            }
        }
    }

    ips.into_iter().collect()
}

pub fn merge_sniff_into_profile(profile: &mut Profile, sniff: &SniffSummary) {
    profile.usernames.extend(sniff.usernames.iter().cloned());
    profile.home_paths.extend(sniff.home_paths.iter().cloned());
    profile.ips.extend(sniff.ips.iter().cloned());
    if sniff.git_email_is_personal {
        if let Some(email) = &sniff.detected_git_email {
            profile.emails.push(email.clone());
        }
    }
    dedup_profile(profile);
}
