use crate::config::{
    file_mode_string, hooks_dir, load_profile, merge_sniff_into_profile, profile_path,
    save_profile, set_file_permissions_0755, sniff_local_environment, Profile,
};
use crate::git::{
    get_effective_user_email, get_global_config, git_common_dir, repo_root, set_global_config,
    set_repo_config, unset_global_config,
};
use crate::report::{format_human_report, ScanReport};
use crate::scanner::{parse_pre_push_stdin, scan_pre_push_updates, scan_staged};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const HOOK_MARKER: &str = "# Managed by safepush (https://github.com/jqlong17/safepush)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitResult {
    pub scope: String,
    pub hooks_path: String,
    pub profile_path: String,
    pub profile_mode: Option<String>,
    pub previous_hooks_path: Option<String>,
    pub sniffed_usernames: usize,
    pub sniffed_home_paths: usize,
    pub sniffed_ips: usize,
    pub domains_count: usize,
    pub words_count: usize,
    pub git_email: Option<String>,
    pub git_email_warning: Option<String>,
    pub noreply_applied: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResult {
    pub global_hooks_active: bool,
    pub git_global_hooks_path: Option<String>,
    pub expected_global_hooks_path: String,
    pub previous_global_hooks_path: Option<String>,
    pub profile_exists: bool,
    pub profile_path: String,
    pub profile_mode: Option<String>,
    pub fingerprints: FingerprintCounts,
    pub current_repo: Option<RepoStatus>,
    pub allkey_detected: bool,
    pub allkey_vault_exists: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintCounts {
    pub usernames: usize,
    pub home_paths: usize,
    pub ips: usize,
    pub domains: usize,
    pub emails: usize,
    pub words: usize,
    pub deny_files: usize,
    pub secret_rules_builtin: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoStatus {
    pub root: String,
    pub user_email: Option<String>,
    pub email_is_noreply: bool,
    pub local_pre_push_chained: bool,
    pub local_pre_commit_chained: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallResult {
    pub scope: String,
    pub hooks_removed: Vec<String>,
    pub restored_hooks_path: Option<String>,
    pub profile_purged: bool,
}

fn hook_script_content(hook_name: &str) -> String {
    let exe_fallback = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "safepush".to_string());

    format!(
        "#!/bin/sh\n\
         {marker}\n\
         if command -v safepush >/dev/null 2>&1; then\n\
           SAFEPUSH_BIN=\"safepush\"\n\
         elif [ -x \"{fallback}\" ]; then\n\
           SAFEPUSH_BIN=\"{fallback}\"\n\
         else\n\
           echo \"[safepush] warning: safepush binary not found in PATH; skipping guard\" >&2\n\
           exit 0\n\
         fi\n\
         exec \"$SAFEPUSH_BIN\" hook {hook} \"$@\"\n",
        marker = HOOK_MARKER,
        fallback = exe_fallback,
        hook = hook_name
    )
}

fn write_hook_script(path: &Path, hook_name: &str) -> Result<(), String> {
    let content = hook_script_content(hook_name);
    fs::write(path, content)
        .map_err(|e| format!("Failed to write hook {}: {}", path.display(), e))?;
    set_file_permissions_0755(path);
    Ok(())
}

pub fn init_safepush(
    repo_only: bool,
    add_domains: &[String],
    add_words: &[String],
    noreply_user: Option<&str>,
) -> Result<InitResult, String> {
    let mut profile = load_profile()?;

    let existing_global_email = get_global_config("user.email");
    let sniff = sniff_local_environment(existing_global_email.clone());
    merge_sniff_into_profile(&mut profile, &sniff);

    for d in add_domains {
        profile.domains.push(d.clone());
    }
    for w in add_words {
        profile.words.push(w.clone());
    }

    let (scope, installed_hooks_path, previous_hooks_path, noreply_applied, active_email) =
        if repo_only {
            let root = repo_root(None)
                .ok_or_else(|| "Not inside a Git repository (required for --repo)".to_string())?;
            let git_dir = git_common_dir(Some(&root))
                .ok_or_else(|| "Unable to locate .git directory".to_string())?;
            let repo_hooks = git_dir.join("hooks");
            fs::create_dir_all(&repo_hooks)
                .map_err(|e| format!("Failed to create {}: {}", repo_hooks.display(), e))?;

            for hook in ["pre-push", "pre-commit"] {
                let target = repo_hooks.join(hook);
                if target.exists() {
                    let existing = fs::read_to_string(&target).unwrap_or_default();
                    if !existing.contains(HOOK_MARKER) {
                        let backup = repo_hooks.join(format!("{}.safepush-chained", hook));
                        if !backup.exists() {
                            fs::rename(&target, &backup).map_err(|e| {
                                format!("Failed to preserve existing hook {}: {}", target.display(), e)
                            })?;
                        }
                    }
                }
                write_hook_script(&target, hook)?;
            }

            let mut applied = None;
            if let Some(gh_user) = noreply_user {
                let noreply = format!("{}@users.noreply.github.com", gh_user.trim());
                set_repo_config(&root, "user.email", &noreply)?;
                applied = Some(noreply);
            }
            let email_now = get_effective_user_email(Some(&root));
            (
                "repo".to_string(),
                repo_hooks.to_string_lossy().to_string(),
                None,
                applied,
                email_now,
            )
        } else {
            let hdir = hooks_dir()?;
            fs::create_dir_all(&hdir)
                .map_err(|e| format!("Failed to create hooks dir {}: {}", hdir.display(), e))?;

            let hdir_str = hdir.to_string_lossy().to_string();
            let current_global = get_global_config("core.hooksPath");
            if let Some(ref prev) = current_global {
                let prev_canon = fs::canonicalize(prev).ok();
                let hdir_canon = fs::canonicalize(&hdir).ok();
                if prev != &hdir_str && prev_canon != hdir_canon {
                    profile.previous_global_hooks_path = Some(prev.clone());
                }
            }

            for hook in ["pre-push", "pre-commit"] {
                write_hook_script(&hdir.join(hook), hook)?;
            }
            set_global_config("core.hooksPath", &hdir_str)?;

            let mut applied = None;
            if let Some(gh_user) = noreply_user {
                let noreply = format!("{}@users.noreply.github.com", gh_user.trim());
                set_global_config("user.email", &noreply)?;
                applied = Some(noreply);
            }
            let email_now = get_global_config("user.email");
            (
                "global".to_string(),
                hdir_str,
                profile.previous_global_hooks_path.clone(),
                applied,
                email_now,
            )
        };

    let saved_profile = save_profile(&mut profile)?;
    let profile_mode = file_mode_string(&saved_profile);

    let git_email_warning = match (&active_email, &noreply_applied) {
        (Some(e), None) if !crate::config::is_safe_placeholder_email(e) => Some(format!(
            "Personal Git email detected ({}). Run `safepush init --noreply <github_username>` to switch to GitHub noreply email.",
            crate::privacy::redact_email(e)
        )),
        _ => None,
    };

    Ok(InitResult {
        scope,
        hooks_path: installed_hooks_path,
        profile_path: saved_profile.to_string_lossy().to_string(),
        profile_mode,
        previous_hooks_path,
        sniffed_usernames: profile.usernames.len(),
        sniffed_home_paths: profile.home_paths.len(),
        sniffed_ips: profile.ips.len(),
        domains_count: profile.domains.len(),
        words_count: profile.words.len(),
        git_email: active_email.map(|e| {
            if crate::config::is_safe_placeholder_email(&e) {
                e
            } else {
                crate::privacy::redact_email(&e)
            }
        }),
        git_email_warning,
        noreply_applied,
    })
}

pub fn uninstall_safepush(repo_only: bool, purge: bool) -> Result<UninstallResult, String> {
    let mut hooks_removed = Vec::new();
    let mut restored_hooks_path = None;
    let mut profile_purged = false;

    if repo_only {
        let root = repo_root(None)
            .ok_or_else(|| "Not inside a Git repository (required for --repo)".to_string())?;
        let git_dir = git_common_dir(Some(&root))
            .ok_or_else(|| "Unable to locate .git directory".to_string())?;
        let repo_hooks = git_dir.join("hooks");

        for hook in ["pre-push", "pre-commit"] {
            let p = repo_hooks.join(hook);
            if p.exists() {
                let text = fs::read_to_string(&p).unwrap_or_default();
                if text.contains(HOOK_MARKER) {
                    let _ = fs::remove_file(&p);
                    hooks_removed.push(p.to_string_lossy().to_string());
                }
            }
            let backup = repo_hooks.join(format!("{}.safepush-chained", hook));
            if backup.exists() && !p.exists() {
                let _ = fs::rename(&backup, &p);
            }
        }
    } else {
        let mut profile = load_profile()?;
        let hdir = hooks_dir()?;
        for hook in ["pre-push", "pre-commit"] {
            let p = hdir.join(hook);
            if p.exists() {
                let _ = fs::remove_file(&p);
                hooks_removed.push(p.to_string_lossy().to_string());
            }
        }

        let current_global = get_global_config("core.hooksPath");
        let hdir_str = hdir.to_string_lossy().to_string();
        let owns_global = current_global
            .as_deref()
            .map(|c| {
                c == hdir_str
                    || (fs::canonicalize(c).ok().is_some()
                        && fs::canonicalize(c).ok() == fs::canonicalize(&hdir).ok())
            })
            .unwrap_or(false);

        if owns_global {
            if let Some(prev) = profile.previous_global_hooks_path.take() {
                set_global_config("core.hooksPath", &prev)?;
                restored_hooks_path = Some(prev);
            } else {
                unset_global_config("core.hooksPath")?;
            }
        }

        if purge {
            let ppath = profile_path()?;
            if ppath.exists() {
                let _ = fs::remove_file(&ppath);
                profile_purged = true;
            }
        } else if profile_path()?.exists() {
            let _ = save_profile(&mut profile);
        }
    }

    Ok(UninstallResult {
        scope: if repo_only {
            "repo".to_string()
        } else {
            "global".to_string()
        },
        hooks_removed,
        restored_hooks_path,
        profile_purged,
    })
}

pub fn get_status() -> Result<StatusResult, String> {
    let ppath = profile_path()?;
    let profile_exists = ppath.exists();
    let profile_mode = file_mode_string(&ppath);
    let profile = load_profile()?;

    let hdir = hooks_dir()?;
    let hdir_str = hdir.to_string_lossy().to_string();
    let git_global_hooks_path = get_global_config("core.hooksPath");

    let global_hooks_active = git_global_hooks_path
        .as_deref()
        .map(|c| {
            let same = c == hdir_str
                || (fs::canonicalize(c).ok().is_some()
                    && fs::canonicalize(c).ok() == fs::canonicalize(&hdir).ok());
            same && hdir.join("pre-push").exists()
        })
        .unwrap_or(false);

    let current_repo = repo_root(None).map(|root| {
        let email = get_effective_user_email(Some(&root));
        let email_is_noreply = email
            .as_deref()
            .map(|e| e.to_ascii_lowercase().ends_with("@users.noreply.github.com"))
            .unwrap_or(false);
        let git_dir = git_common_dir(Some(&root));
        let local_pre_push_chained = git_dir
            .as_ref()
            .map(|g| {
                let hp = g.join("hooks").join("pre-push");
                let backup = g.join("hooks").join("pre-push.safepush-chained");
                backup.exists()
                    || (hp.exists()
                        && !fs::read_to_string(&hp)
                            .unwrap_or_default()
                            .contains(HOOK_MARKER))
            })
            .unwrap_or(false);
        let local_pre_commit_chained = git_dir
            .as_ref()
            .map(|g| {
                let hp = g.join("hooks").join("pre-commit");
                let backup = g.join("hooks").join("pre-commit.safepush-chained");
                backup.exists()
                    || (hp.exists()
                        && !fs::read_to_string(&hp)
                            .unwrap_or_default()
                            .contains(HOOK_MARKER))
            })
            .unwrap_or(false);

        RepoStatus {
            root: root.to_string_lossy().to_string(),
            user_email: email.map(|e| {
                if crate::config::is_safe_placeholder_email(&e) {
                    e
                } else {
                    crate::privacy::redact_email(&e)
                }
            }),
            email_is_noreply,
            local_pre_push_chained,
            local_pre_commit_chained,
        }
    });

    let allkey_detected = find_in_path("allkey");
    let allkey_vault_exists = dirs::home_dir()
        .map(|h| h.join(".allkey").join("vault.age").exists())
        .unwrap_or(false);

    Ok(StatusResult {
        global_hooks_active,
        git_global_hooks_path,
        expected_global_hooks_path: hdir_str,
        previous_global_hooks_path: profile.previous_global_hooks_path.clone(),
        profile_exists,
        profile_path: ppath.to_string_lossy().to_string(),
        profile_mode,
        fingerprints: FingerprintCounts {
            usernames: profile.usernames.len(),
            home_paths: profile.home_paths.len(),
            ips: profile.ips.len(),
            domains: profile.domains.len(),
            emails: profile.emails.len(),
            words: profile.words.len(),
            deny_files: profile.deny_files.len(),
            secret_rules_builtin: crate::rules::secret_rules().len(),
        },
        current_repo,
        allkey_detected,
        allkey_vault_exists,
    })
}

fn find_in_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{}.exe", bin));
            if exe.is_file() {
                return true;
            }
        }
    }
    false
}

pub fn run_pre_push_hook(extra_args: &[String], json_out: bool) -> Result<i32, String> {
    let mut stdin_buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut stdin_buf);
    let stdin_text = String::from_utf8_lossy(&stdin_buf);

    let profile = load_profile()?;
    let updates = parse_pre_push_stdin(&stdin_text);
    let report = scan_pre_push_updates(None, &updates, &profile)?;

    if !report.passed {
        emit_hook_report(&report, "pre-push", json_out);
        return Ok(1);
    }

    // Chain-call previous global hook & repo-local hook (preserving exact stdin & args)
    let chain_code = run_chained_hooks("pre-push", &profile, extra_args, &stdin_buf)?;
    if chain_code != 0 {
        return Ok(chain_code);
    }

    if json_out {
        emit_hook_report(&report, "pre-push", true);
    }
    Ok(0)
}

pub fn run_pre_commit_hook(extra_args: &[String], json_out: bool) -> Result<i32, String> {
    let profile = load_profile()?;
    let report = scan_staged(None, &profile)?;

    if !report.passed {
        emit_hook_report(&report, "pre-commit", json_out);
        return Ok(1);
    }

    let chain_code = run_chained_hooks("pre-commit", &profile, extra_args, &[])?;
    if chain_code != 0 {
        return Ok(chain_code);
    }

    if json_out {
        emit_hook_report(&report, "pre-commit", true);
    }
    Ok(0)
}

fn emit_hook_report(report: &ScanReport, hook_name: &str, json_out: bool) {
    if json_out {
        if let Ok(s) = serde_json::to_string_pretty(report) {
            println!("{}", s);
        }
    } else {
        let formatted = format_human_report(report, Some(hook_name));
        if !formatted.is_empty() {
            eprint!("{}", formatted);
        }
    }
}

fn run_chained_hooks(
    hook_name: &str,
    profile: &Profile,
    args: &[String],
    stdin_bytes: &[u8],
) -> Result<i32, String> {
    // Guard against accidental recursion
    if std::env::var("SAFEPUSH_CHAIN_ACTIVE").as_deref() == Ok("1") {
        return Ok(0);
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    let our_hooks_dir = hooks_dir().ok().and_then(|p| fs::canonicalize(p).ok());

    // 1. Previous global hooksPath hook (if user had one before `safepush init --global`)
    if let Some(ref prev_dir) = profile.previous_global_hooks_path {
        let candidate = PathBuf::from(prev_dir).join(hook_name);
        if is_valid_chained_hook(&candidate, our_hooks_dir.as_deref()) {
            candidates.push(candidate);
        }
    }

    // 2. Repo-local hook (`.git/hooks/<hook>` when global hooksPath is active, or `<hook>.safepush-chained` in repo mode)
    if let Some(git_dir) = git_common_dir(None) {
        let local_hooks = git_dir.join("hooks");
        let backup = local_hooks.join(format!("{}.safepush-chained", hook_name));
        if is_valid_chained_hook(&backup, our_hooks_dir.as_deref()) {
            candidates.push(backup);
        } else {
            let local_hook = local_hooks.join(hook_name);
            if is_valid_chained_hook(&local_hook, our_hooks_dir.as_deref()) {
                candidates.push(local_hook);
            }
        }
    }

    let mut executed = Vec::new();
    for hook_path in candidates {
        let canon = fs::canonicalize(&hook_path).unwrap_or_else(|_| hook_path.clone());
        if executed.contains(&canon) {
            continue;
        }
        executed.push(canon);

        let code = exec_chained_hook(&hook_path, args, stdin_bytes)?;
        if code != 0 {
            return Ok(code);
        }
    }

    Ok(0)
}

fn is_valid_chained_hook(path: &Path, our_hooks_dir: Option<&Path>) -> bool {
    if !path.is_file() {
        return false;
    }
    if let (Some(ours), Ok(canon)) = (our_hooks_dir, fs::canonicalize(path)) {
        if canon.starts_with(ours) {
            return false;
        }
    }
    if let Ok(content) = fs::read_to_string(path) {
        if content.contains(HOOK_MARKER) {
            return false;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            if meta.permissions().mode() & 0o111 == 0 {
                return false;
            }
        }
    }
    true
}

fn exec_chained_hook(path: &Path, args: &[String], stdin_bytes: &[u8]) -> Result<i32, String> {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("sh");
        c.arg(path);
        c
    } else {
        Command::new(path)
    };
    cmd.args(args)
        .env("SAFEPUSH_CHAIN_ACTIVE", "1")
        .stdin(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to invoke chained hook {}: {}", path.display(), e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for chained hook {}: {}", path.display(), e))?;
    Ok(status.code().unwrap_or(1))
}
