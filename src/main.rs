use clap::{ArgAction, Parser, Subcommand};
use safepush::config::{load_profile, save_profile};
use safepush::exif::strip_exif_file;
use safepush::hooks::{
    get_status, init_safepush, run_pre_commit_hook, run_pre_push_hook, uninstall_safepush,
};
use safepush::report::format_human_report;
use safepush::scanner::{scan_history, scan_path, scan_range, scan_staged};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "safepush",
    version,
    about = "Zero-Config Global Git Pre-Push Guard for Secrets, Personal Privacy & AI Leaks"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Install global (default) or repo-local Git hooks and sniff local privacy fingerprints
    Init {
        /// Install globally via `git config --global core.hooksPath` (default)
        #[arg(long, conflicts_with = "repo")]
        global: bool,
        /// Install only into the current Git repository's `.git/hooks/`
        #[arg(long, conflicts_with = "global")]
        repo: bool,
        /// Add one or more personal domains to block from leaks
        #[arg(long = "add-domain", value_name = "DOMAIN", action = ArgAction::Append)]
        add_domains: Vec<String>,
        /// Add one or more custom sensitive words to block
        #[arg(long = "add-word", value_name = "WORD", action = ArgAction::Append)]
        add_words: Vec<String>,
        /// Switch Git user.email to `<github_user>@users.noreply.github.com`
        #[arg(long = "noreply", value_name = "GITHUB_USER")]
        noreply: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Manage personal privacy rules & denied file patterns in ~/.config/safepush/profile.json
    Rule {
        #[command(subcommand)]
        action: RuleAction,
    },

    /// Run 3-layer security & privacy scan (secrets, personal fingerprints, dangerous files & JPEG EXIF GPS)
    Scan {
        /// Scan staged Git index changes
        #[arg(long, conflicts_with_all = ["history", "range", "path"])]
        staged: bool,
        /// Scan full Git commit history from commit #1 to HEAD plus tracked files
        #[arg(long, conflicts_with_all = ["staged", "range", "path"])]
        history: bool,
        /// Scan commits in a Git revision range (e.g. origin/main..HEAD)
        #[arg(long, value_name = "A..B", conflicts_with_all = ["staged", "history", "path"])]
        range: Option<String>,
        /// Scan a local directory or file directly
        #[arg(long, value_name = "DIR", conflicts_with_all = ["staged", "history", "range"])]
        path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Losslessly strip EXIF, GPS, XMP, IPTC & comment metadata from JPEG images
    StripExif {
        /// One or more JPEG image paths
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Internal Git hook entrypoints invoked automatically by installed hooks
    Hook {
        #[command(subcommand)]
        hook: HookCommand,
    },

    /// Show global guard status, loaded privacy fingerprints, and `allkey` integration status
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Uninstall safepush hooks and cleanly restore previous Git core.hooksPath
    Uninstall {
        /// Uninstall global hooks (default)
        #[arg(long, conflicts_with = "repo")]
        global: bool,
        /// Uninstall repo-local hooks only
        #[arg(long, conflicts_with = "global")]
        repo: bool,
        /// Also delete ~/.config/safepush/profile.json
        #[arg(long)]
        purge: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum RuleAction {
    /// Add a personal domain to block (e.g. my-nas.example)
    AddDomain {
        domain: String,
        #[arg(long)]
        json: bool,
    },
    /// Add a personal public/VPN IP to block
    AddIp {
        ip: String,
        #[arg(long)]
        json: bool,
    },
    /// Add a custom sensitive keyword to block
    AddWord {
        word: String,
        #[arg(long)]
        json: bool,
    },
    /// Add a personal email to block in code & commit metadata
    AddEmail {
        email: String,
        #[arg(long)]
        json: bool,
    },
    /// Add a custom file glob pattern to block (e.g. '*.secret.yaml')
    DenyFile {
        glob: String,
        #[arg(long)]
        json: bool,
    },
    /// Remove an entry from a rule list (domain|ip|word|email|deny-file)
    Rm {
        kind: String,
        value: String,
        #[arg(long)]
        json: bool,
    },
    /// List all configured personal privacy rules & denied file globs
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum HookCommand {
    /// Git pre-push hook handler (reads ref updates from stdin)
    PrePush {
        /// Optional Git hook args (`remote_name`, `remote_url`)
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Git pre-commit hook handler
    PreCommit {
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("[safepush] error: {}", err);
            ExitCode::from(2)
        }
    }
}

fn dispatch(cli: Cli) -> Result<i32, String> {
    match cli.command {
        Commands::Init {
            global: _,
            repo,
            add_domains,
            add_words,
            noreply,
            json,
        } => {
            let res = init_safepush(repo, &add_domains, &add_words, noreply.as_deref())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "[safepush] Initialized ({} guard) -> {}",
                    res.scope, res.hooks_path
                );
                if let Some(prev) = &res.previous_hooks_path {
                    println!("[safepush] Chained previous global hooksPath: {}", prev);
                }
                println!(
                    "[safepush] Privacy profile saved: {} (mode: {})",
                    res.profile_path,
                    res.profile_mode.as_deref().unwrap_or("default")
                );
                println!(
                    "[safepush] Fingerprints loaded: {} username(s), {} home path(s), {} IP(s), {} domain(s), {} custom word(s)",
                    res.sniffed_usernames,
                    res.sniffed_home_paths,
                    res.sniffed_ips,
                    res.domains_count,
                    res.words_count
                );
                if let Some(nr) = &res.noreply_applied {
                    println!("[safepush] Git user.email switched to noreply: {}", nr);
                }
                if let Some(warn) = &res.git_email_warning {
                    println!("[safepush] WARNING: {}", warn);
                }
            }
            Ok(0)
        }

        Commands::Rule { action } => handle_rule(action),

        Commands::Scan {
            staged,
            history,
            range,
            path,
            json,
        } => {
            let profile = load_profile()?;
            let report = if staged {
                scan_staged(None, &profile)?
            } else if history {
                scan_history(None, &profile)?
            } else if let Some(r) = range {
                scan_range(None, &r, &profile)?
            } else {
                let target = path.unwrap_or_else(|| PathBuf::from("."));
                scan_path(&target, &profile)?
            };

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", format_human_report(&report, None));
            }
            Ok(if report.passed { 0 } else { 1 })
        }

        Commands::StripExif { files, json } => {
            let mut results = Vec::new();
            for f in &files {
                results.push(strip_exif_file(f)?);
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&results).map_err(|e| e.to_string())?
                );
            } else {
                for r in &results {
                    if r.stripped {
                        println!(
                            "[safepush] Stripped {} — removed {} bytes (had_exif={}, had_gps={})",
                            r.path, r.bytes_removed, r.had_exif, r.had_gps
                        );
                    } else {
                        println!("[safepush] Clean {} — no EXIF/comment metadata found", r.path);
                    }
                }
            }
            Ok(0)
        }

        Commands::Hook { hook } => match hook {
            HookCommand::PrePush { args, json } => run_pre_push_hook(&args, json),
            HookCommand::PreCommit { args, json } => run_pre_commit_hook(&args, json),
        },

        Commands::Status { json } => {
            let st = get_status()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Global Guard   : {}",
                    if st.global_hooks_active {
                        "ACTIVE"
                    } else {
                        "INACTIVE (run `safepush init --global`)"
                    }
                );
                println!(
                    "Global Hooks   : {}",
                    st.git_global_hooks_path
                        .as_deref()
                        .unwrap_or("<not configured>")
                );
                if let Some(prev) = &st.previous_global_hooks_path {
                    println!("Chained Hooks  : {}", prev);
                }
                println!(
                    "Privacy Profile: {} (exists={}, mode={})",
                    st.profile_path,
                    st.profile_exists,
                    st.profile_mode.as_deref().unwrap_or("-")
                );
                println!(
                    "Fingerprints   : {} secret rules | {} paths, {} IPs, {} domains, {} emails, {} words, {} deny-files",
                    st.fingerprints.secret_rules_builtin,
                    st.fingerprints.home_paths,
                    st.fingerprints.ips,
                    st.fingerprints.domains,
                    st.fingerprints.emails,
                    st.fingerprints.words,
                    st.fingerprints.deny_files
                );
                if let Some(repo) = &st.current_repo {
                    println!("Current Repo   : {}", repo.root);
                    println!(
                        "Repo Email     : {} (noreply={})",
                        repo.user_email.as_deref().unwrap_or("<unset>"),
                        repo.email_is_noreply
                    );
                }
                println!(
                    "allkey Pairing : binary={}, vault={}",
                    if st.allkey_detected {
                        "installed"
                    } else {
                        "not found"
                    },
                    if st.allkey_vault_exists {
                        "present"
                    } else {
                        "not initialized"
                    }
                );
            }
            Ok(0)
        }

        Commands::Uninstall {
            global: _,
            repo,
            purge,
            json,
        } => {
            let res = uninstall_safepush(repo, purge)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "[safepush] Uninstalled ({} scope) — removed {} hook(s)",
                    res.scope,
                    res.hooks_removed.len()
                );
                if let Some(prev) = &res.restored_hooks_path {
                    println!("[safepush] Restored previous core.hooksPath: {}", prev);
                }
                if res.profile_purged {
                    println!("[safepush] Purged privacy profile.json");
                }
            }
            Ok(0)
        }
    }
}

fn handle_rule(action: RuleAction) -> Result<i32, String> {
    match action {
        RuleAction::AddDomain { domain, json } => {
            let mut p = load_profile()?;
            p.domains.push(domain.clone());
            save_profile(&mut p)?;
            emit_rule_change("add-domain", &domain, json);
            Ok(0)
        }
        RuleAction::AddIp { ip, json } => {
            let mut p = load_profile()?;
            p.ips.push(ip.clone());
            save_profile(&mut p)?;
            emit_rule_change("add-ip", &ip, json);
            Ok(0)
        }
        RuleAction::AddWord { word, json } => {
            let mut p = load_profile()?;
            p.words.push(word.clone());
            save_profile(&mut p)?;
            emit_rule_change("add-word", &word, json);
            Ok(0)
        }
        RuleAction::AddEmail { email, json } => {
            let mut p = load_profile()?;
            p.emails.push(email.clone());
            save_profile(&mut p)?;
            emit_rule_change("add-email", &email, json);
            Ok(0)
        }
        RuleAction::DenyFile { glob, json } => {
            let mut p = load_profile()?;
            p.deny_files.push(glob.clone());
            save_profile(&mut p)?;
            emit_rule_change("deny-file", &glob, json);
            Ok(0)
        }
        RuleAction::Rm { kind, value, json } => {
            let mut p = load_profile()?;
            let lower = value.to_ascii_lowercase();
            let before_len;
            let after_len;
            match kind.as_str() {
                "domain" => {
                    before_len = p.domains.len();
                    p.domains.retain(|x| x.to_ascii_lowercase() != lower);
                    after_len = p.domains.len();
                }
                "ip" => {
                    before_len = p.ips.len();
                    p.ips.retain(|x| x != &value);
                    after_len = p.ips.len();
                }
                "word" => {
                    before_len = p.words.len();
                    p.words.retain(|x| x != &value);
                    after_len = p.words.len();
                }
                "email" => {
                    before_len = p.emails.len();
                    p.emails.retain(|x| x.to_ascii_lowercase() != lower);
                    after_len = p.emails.len();
                }
                "deny-file" => {
                    before_len = p.deny_files.len();
                    p.deny_files.retain(|x| x != &value);
                    after_len = p.deny_files.len();
                }
                other => {
                    return Err(format!(
                        "Unknown rule kind '{}'. Expected one of: domain, ip, word, email, deny-file",
                        other
                    ));
                }
            }
            save_profile(&mut p)?;
            let removed = before_len > after_len;
            if json {
                println!(
                    "{}",
                    json!({ "action": "rm", "kind": kind, "value": value, "removed": removed })
                );
            } else if removed {
                println!("[safepush] Removed {} rule: {}", kind, value);
            } else {
                println!("[safepush] Rule not found ({}: {})", kind, value);
            }
            Ok(0)
        }
        RuleAction::List { json } => {
            let p = load_profile()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&p).map_err(|e| e.to_string())?
                );
            } else {
                println!("Built-in Secret Rules : {}", safepush::rules::secret_rules().len());
                println!("Usernames ({})        : {:?}", p.usernames.len(), p.usernames);
                println!("Home Paths ({})       : {:?}", p.home_paths.len(), p.home_paths);
                println!("IPs ({})              : {:?}", p.ips.len(), p.ips);
                println!("Domains ({})          : {:?}", p.domains.len(), p.domains);
                println!("Emails ({})           : {:?}", p.emails.len(), p.emails);
                println!("Custom Words ({})     : {:?}", p.words.len(), p.words);
                println!("Deny Files ({})       : {:?}", p.deny_files.len(), p.deny_files);
            }
            Ok(0)
        }
    }
}

fn emit_rule_change(action: &str, value: &str, json: bool) {
    if json {
        println!("{}", json!({ "action": action, "value": value, "ok": true }));
    } else {
        println!("[safepush] Rule updated ({}): {}", action, value);
    }
}
