use crate::config::Profile;
use crate::exif::inspect_jpeg_bytes;
use crate::files::{check_dangerous_file, is_jpeg_filename, normalize_rel_path, IgnoreRules};
use crate::git::{
    self, commit_patch, commit_raw_changes, get_effective_user_email, is_zero_sha, list_commits,
    list_tree_files, read_git_blob, read_staged_blob, repo_root, run_git_text, CommitMeta,
};
use crate::privacy::{check_commit_email, scan_line_privacy};
use crate::report::{Finding, ScanReport};
use crate::rules::{scan_line_secrets, Severity};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;
use walkdir::WalkDir;

const MAX_TEXT_SCAN_BYTES: usize = 2 * 1024 * 1024; // 2 MB per file for text line scanning

#[derive(Default)]
struct Collector {
    findings: Vec<Finding>,
    seen: HashSet<String>,
    commits_scanned: usize,
    files_scanned: usize,
}

impl Collector {
    fn push(&mut self, f: Finding) {
        let key = format!(
            "{}|{}|{}|{}|{}",
            f.commit.as_deref().unwrap_or(""),
            f.file,
            f.line.unwrap_or(0),
            f.rule_id,
            f.redacted
        );
        if self.seen.insert(key) {
            self.findings.push(f);
        }
    }

    fn scan_text_line(
        &mut self,
        commit: Option<&str>,
        file: &str,
        line_no: usize,
        line: &str,
        profile: &Profile,
    ) {
        for sm in scan_line_secrets(line) {
            self.push(Finding {
                layer: 1,
                rule_id: sm.rule_id.to_string(),
                title: sm.title.to_string(),
                severity: sm.severity,
                commit: commit.map(str::to_string),
                file: file.to_string(),
                line: Some(line_no),
                redacted: sm.redacted,
                remediation: format!(
                    "Move secret into `allkey` (`allkey set {}`), remove plaintext from code/history, and inject via `allkey run`.",
                    sm.suggested_key
                ),
                suggested_allkey_name: Some(sm.suggested_key.to_string()),
            });
        }
        for pm in scan_line_privacy(line, profile) {
            self.push(Finding {
                layer: 2,
                rule_id: pm.rule_id.to_string(),
                title: pm.title.to_string(),
                severity: pm.severity,
                commit: commit.map(str::to_string),
                file: file.to_string(),
                line: Some(line_no),
                redacted: pm.redacted,
                remediation: pm.hint,
                suggested_allkey_name: None,
            });
        }
    }

    fn check_file_path(&mut self, commit: Option<&str>, rel_path: &str, profile: &Profile) {
        if let Some(dm) = check_dangerous_file(rel_path, profile) {
            self.push(Finding {
                layer: 3,
                rule_id: dm.rule_id.to_string(),
                title: dm.title.to_string(),
                severity: dm.severity,
                commit: commit.map(str::to_string),
                file: rel_path.to_string(),
                line: None,
                redacted: rel_path.to_string(),
                remediation: dm.hint,
                suggested_allkey_name: dm.suggested_key.map(str::to_string),
            });
        }
    }

    fn check_jpeg_bytes(&mut self, commit: Option<&str>, rel_path: &str, bytes: &[u8]) {
        let info = inspect_jpeg_bytes(bytes);
        if info.has_gps {
            let detail = if info.has_gps_coordinates {
                "JPEG EXIF GPS Tag 0x8825 (latitude/longitude coordinates present)"
            } else {
                "JPEG EXIF GPS Tag 0x8825 present"
            };
            self.push(Finding {
                layer: 3,
                rule_id: "file.jpeg_exif_gps".to_string(),
                title: "JPEG Image Contains GPS EXIF Location Metadata".to_string(),
                severity: Severity::High,
                commit: commit.map(str::to_string),
                file: rel_path.to_string(),
                line: None,
                redacted: detail.to_string(),
                remediation: format!(
                    "Strip EXIF metadata losslessly: `safepush strip-exif {}`, then re-stage/amend.",
                    rel_path
                ),
                suggested_allkey_name: None,
            });
        }
    }

    fn check_commit_emails(&mut self, meta: &CommitMeta, profile: &Profile) {
        if let Some(pm) = check_commit_email(&meta.author_email, profile) {
            self.push(Finding {
                layer: 2,
                rule_id: pm.rule_id.to_string(),
                title: pm.title.to_string(),
                severity: pm.severity,
                commit: Some(meta.sha.clone()),
                file: "<commit-author>".to_string(),
                line: None,
                redacted: pm.redacted,
                remediation: pm.hint,
                suggested_allkey_name: None,
            });
        }
        if !meta.committer_email.eq_ignore_ascii_case(&meta.author_email) {
            if let Some(pm) = check_commit_email(&meta.committer_email, profile) {
                self.push(Finding {
                    layer: 2,
                    rule_id: pm.rule_id.to_string(),
                    title: pm.title.to_string(),
                    severity: pm.severity,
                    commit: Some(meta.sha.clone()),
                    file: "<commit-committer>".to_string(),
                    line: None,
                    redacted: pm.redacted,
                    remediation: pm.hint,
                    suggested_allkey_name: None,
                });
            }
        }
    }
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    let check_len = bytes.len().min(8192);
    bytes[..check_len].contains(&0)
}

fn scan_unified_diff(
    diff_text: &str,
    commit: Option<&str>,
    profile: &Profile,
    ignores: &IgnoreRules,
    col: &mut Collector,
) {
    let mut current_file: Option<String> = None;
    let mut current_line: usize = 0;

    for raw_line in diff_text.lines() {
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                current_file = None;
            } else {
                let path = trimmed.strip_prefix("b/").unwrap_or(trimmed);
                let norm = normalize_rel_path(path);
                if ignores.is_ignored(&norm) {
                    current_file = None;
                } else {
                    current_file = Some(norm);
                }
            }
            continue;
        }
        if raw_line.starts_with("--- ") || raw_line.starts_with("diff --git ") {
            continue;
        }
        if raw_line.starts_with("@@ ") {
            if let Some(new_start) = parse_hunk_new_start(raw_line) {
                current_line = new_start;
            }
            continue;
        }
        let Some(ref file) = current_file else {
            continue;
        };
        if let Some(added) = raw_line.strip_prefix('+') {
            col.scan_text_line(commit, file, current_line.max(1), added, profile);
            current_line += 1;
        } else if raw_line.starts_with(' ') {
            current_line += 1;
        }
    }
}

fn parse_hunk_new_start(header: &str) -> Option<usize> {
    // Format: @@ -old_start,old_count +new_start,new_count @@
    let plus_idx = header.find('+')?;
    let rest = &header[plus_idx + 1..];
    let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num_str.parse::<usize>().ok()
}

fn should_skip_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | ".venv" | "__pycache__" | ".next" | ".turbo"
    )
}

pub fn scan_path(target: &Path, profile: &Profile) -> Result<ScanReport, String> {
    let start = Instant::now();
    let mut col = Collector::default();

    let base_dir = if target.is_dir() {
        target.to_path_buf()
    } else {
        target.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    };
    let ignores = IgnoreRules::load_from_dir(&base_dir);

    if target.is_file() {
        let rel = target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_string();
        if !ignores.is_ignored(&rel) {
            scan_single_disk_file(target, &rel, profile, &mut col);
        }
    } else {
        let walker = WalkDir::new(target).into_iter().filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                if let Some(name) = e.file_name().to_str() {
                    if should_skip_dir_name(name) {
                        return false;
                    }
                }
            }
            true
        });

        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(target)
                .unwrap_or(path)
                .to_string_lossy()
                .to_string();
            let norm = normalize_rel_path(&rel);
            if ignores.is_ignored(&norm) {
                continue;
            }
            scan_single_disk_file(path, &norm, profile, &mut col);
        }
    }

    Ok(ScanReport::build(
        format!("path:{}", target.display()),
        start.elapsed().as_millis(),
        col.commits_scanned,
        col.files_scanned,
        col.findings,
    ))
}

fn scan_single_disk_file(path: &Path, rel_path: &str, profile: &Profile, col: &mut Collector) {
    col.files_scanned += 1;
    col.check_file_path(None, rel_path, profile);

    let Ok(bytes) = fs::read(path) else {
        return;
    };

    if is_jpeg_filename(rel_path) || (bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8) {
        col.check_jpeg_bytes(None, rel_path, &bytes);
        return;
    }

    if bytes.len() > MAX_TEXT_SCAN_BYTES || is_probably_binary(&bytes) {
        return;
    }

    let text = String::from_utf8_lossy(&bytes);
    for (idx, line) in text.lines().enumerate() {
        col.scan_text_line(None, rel_path, idx + 1, line, profile);
    }
}

pub fn scan_staged(cwd: Option<&Path>, profile: &Profile) -> Result<ScanReport, String> {
    let start = Instant::now();
    let root = repo_root(cwd).ok_or_else(|| "Not inside a Git repository".to_string())?;
    let ignores = IgnoreRules::load_from_dir(&root);
    let mut col = Collector::default();

    // Check effective Git user.email before commit
    if let Some(email) = get_effective_user_email(Some(&root)) {
        if let Some(pm) = check_commit_email(&email, profile) {
            col.push(Finding {
                layer: 2,
                rule_id: pm.rule_id.to_string(),
                title: pm.title.to_string(),
                severity: pm.severity,
                commit: None,
                file: "<git-config:user.email>".to_string(),
                line: None,
                redacted: pm.redacted,
                remediation: pm.hint,
                suggested_allkey_name: None,
            });
        }
    }

    // Check staged file names & staged JPEG EXIF GPS
    let name_status = run_git_text(Some(&root), &["diff", "--cached", "--name-status"])?;
    for line in name_status.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split('\t');
        let status = parts.next().unwrap_or("");
        if status.starts_with('D') {
            continue;
        }
        let path = parts.last().unwrap_or("").trim();
        if path.is_empty() {
            continue;
        }
        let norm = normalize_rel_path(path);
        if ignores.is_ignored(&norm) {
            continue;
        }
        col.files_scanned += 1;
        col.check_file_path(None, &norm, profile);

        if is_jpeg_filename(&norm) {
            if let Ok(blob) = read_staged_blob(Some(&root), &norm) {
                col.check_jpeg_bytes(None, &norm, &blob);
            }
        }
    }

    // Scan staged added lines
    let diff = run_git_text(
        Some(&root),
        &["diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"],
    )?;
    scan_unified_diff(&diff, None, profile, &ignores, &mut col);

    Ok(ScanReport::build(
        "staged",
        start.elapsed().as_millis(),
        col.commits_scanned,
        col.files_scanned,
        col.findings,
    ))
}

fn scan_commit_list(
    root: &Path,
    commits: &[CommitMeta],
    profile: &Profile,
    ignores: &IgnoreRules,
    col: &mut Collector,
) -> Result<(), String> {
    for meta in commits {
        col.commits_scanned += 1;
        col.check_commit_emails(meta, profile);

        if let Ok(changes) = commit_raw_changes(Some(root), &meta.sha) {
            for ch in changes {
                if ch.status.starts_with('D') {
                    continue;
                }
                let norm = normalize_rel_path(&ch.path);
                if ignores.is_ignored(&norm) {
                    continue;
                }
                col.files_scanned += 1;
                col.check_file_path(Some(&meta.sha), &norm, profile);

                if is_jpeg_filename(&norm) && !is_zero_sha(&ch.new_oid) {
                    if let Ok(blob) = read_git_blob(Some(root), &ch.new_oid) {
                        col.check_jpeg_bytes(Some(&meta.sha), &norm, &blob);
                    }
                }
            }
        }

        if let Ok(patch) = commit_patch(Some(root), &meta.sha) {
            scan_unified_diff(&patch, Some(&meta.sha), profile, ignores, col);
        }
    }
    Ok(())
}

fn scan_tracked_tree(
    root: &Path,
    rev: &str,
    profile: &Profile,
    ignores: &IgnoreRules,
    col: &mut Collector,
) {
    let Ok(entries) = list_tree_files(Some(root), rev) else {
        return;
    };
    for (oid, path) in entries {
        let norm = normalize_rel_path(&path);
        if ignores.is_ignored(&norm) {
            continue;
        }
        col.check_file_path(None, &norm, profile);
        if is_jpeg_filename(&norm) {
            if let Ok(blob) = read_git_blob(Some(root), &oid) {
                col.check_jpeg_bytes(None, &norm, &blob);
            }
        }
    }
}

pub fn scan_history(cwd: Option<&Path>, profile: &Profile) -> Result<ScanReport, String> {
    let start = Instant::now();
    let root = repo_root(cwd).ok_or_else(|| "Not inside a Git repository".to_string())?;
    let ignores = IgnoreRules::load_from_dir(&root);
    let mut col = Collector::default();

    let commits = list_commits(Some(&root), &["HEAD"])?;
    scan_commit_list(&root, &commits, profile, &ignores, &mut col)?;
    scan_tracked_tree(&root, "HEAD", profile, &ignores, &mut col);

    Ok(ScanReport::build(
        "history",
        start.elapsed().as_millis(),
        col.commits_scanned,
        col.files_scanned,
        col.findings,
    ))
}

pub fn scan_range(cwd: Option<&Path>, range: &str, profile: &Profile) -> Result<ScanReport, String> {
    let start = Instant::now();
    let root = repo_root(cwd).ok_or_else(|| "Not inside a Git repository".to_string())?;
    let ignores = IgnoreRules::load_from_dir(&root);
    let mut col = Collector::default();

    let commits = list_commits(Some(&root), &[range])?;
    scan_commit_list(&root, &commits, profile, &ignores, &mut col)?;

    Ok(ScanReport::build(
        format!("range:{}", range),
        start.elapsed().as_millis(),
        col.commits_scanned,
        col.files_scanned,
        col.findings,
    ))
}

#[derive(Debug, Clone)]
pub struct PushRefUpdate {
    pub local_ref: String,
    pub local_sha: String,
    pub remote_ref: String,
    pub remote_sha: String,
}

pub fn parse_pre_push_stdin(stdin_text: &str) -> Vec<PushRefUpdate> {
    let mut updates = Vec::new();
    for line in stdin_text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 {
            updates.push(PushRefUpdate {
                local_ref: parts[0].to_string(),
                local_sha: parts[1].to_string(),
                remote_ref: parts[2].to_string(),
                remote_sha: parts[3].to_string(),
            });
        }
    }
    updates
}

pub fn scan_pre_push_updates(
    cwd: Option<&Path>,
    updates: &[PushRefUpdate],
    profile: &Profile,
) -> Result<ScanReport, String> {
    let start = Instant::now();
    let root = repo_root(cwd).ok_or_else(|| "Not inside a Git repository".to_string())?;
    let ignores = IgnoreRules::load_from_dir(&root);
    let mut col = Collector::default();
    let mut seen_commits = HashSet::new();
    let mut first_push_detected = false;

    for u in updates {
        // Branch/tag deletion: local_sha is all zeros -> nothing to scan
        if is_zero_sha(&u.local_sha) {
            continue;
        }

        if is_zero_sha(&u.remote_sha) {
            // New repository or brand-new remote branch first push:
            // Scan COMPLETE history from commit #1 to local_sha + all tracked files + commit emails!
            first_push_detected = true;
            let commits = list_commits(Some(&root), &[&u.local_sha])?;
            let unique: Vec<CommitMeta> = commits
                .into_iter()
                .filter(|c| seen_commits.insert(c.sha.clone()))
                .collect();
            scan_commit_list(&root, &unique, profile, &ignores, &mut col)?;
            scan_tracked_tree(&root, &u.local_sha, profile, &ignores, &mut col);
        } else {
            // Incremental push: only scan <remote_sha>..<local_sha>
            let range = format!("{}..{}", u.remote_sha, u.local_sha);
            let commits = match list_commits(Some(&root), &[&range]) {
                Ok(c) => c,
                Err(_) => {
                    // Fallback if remote_sha is not locally reachable (e.g. shallow/force-push edge)
                    list_commits(Some(&root), &[&u.local_sha])?
                }
            };
            let unique: Vec<CommitMeta> = commits
                .into_iter()
                .filter(|c| seen_commits.insert(c.sha.clone()))
                .collect();
            scan_commit_list(&root, &unique, profile, &ignores, &mut col)?;
        }
    }

    // If pre-push invoked with empty stdin (e.g. manual test), do not error; return pass.
    let mode = if first_push_detected {
        "pre-push:initial-full-history"
    } else {
        "pre-push:incremental"
    };

    let _ = git::ZERO_SHA;
    Ok(ScanReport::build(
        mode,
        start.elapsed().as_millis(),
        col.commits_scanned,
        col.files_scanned,
        col.findings,
    ))
}
