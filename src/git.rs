use std::path::{Path, PathBuf};
use std::process::Command;

pub const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

pub fn run_git(cwd: Option<&Path>, args: &[&str]) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.quotepath=false"]);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Failed to execute git {:?}: {}", args, e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("git {:?} failed: {}", args, stderr));
    }
    Ok(out.stdout)
}

pub fn run_git_text(cwd: Option<&Path>, args: &[&str]) -> Result<String, String> {
    let bytes = run_git(cwd, args)?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

pub fn repo_root(cwd: Option<&Path>) -> Option<PathBuf> {
    let out = run_git_text(cwd, &["rev-parse", "--show-toplevel"]).ok()?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

pub fn git_common_dir(cwd: Option<&Path>) -> Option<PathBuf> {
    let out = run_git_text(cwd, &["rev-parse", "--git-common-dir"]).ok()?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        Some(p)
    } else {
        let base = cwd
            .map(Path::to_path_buf)
            .or_else(|| std::env::current_dir().ok())?;
        Some(base.join(p))
    }
}

pub fn get_global_config(key: &str) -> Option<String> {
    let out = run_git_text(None, &["config", "--global", "--get", key]).ok()?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn set_global_config(key: &str, value: &str) -> Result<(), String> {
    run_git(None, &["config", "--global", key, value])?;
    Ok(())
}

pub fn unset_global_config(key: &str) -> Result<(), String> {
    let mut cmd = Command::new("git");
    cmd.args(["config", "--global", "--unset-all", key]);
    let out = cmd
        .output()
        .map_err(|e| format!("Failed to unset git config {}: {}", key, e))?;
    // Exit code 5 means key wasn't present, which is fine
    if !out.status.success() && out.status.code() != Some(5) {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("git config --global --unset-all {} failed: {}", key, stderr));
    }
    Ok(())
}

pub fn get_effective_user_email(cwd: Option<&Path>) -> Option<String> {
    let out = run_git_text(cwd, &["config", "--get", "user.email"]).ok()?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn set_repo_config(cwd: &Path, key: &str, value: &str) -> Result<(), String> {
    run_git(Some(cwd), &["config", key, value])?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CommitMeta {
    pub sha: String,
    pub author_email: String,
    pub committer_email: String,
}

pub fn list_commits(cwd: Option<&Path>, rev_args: &[&str]) -> Result<Vec<CommitMeta>, String> {
    let mut args = vec!["log", "--format=%H%x00%ae%x00%ce"];
    args.extend_from_slice(rev_args);
    let out = run_git_text(cwd, &args)?;
    let mut commits = Vec::new();
    for line in out.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split('\0');
        let sha = parts.next().unwrap_or("").trim().to_string();
        let author_email = parts.next().unwrap_or("").trim().to_string();
        let committer_email = parts.next().unwrap_or("").trim().to_string();
        if !sha.is_empty() {
            commits.push(CommitMeta {
                sha,
                author_email,
                committer_email,
            });
        }
    }
    Ok(commits)
}

#[derive(Debug, Clone)]
pub struct RawTreeChange {
    pub status: String,
    pub new_oid: String,
    pub path: String,
}

pub fn commit_raw_changes(cwd: Option<&Path>, sha: &str) -> Result<Vec<RawTreeChange>, String> {
    let out = run_git_text(
        cwd,
        &[
            "diff-tree",
            "--root",
            "--no-commit-id",
            "-r",
            "--raw",
            "--no-abbrev",
            sha,
        ],
    )?;
    let mut changes = Vec::new();
    for line in out.lines() {
        if !line.starts_with(':') {
            continue;
        }
        let Some((meta, path_part)) = line.split_once('\t') else {
            continue;
        };
        let fields: Vec<&str> = meta.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let new_oid = fields[3].to_string();
        let status = fields[4].to_string();
        // For renames/copies (`R100\told\tnew`), take the destination path
        let path = path_part.rsplit('\t').next().unwrap_or(path_part).to_string();
        changes.push(RawTreeChange {
            status,
            new_oid,
            path,
        });
    }
    Ok(changes)
}

pub fn commit_patch(cwd: Option<&Path>, sha: &str) -> Result<String, String> {
    run_git_text(
        cwd,
        &[
            "diff-tree",
            "--root",
            "--no-commit-id",
            "-p",
            "--unified=0",
            "--no-color",
            "--no-ext-diff",
            sha,
        ],
    )
}

pub fn read_git_blob(cwd: Option<&Path>, oid: &str) -> Result<Vec<u8>, String> {
    run_git(cwd, &["cat-file", "blob", oid])
}

pub fn read_staged_blob(cwd: Option<&Path>, rel_path: &str) -> Result<Vec<u8>, String> {
    let spec = format!(":{}", rel_path);
    run_git(cwd, &["show", &spec])
}

pub fn list_tree_files(cwd: Option<&Path>, rev: &str) -> Result<Vec<(String, String)>, String> {
    let out = run_git_text(cwd, &["ls-tree", "-r", "--full-tree", rev])?;
    let mut files = Vec::new();
    for line in out.lines() {
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let fields: Vec<&str> = meta.split_whitespace().collect();
        if fields.len() >= 3 && fields[1] == "blob" {
            files.push((fields[2].to_string(), path.to_string()));
        }
    }
    Ok(files)
}

pub fn is_zero_sha(sha: &str) -> bool {
    let t = sha.trim();
    !t.is_empty() && t.chars().all(|c| c == '0')
}
