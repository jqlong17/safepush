use crate::rules::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub layer: u8,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub redacted: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_allkey_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub mode: String,
    pub passed: bool,
    pub duration_ms: u128,
    pub commits_scanned: usize,
    pub files_scanned: usize,
    pub findings_count: usize,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allkey_suggestions: Vec<String>,
}

impl ScanReport {
    pub fn build(
        mode: impl Into<String>,
        duration_ms: u128,
        commits_scanned: usize,
        files_scanned: usize,
        findings: Vec<Finding>,
    ) -> Self {
        let mut keys = BTreeSet::new();
        for f in &findings {
            if let Some(k) = &f.suggested_allkey_name {
                keys.insert(k.clone());
            }
        }
        let allkey_suggestions: Vec<String> = keys
            .into_iter()
            .map(|k| format!("allkey set {}", k))
            .collect();
        let findings_count = findings.len();
        Self {
            mode: mode.into(),
            passed: findings_count == 0,
            duration_ms,
            commits_scanned,
            files_scanned,
            findings_count,
            findings,
            allkey_suggestions,
        }
    }
}

pub fn format_human_report(report: &ScanReport, hook_context: Option<&str>) -> String {
    let mut out = String::new();
    if report.passed {
        if hook_context.is_none() {
            out.push_str(&format!(
                "safepush PASS [{}] — 0 issues found (commits: {}, files: {}, {} ms)\n",
                report.mode, report.commits_scanned, report.files_scanned, report.duration_ms
            ));
        }
        return out;
    }

    let action = hook_context.unwrap_or("scan");
    out.push_str(&format!(
        "\n[safepush] BLOCKED {} — {} issue(s) detected ({} ms)\n",
        action, report.findings_count, report.duration_ms
    ));
    out.push_str("========================================================================\n");

    for (idx, f) in report.findings.iter().enumerate() {
        let sev = match f.severity {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
        };
        let loc = match (&f.commit, f.line) {
            (Some(c), Some(l)) => format!("{} @ {}:{}", short_sha(c), f.file, l),
            (Some(c), None) => format!("{} @ {}", short_sha(c), f.file),
            (None, Some(l)) => format!("{}:{}", f.file, l),
            (None, None) => f.file.clone(),
        };
        out.push_str(&format!(
            "{}. [L{}][{}] {} ({})\n",
            idx + 1,
            f.layer,
            sev,
            f.title,
            f.rule_id
        ));
        out.push_str(&format!("   Location : {}\n", loc));
        out.push_str(&format!("   Match    : {}\n", f.redacted));
        out.push_str(&format!("   Fix      : {}\n", f.remediation));
    }

    out.push_str("------------------------------------------------------------------------\n");
    if !report.allkey_suggestions.is_empty() {
        out.push_str("Recommended zero-plaintext workflow with `allkey` (https://github.com/jqlong17/allkey):\n");
        for cmd in &report.allkey_suggestions {
            out.push_str(&format!("  1) Store secret encrypted : {}\n", cmd));
        }
        out.push_str("  2) Run without plaintext  : allkey run -- <your-command>\n");
        out.push_str("  3) Clean Git history      : remove the secret from file/commit, amend or interactive rebase, then push again.\n");
    } else {
        out.push_str("Remediation checklist:\n");
        out.push_str("  - Fix the flagged files/commits above (or strip EXIF via `safepush strip-exif <file>`).\n");
        out.push_str("  - For verified false positives on a line, append `# safepush:ignore` or add path to `.safepushignore`.\n");
    }
    out.push_str("========================================================================\n");
    out
}

fn short_sha(sha: &str) -> &str {
    if sha.len() > 8 {
        &sha[..8]
    } else {
        sha
    }
}
