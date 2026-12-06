mod check;
mod render;
#[cfg(test)]
mod tests;
mod workflow;

use crate::audit::Severity;
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub use check::run_ci_check;
pub use render::{render_github_annotations, render_pr_markdown, render_sarif};
pub use workflow::init_ci_workflow;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiCheckOptions {
    pub repo_path: String,
    pub base_ref: Option<String>,
    pub staged: bool,
    pub skip_checks: Vec<String>,
    /// "critical" | "high" | "medium" | "low" (default: "high")
    pub fail_on: String,
}

impl Default for CiCheckOptions {
    fn default() -> Self {
        Self {
            repo_path: ".".into(),
            base_ref: None,
            staged: false,
            skip_checks: Vec::new(),
            fail_on: "high".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiFinding {
    pub rule_id: String,
    pub engine: String, // "secrets" | "trust" | "policy" | "impact" | "memory"
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiEngineSummary {
    pub engine: String,
    pub status: String, // "pass" | "warn" | "fail" | "skipped"
    pub finding_count: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiCheckReport {
    pub generated_at: DateTime<Utc>,
    pub repo_path: String,
    pub base_ref: Option<String>,
    pub staged: bool,
    pub fail_on: String,
    pub passed: bool,
    pub latency_ms: u64,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub engines: Vec<CiEngineSummary>,
    pub findings: Vec<CiFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiInitResult {
    pub workflow_path: String,
    pub dry_run: bool,
    pub created: bool,
    pub message: String,
    pub yaml: String,
}

pub(super) fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Info => 0,
    }
}

pub(super) fn parse_fail_on(raw: &str) -> Result<(String, u8)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "high" => Ok(("high".into(), 3)),
        "critical" => Ok(("critical".into(), 4)),
        "medium" => Ok(("medium".into(), 2)),
        "low" => Ok(("low".into(), 1)),
        other => Err(CageError::Command(format!(
            "不支持的 --fail-on 阈值 `{other}`，可选：critical | high | medium | low"
        ))),
    }
}

pub(super) fn normalize_rel_uri(root: &Path, raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    let mut candidates = vec![root.display().to_string().replace('\\', "/")];
    if let Ok(canon_root) = std::fs::canonicalize(root) {
        let cs = canon_root.display().to_string().replace('\\', "/");
        if !candidates.contains(&cs) {
            candidates.push(cs);
        }
    }
    let mut raw_variants = vec![trimmed.clone()];
    if trimmed.starts_with('/') {
        if let Ok(canon_raw) = std::fs::canonicalize(&trimmed) {
            let cs = canon_raw.display().to_string().replace('\\', "/");
            if !raw_variants.contains(&cs) {
                raw_variants.push(cs);
            }
        }
    }
    for rv in &raw_variants {
        for r in &candidates {
            let prefix = format!("{}/", r.trim_end_matches('/'));
            if let Some(stripped) = rv.strip_prefix(&prefix) {
                return stripped.trim_start_matches("./").to_string();
            }
        }
    }
    trimmed.trim_start_matches("./").to_string()
}
