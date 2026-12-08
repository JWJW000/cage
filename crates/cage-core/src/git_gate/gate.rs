use super::PreCommitGateReport;
use crate::guard::{append_guard_event, GuardDecision, GuardEvent};
use crate::Result;
use chrono::Utc;
use std::path::Path;

/// Fast pre-commit secret guardrail gate (<50ms typical):
/// hard-blocks staged secrets, multi-line PEM private keys, and forbidden credential files.
pub fn run_pre_commit_gate(repo_path: &str) -> Result<PreCommitGateReport> {
    let t0 = std::time::Instant::now();
    let root = super::resolve_gate_repo_root(Path::new(repo_path))?;
    let (secrets, _) = super::scan::scan_git_diff_secrets_resolved(&root, true, None)?;

    let mut blocked_reasons: Vec<String> = Vec::new();
    if !secrets.findings.is_empty() {
        blocked_reasons.push(format!(
            "暂存区检测到 {} 项敏感密钥或禁止提交文件",
            secrets.findings.len()
        ));
    }

    let passed = blocked_reasons.is_empty();
    if !passed {
        let excerpt = secrets
            .findings
            .first()
            .map(|f| format!("{}:{} ({})", f.file, f.line, f.label))
            .unwrap_or_else(|| root.display().to_string());
        let _ = append_guard_event(&GuardEvent {
            timestamp: Utc::now(),
            tool_name: "Git:pre-commit".into(),
            decision: GuardDecision::Block,
            rule_id: Some("CAGE-GATE".into()),
            reason: blocked_reasons.join("；"),
            excerpt,
        });
    }

    Ok(PreCommitGateReport {
        repo_path: root.display().to_string(),
        passed,
        blocked_reasons,
        warnings: Vec::new(),
        secret_findings: secrets.findings,
        latency_ms: t0.elapsed().as_millis() as u64,
    })
}
