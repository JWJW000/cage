use crate::audit::Severity;
use crate::skills_guard::RepoTrustFinding;
use serde::{Deserialize, Serialize};

mod gate;
mod helpers;
mod ignore;
mod scan;

#[cfg(test)]
mod tests;

pub(super) const MAX_CAGEIGNORE_BYTES: u64 = 64 * 1024;
pub(super) const MAX_UNTRACKED_SCAN_BYTES: usize = 512 * 1024;
pub(super) const MAX_MEMORY_DOC_SCAN_BYTES: usize = 1024 * 1024;
pub(super) const MAX_STAGED_TRUST_BLOB_BYTES: usize = 1024 * 1024;
pub(super) const MAX_GIT_DIFF_BYTES: usize = 16 * 1024 * 1024;

pub(super) use crate::system::safe_git_cmd;

pub(super) fn resolve_gate_repo_root(repo_path: &std::path::Path) -> crate::Result<std::path::PathBuf> {
    let canon = std::fs::canonicalize(repo_path).unwrap_or_else(|_| repo_path.to_path_buf());
    if !canon.is_dir() {
        return Err(crate::CageError::NotFound(format!(
            "仓库目录不存在：{}",
            canon.display()
        )));
    }
    Ok(crate::system::resolve_git_toplevel_checked(&canon)?.unwrap_or(canon))
}

pub(crate) use gate::{audit_staged_repo_trust_report, read_staged_policy_blob};
pub use gate::run_pre_commit_gate;
pub(crate) use ignore::is_forbidden_credential_file;
pub use scan::scan_git_diff_secrets;
pub(crate) use scan::scan_working_tree_secrets;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedSecretFinding {
    pub file: String,
    pub line: usize,
    pub rule_id: String,
    pub label: String,
    pub severity: Severity,
    pub masked_preview: String,
    pub kind: String, // "secret_diff" | "forbidden_file" | "pem_block"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedSecretsReport {
    pub repo_path: String,
    pub mode: String, // "staged" | "<base_ref>"
    pub scanned_files: usize,
    pub skipped_ignored_files: usize,
    pub findings: Vec<StagedSecretFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokenMemoryRef {
    pub doc_path: String,
    pub broken_target: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreCommitGateReport {
    pub repo_path: String,
    pub passed: bool,
    pub blocked_reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub secret_findings: Vec<StagedSecretFinding>,
    pub critical_trust_findings: Vec<RepoTrustFinding>,
    pub broken_memory_refs: Vec<BrokenMemoryRef>,
    pub latency_ms: u64,
}

