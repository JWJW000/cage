mod hooks;
mod sync;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use hooks::{
    get_memory_git_hook_status, get_pre_commit_git_hook_status, install_memory_git_hook,
    install_pre_commit_git_hook, uninstall_memory_git_hook, uninstall_pre_commit_git_hook,
    uninstall_pre_commit_git_hook_with_dry_run,
};
pub(crate) use hooks::resolve_git_dir_pub;
pub use sync::{apply_canonical_rule_sync, preview_canonical_rule_sync};
pub(crate) use sync::{advance_markdown_fence, stage_canonical_rule_sync_from_body};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSyncTargetPreview {
    pub id: String,
    pub label: String,
    pub rel_path: String,
    pub exists: bool,
    pub already_synced: bool,
    pub in_sync: bool,
    /// "in_sync" | "outdated" | "create" | "merge"
    pub status: String,
    pub changed_lines: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSyncPlan {
    pub project_path: String,
    pub canonical_rel_path: String,
    pub canonical_exists: bool,
    pub canonical_line_count: usize,
    pub available_sources: Vec<String>,
    pub targets: Vec<RuleSyncTargetPreview>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryGitHookStatus {
    pub project_path: String,
    pub is_git_repo: bool,
    pub hook_path: String,
    pub installed: bool,
    pub has_other_hooks: bool,
    pub cli_bin: String,
    pub graph_report_tracked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryGitHookResult {
    pub ok: bool,
    pub installed: bool,
    pub dry_run: bool,
    pub hook_path: String,
    pub message: String,
}
