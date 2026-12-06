use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicU64;

mod git;
mod ops;

#[cfg(test)]
mod tests;

pub(super) const REF_PREFIX: &str = "refs/cage/checkpoints/";
pub(super) const MAX_DIFF_BYTES: usize = 128 * 1024;
pub(super) const MAX_SNAPSHOT_FILE_BYTES: u64 = 25 * 1024 * 1024;
pub(super) static CHECKPOINT_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) use ops::create_safety_checkpoint_skip_oversize;
pub use ops::{
    create_checkpoint, diff_checkpoint, list_checkpoints, maybe_auto_checkpoint, prune_checkpoints,
    restore_checkpoint,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointItem {
    pub id: String,
    pub ref_name: String,
    pub commit_sha: String,
    pub tree_sha: String,
    pub label: String,
    pub agent: String,
    pub branch: String,
    pub head_sha: String,
    pub changed_files: usize,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointCreateResult {
    pub created: bool,
    pub deduplicated: bool,
    pub repo_path: String,
    pub checkpoint: CheckpointItem,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointDiffResult {
    pub repo_path: String,
    pub checkpoint_id: String,
    pub label: String,
    pub changed_files: Vec<String>,
    pub additions: usize,
    pub deletions: usize,
    pub truncated: bool,
    pub patch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRestoreResult {
    pub ok: bool,
    pub dry_run: bool,
    pub repo_path: String,
    pub checkpoint_id: String,
    pub safety_checkpoint_id: Option<String>,
    pub restored_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointPruneResult {
    pub ok: bool,
    pub dry_run: bool,
    pub repo_path: String,
    pub kept_count: usize,
    pub removed_ids: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CheckpointMeta {
    pub(super) id: String,
    pub(super) label: String,
    pub(super) agent: String,
    pub(super) branch: String,
    pub(super) head_sha: String,
    pub(super) changed_files: usize,
    pub(super) created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) worktree_root: Option<String>,
}

