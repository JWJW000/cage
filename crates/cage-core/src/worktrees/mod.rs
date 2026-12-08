use discover::discover_repo_roots;
use crate::ports::{scan_ports, PortEntry};
use crate::sessions::{scan_live_sessions_cached, LiveAgentSession};
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeSessionBadge {
    pub id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub state: String,
    pub pid: Option<u32>,
    pub last_tool: Option<String>,
    pub session_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreePortBadge {
    pub port: u16,
    pub framework: String,
    pub pid: u32,
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeItem {
    pub path: String,
    pub name: String,
    pub branch: String,
    pub head_short: String,
    #[serde(default)]
    pub base_branch: String,
    #[serde(default)]
    pub ahead_count: usize,
    #[serde(default)]
    pub behind_count: usize,
    pub is_main: bool,
    pub is_detached: bool,
    pub is_locked: bool,
    pub is_prunable: bool,
    pub is_merged: bool,
    pub is_stale_clean: bool,
    pub dirty_files: Vec<String>,
    pub dirty_count: usize,
    #[serde(default)]
    pub colliding_files: Vec<String>,
    pub missing_env_files: Vec<String>,
    pub bloat_bytes: u64,
    pub last_commit_at: Option<String>,
    pub active_sessions: Vec<WorktreeSessionBadge>,
    pub active_ports: Vec<WorktreePortBadge>,
    pub safe_to_prune: bool,
    pub prune_block_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeCollision {
    pub repo_name: String,
    pub repo_common_dir: String,
    /// "critical" | "high" | "medium"
    pub severity: String,
    /// "same_file" | "semantic_dependency"
    pub kind: String,
    pub file_path: String,
    pub related_file_path: Option<String>,
    pub worktrees: Vec<String>,
    #[serde(default)]
    pub worktree_paths: Vec<String>,
    pub agents: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeRepoGroup {
    pub repo_name: String,
    pub common_dir: String,
    pub main_worktree_path: String,
    pub worktrees: Vec<WorktreeItem>,
    pub collisions: Vec<WorktreeCollision>,
    pub total_bloat_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeRadarReport {
    pub generated_at: DateTime<Utc>,
    pub total_repos: usize,
    pub multi_worktree_repos: usize,
    pub total_worktrees: usize,
    pub collision_count: usize,
    pub critical_collisions: usize,
    pub missing_env_count: usize,
    pub prunable_count: usize,
    pub total_bloat_bytes: u64,
    pub repos: Vec<WorktreeRepoGroup>,
    pub collisions: Vec<WorktreeCollision>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreePruneResult {
    pub ok: bool,
    pub path: String,
    pub dry_run: bool,
    pub message: String,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedPorcelainWorktree {
    pub(super) path: PathBuf,
    head: String,
    pub(super) branch: String,
    is_detached: bool,
    is_bare: bool,
    is_locked: bool,
    is_prunable: bool,
}

pub(super) fn git_safe_cmd(dir: &Path) -> Command {
    let mut cmd = crate::system::safe_git_cmd(dir);
    cmd.env("GIT_LITERAL_PATHSPECS", "1")
        .args(["-c", "diff.external=", "-c", "core.pager=cat"]);
    cmd
}

pub(super) fn git_safe_worktree_cmd(dir: &Path) -> Result<Command> {
    let mut cmd = crate::system::safe_git_worktree_cmd(dir)?;
    cmd.env("GIT_LITERAL_PATHSPECS", "1")
        .args(["-c", "diff.external=", "-c", "core.pager=cat"]);
    Ok(cmd)
}

pub(super) fn canonical_path_buf(p: &Path) -> PathBuf {
    crate::system::canonicalize_deepest_existing(p).unwrap_or_else(|| p.to_path_buf())
}

pub(super) fn common_dir_owns_linked_worktree(common_canon: &Path, top_canon: &Path) -> bool {
    let worktrees_dir = common_canon.join("worktrees");
    let Ok(wt_meta) = fs::symlink_metadata(&worktrees_dir) else {
        return false;
    };
    if wt_meta.file_type().is_symlink() || !wt_meta.is_dir() {
        return false;
    }
    let expected_dot_git = top_canon.join(".git");
    let Ok(entries) = fs::read_dir(&worktrees_dir) else {
        return false;
    };
    for ent in entries.flatten().take(256) {
        let gitdir_file = ent.path().join("gitdir");
        let Some(raw) = crate::system::read_file_capped_nofollow(&gitdir_file, 8192) else {
            continue;
        };
        let target = raw.trim();
        if target.is_empty() {
            continue;
        }
        let target_path = PathBuf::from(target);
        let abs = if target_path.is_absolute() {
            target_path
        } else {
            ent.path().join(target_path)
        };
        if let Ok(canon) = fs::canonicalize(&abs) {
            if canon == expected_dot_git {
                return true;
            }
        }
    }
    false
}

fn common_dir_owns_configured_worktree(common_canon: &Path, top_canon: &Path) -> bool {
    let config_path = common_canon.join("config");
    let Some(content) = crate::system::read_file_capped_nofollow(&config_path, 64 * 1024) else {
        return false;
    };
    let mut in_core = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_core = line[1..line.len() - 1].trim().eq_ignore_ascii_case("core");
            continue;
        }
        if !in_core {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("worktree") {
            continue;
        }
        let val = v.trim().trim_matches('"');
        if val.is_empty() || val.contains(['\0', '\r']) {
            continue;
        }
        let p = PathBuf::from(val);
        let abs = if p.is_absolute() {
            p
        } else {
            common_canon.join(p)
        };
        if fs::canonicalize(&abs).is_ok_and(|c| c == top_canon) {
            return true;
        }
    }
    false
}

fn resolve_verified_commondir(git_dir: &Path) -> Option<PathBuf> {
    let gd_meta = fs::symlink_metadata(git_dir).ok()?;
    if gd_meta.file_type().is_symlink() || !gd_meta.is_dir() {
        return None;
    }
    let commondir_file = git_dir.join("commondir");
    if let Ok(cm_meta) = fs::symlink_metadata(&commondir_file) {
        if cm_meta.file_type().is_symlink() || !cm_meta.is_file() {
            return None;
        }
        let rel = crate::system::read_file_capped_nofollow(&commondir_file, 8192)?;
        let rel_trimmed = rel.lines().next().unwrap_or("").trim();
        if rel_trimmed.is_empty() || rel_trimmed.contains(['\0', '\r']) {
            return None;
        }
        let p = PathBuf::from(rel_trimmed);
        let abs = if p.is_absolute() { p } else { git_dir.join(p) };
        let abs_meta = fs::symlink_metadata(&abs).ok()?;
        if abs_meta.file_type().is_symlink() || !abs_meta.is_dir() {
            return None;
        }
        return fs::canonicalize(&abs).ok();
    }
    fs::canonicalize(git_dir).ok()
}

pub(crate) fn git_common_dir(dir: &Path) -> Option<PathBuf> {
    let dir_canon = fs::canonicalize(dir).ok()?;
    let dot_git = dir_canon.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&dot_git) {
        if meta.file_type().is_symlink() {
            return None;
        }
        if meta.is_dir()
            && (dot_git.join("HEAD").is_file() || dot_git.join("commondir").is_file())
        {
            let common = resolve_verified_commondir(&dot_git)?;
            if common.starts_with(&dir_canon) {
                return Some(common);
            }
            return None;
        }
        if meta.is_file() && meta.len() <= 8192 {
            let raw = crate::system::read_file_capped_nofollow(&dot_git, 8192)?;
            let rest = raw.lines().next().and_then(|l| l.trim().strip_prefix("gitdir:"))?;
            let gd_raw = rest.trim();
            if gd_raw.is_empty() || gd_raw.contains(['\0', '\r']) {
                return None;
            }
            let gd_p = PathBuf::from(gd_raw);
            let gd_abs = if gd_p.is_absolute() {
                gd_p
            } else {
                dir_canon.join(gd_p)
            };
            let common = resolve_verified_commondir(&gd_abs)?;
            if common.starts_with(&dir_canon)
                || common_dir_owns_linked_worktree(&common, &dir_canon)
                || common_dir_owns_configured_worktree(&common, &dir_canon)
            {
                return Some(common);
            }
            return None;
        }
        return None;
    }

    let top_canon = crate::system::resolve_git_toplevel(&dir_canon)?;
    if top_canon == dir_canon || !dir_canon.starts_with(&top_canon) {
        return None;
    }
    git_common_dir(&top_canon)
}

pub(super) fn list_porcelain_worktrees(repo_dir: &Path) -> Vec<ParsedPorcelainWorktree> {
    let Ok(out) = git_safe_cmd(repo_dir)
        .args(["-c", "core.quotePath=false", "worktree", "list", "--porcelain"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    let mut cur: Option<ParsedPorcelainWorktree> = None;

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            if let Some(item) = cur.take() {
                if !item.is_bare {
                    items.push(item);
                }
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("worktree ") {
            if let Some(item) = cur.take() {
                if !item.is_bare {
                    items.push(item);
                }
            }
            cur = Some(ParsedPorcelainWorktree {
                path: canonical_path_buf(Path::new(rest.trim())),
                head: String::new(),
                branch: String::new(),
                is_detached: false,
                is_bare: false,
                is_locked: false,
                is_prunable: false,
            });
        } else if let Some(ref mut item) = cur {
            if let Some(h) = t.strip_prefix("HEAD ") {
                item.head = h.trim().to_string();
            } else if let Some(b) = t.strip_prefix("branch ") {
                let clean = b
                    .trim()
                    .strip_prefix("refs/heads/")
                    .unwrap_or(b.trim())
                    .to_string();
                item.branch = clean;
            } else if t == "detached" {
                item.is_detached = true;
            } else if t == "bare" {
                item.is_bare = true;
            } else if t == "locked" || t.starts_with("locked ") {
                item.is_locked = true;
            } else if t == "prunable" || t.starts_with("prunable ") {
                item.is_prunable = true;
            }
        }
    }
    if let Some(item) = cur.take() {
        if !item.is_bare {
            items.push(item);
        }
    }
    items
}

pub(super) fn parse_porcelain_z(stdout: &[u8], include_rename_old: bool) -> Vec<String> {
    let mut files = Vec::new();
    let mut iter = stdout.split(|&b| b == 0);
    while let Some(rec_bytes) = iter.next() {
        if rec_bytes.is_empty() {
            continue;
        }
        let rec = String::from_utf8_lossy(rec_bytes);
        if rec.len() < 4 {
            continue;
        }
        let xy = &rec[..2];
        let first = rec[3..].trim_start_matches("./").to_string();
        if !first.is_empty() && !files.contains(&first) {
            files.push(first);
        }
        let is_rename_or_copy = xy.starts_with('R')
            || xy.starts_with('C')
            || xy.ends_with('R')
            || xy.ends_with('C');
        if is_rename_or_copy {
            if let Some(old_bytes) = iter.next() {
                if include_rename_old {
                    let old_path = String::from_utf8_lossy(old_bytes)
                        .trim_start_matches("./")
                        .to_string();
                    if !old_path.is_empty() && !files.contains(&old_path) {
                        files.push(old_path);
                    }
                }
            }
        }
    }
    files
}

pub(super) fn collect_dirty_files(wt_dir: &Path) -> Vec<String> {
    let Ok(mut cmd) = git_safe_worktree_cmd(wt_dir) else {
        return Vec::new();
    };
    let Ok(out) = cmd
        .args(["status", "--porcelain=v1", "-z", "-unormal"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_porcelain_z(&out.stdout, false)
}

pub(super) fn collect_discard_targets(wt_dir: &Path) -> Vec<String> {
    let Ok(mut cmd) = git_safe_worktree_cmd(wt_dir) else {
        return Vec::new();
    };
    let Ok(out) = cmd
        .args(["status", "--porcelain=v1", "-z", "-uall"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_porcelain_z(&out.stdout, true)
        .into_iter()
        .filter(|rel| {
            let trimmed = rel.trim_end_matches('/');
            if trimmed == ".worktrees" || trimmed.starts_with(".worktrees/") {
                return false;
            }
            let full = wt_dir.join(trimmed);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if !meta.file_type().is_symlink()
                    && meta.is_dir()
                    && contains_nested_git_metadata(&full)
                {
                    return false;
                }
            }
            true
        })
        .collect()
}

pub(super) fn contains_nested_git_metadata(dir: &Path) -> bool {
    for entry in walkdir::WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name == ".git" || name == ".worktrees" {
                return true;
            }
        }
    }
    false
}

pub(super) fn detect_default_branch_fast(common_dir: &Path, main_dir: &Path) -> Option<String> {
    for cand in ["main", "master"] {
        if common_dir.join("refs").join("heads").join(cand).is_file() {
            return Some(cand.into());
        }
    }
    let packed_refs = common_dir.join("packed-refs");
    if let Some(text) = crate::system::read_file_capped_nofollow(&packed_refs, 512 * 1024) {
        for cand in ["main", "master"] {
            let suffix = format!(" refs/heads/{cand}");
            if text
                .lines()
                .any(|l| !l.starts_with('#') && l.trim_end().ends_with(&suffix))
            {
                return Some(cand.into());
            }
        }
    }
    detect_default_branch(main_dir)
}

fn detect_default_branch(main_dir: &Path) -> Option<String> {
    for cand in ["main", "master"] {
        let ok = git_safe_cmd(main_dir)
            .args(["rev-parse", "--verify", "--quiet", cand])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return Some(cand.into());
        }
    }
    None
}

pub(super) fn is_head_merged_into(wt_dir: &Path, default_branch: &str) -> bool {
    git_safe_cmd(wt_dir)
        .args(["merge-base", "--is-ancestor", "HEAD", default_branch])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub(super) fn last_commit_epoch(wt_dir: &Path) -> Option<i64> {
    let out = git_safe_cmd(wt_dir)
        .args(["log", "-1", "--format=%ct"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<i64>().ok()
}

pub(super) fn measure_worktree_bloat_bytes(wt_dir: &Path) -> u64 {
    let mut total = 0u64;
    for sub in ["target", "node_modules", ".venv", ".next", "dist"] {
        let p = wt_dir.join(sub);
        let is_real_dir = fs::symlink_metadata(&p)
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false);
        if !is_real_dir {
            continue;
        }
        if let Ok(out) = Command::new("du").args(["-sk", "--"]).arg(&p).output() {
            if out.status.success() {
                if let Some(kb) = String::from_utf8_lossy(&out.stdout)
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    total = total.saturating_add(kb.saturating_mul(1024));
                    continue;
                }
            }
        }
        let sz: u64 = walkdir::WalkDir::new(&p)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
            .sum();
        total = total.saturating_add(sz);
    }
    total
}

pub(super) fn longest_matching_worktree_idx_canon(
    canon: &Path,
    wt_roots: &[PathBuf],
) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (idx, root) in wt_roots.iter().enumerate() {
        if canon == root || canon.starts_with(root) {
            let depth = root.as_os_str().len();
            if best.is_none_or(|(_, best_len)| depth > best_len) {
                best = Some((idx, depth));
            }
        }
    }
    best.map(|(i, _)| i)
}



mod create;
mod diff;
mod discover;
pub(crate) mod dispatch;
mod land;
mod ops;
mod radar;

#[cfg(test)]
mod tests;

pub use create::{
    create_agent_worktree, preview_create_agent_worktree, WorktreeCreateOptions,
    WorktreeCreateResult,
};
pub use diff::{
    compare_worktree_file, inspect_worktree_diff, WorktreeCommitResult, WorktreeDiffFile,
    WorktreeDiffReport, WorktreeDiscardResult, WorktreeFileCompareReport,
};
pub use dispatch::{
    dispatch_agent_worktree, slugify_task_branch, WorktreeDispatchOptions, WorktreeDispatchResult,
};
pub use land::{
    land_worktree, preview_land_worktree, sync_worktree_from_base, WorktreeCommitSummary,
    WorktreeLandOptions, WorktreeLandPreview, WorktreeLandResult, WorktreeSyncResult,
};
pub use ops::{commit_worktree, discard_worktree_changes};
pub use radar::{prune_worktree, scan_worktrees, scan_worktrees_with_live};
#[cfg(test)]
pub(crate) use radar::scan_worktrees_from_inputs;
