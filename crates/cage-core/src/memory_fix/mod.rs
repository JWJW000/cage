use crate::mcp_security::sha256_hex;
use crate::memory::{
    inspect_project_memory, invalidate_memory_cache, toggle_dismiss_memory_fact, PathCheck,
};
use crate::{CageError, Result};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use walkdir::WalkDir;

pub(super) static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
pub(super) static FILE_LOCK_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySuggestedFix {
    /// "path_rename" | "path_fuzzy" | "command_pm" | "script_fuzzy"
    pub kind: String,
    /// "high" | "medium"
    pub confidence: String,
    pub label: String,
    pub old_token: String,
    pub new_token: String,
    pub original_line: String,
    pub replacement_line: String,
    pub alternatives: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryLineDiff {
    pub path: String,
    pub label: String,
    pub line_number: usize,
    pub old_line: String,
    pub new_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossFileSyncCandidate {
    pub path: String,
    pub label: String,
    pub line_number: usize,
    pub old_line: String,
    pub new_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossFileSyncItem {
    pub path: String,
    pub line_number: usize,
    pub new_line: String,
    #[serde(default)]
    pub expected_old_line: Option<String>,
    #[serde(default)]
    pub expected_file_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchFixItem {
    pub source_path: String,
    pub line_number: usize,
    pub new_line: String,
    #[serde(default)]
    pub expected_old_line: Option<String>,
    #[serde(default)]
    pub expected_file_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryUndoFileRecord {
    pub target_path: String,
    pub backup_path: String,
    pub existed_before: bool,
    #[serde(default)]
    pub pre_sha256: Option<String>,
    #[serde(default)]
    pub post_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryUndoEntry {
    pub id: String,
    pub project_path: String,
    pub timestamp: String,
    /// "replace" | "delete" | "conflict" | "batch" | "promote" | "sync_rules" | "approve_candidate"
    pub action_kind: String,
    pub summary: String,
    pub files: Vec<MemoryUndoFileRecord>,
    pub undone: bool,
    #[serde(default)]
    pub candidate_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMutationResult {
    pub ok: bool,
    pub dry_run: bool,
    pub undo_id: Option<String>,
    pub changed_files: Vec<String>,
    pub diffs: Vec<MemoryLineDiff>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryFactAnalysis {
    pub fact_id: String,
    pub original_line: String,
    /// "en" | "zh" | "mixed"
    pub detected_lang: String,
    pub zh_translation: String,
    /// "accurate" | "outdated" | "incorrect" | "ambiguous"
    pub verdict: String,
    pub analysis: String,
    /// "keep" | "rewrite" | "delete" | "promote"
    pub recommended_action: String,
    pub recommended_direction: String,
    pub model_used: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRewriteDraft {
    pub fact_id: String,
    pub original_line: String,
    pub suggested_line: String,
    #[serde(default)]
    pub zh_preview: Option<String>,
    pub reason: String,
    pub model_used: String,
    pub latency_ms: u64,
}

// ---------------------------------------------------------------------------
// Writable Document Guard & Undo Ledger
// ---------------------------------------------------------------------------

pub fn is_writable_memory_doc(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        fname.as_str(),
        ".cursorrules" | ".windsurfrules" | ".clinerules"
    ) {
        return true;
    }
    if matches!(ext.as_str(), "md" | "mdc") {
        return !fname.starts_with(".env");
    }
    if ext == "txt" {
        if fname.starts_with('.') {
            return false;
        }
        // Reject common build/dependency/manifest `.txt` files so memory tools cannot mutate them.
        return !matches!(
            fname.as_str(),
            "cmakelists.txt"
                | "requirements.txt"
                | "requirements-dev.txt"
                | "constraints.txt"
                | "robots.txt"
                | "humans.txt"
                | "license.txt"
                | "copying.txt"
                | "notice.txt"
                | "version.txt"
                | "pip.txt"
                | "packages.txt"
        );
    }
    false
}

pub(super) fn validate_writable_doc(path: &Path) -> Result<()> {
    if !is_writable_memory_doc(path) {
        return Err(CageError::SafetyBlocked(
            "安全护栏：仅允许修改 Markdown 或 Agent 规则记忆文档，禁止直接修改源码或数据库。".into(),
        ));
    }
    Ok(())
}

/// Rejects direct symlink targets and ensures the canonical path stays confined inside either
/// `project_path` (when a local directory) or a known user agent-memory root (`~/.claude`, `~/.codex`, etc.).
pub(crate) fn ensure_writable_memory_path_confined(
    project_path: &str,
    target: &Path,
) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：拒绝写入符号链接目标 {}",
                target.display()
            )));
        }
    }
    let resolved = if target.exists() {
        fs::canonicalize(target)?
    } else {
        // Walk up to the nearest existing ancestor to detect escaping symlinked parent dirs.
        let mut cur = target.parent();
        let mut suffix_parts = Vec::new();
        if let Some(fname) = target.file_name() {
            suffix_parts.push(fname.to_os_string());
        }
        let canon_ancestor = loop {
            match cur {
                Some(p) if p.exists() => {
                    if let Ok(m) = fs::symlink_metadata(p) {
                        if m.file_type().is_symlink() {
                            return Err(CageError::SafetyBlocked(format!(
                                "安全护栏：拒绝通过符号链接目录写入 {}",
                                target.display()
                            )));
                        }
                    }
                    break fs::canonicalize(p)?;
                }
                Some(p) => {
                    if let Some(name) = p.file_name() {
                        suffix_parts.push(name.to_os_string());
                    }
                    cur = p.parent();
                }
                None => {
                    return Err(CageError::SafetyBlocked(format!(
                        "无法解析写入路径的合法父目录: {}",
                        target.display()
                    )));
                }
            }
        };
        let mut rebuilt = canon_ancestor;
        for part in suffix_parts.into_iter().rev() {
            rebuilt.push(part);
        }
        rebuilt
    };

    let mut allowed_roots: Vec<PathBuf> = Vec::new();
    let home_canon = dirs::home_dir().and_then(|h| fs::canonicalize(&h).ok());
    let proj_pb = PathBuf::from(project_path);
    if project_path != "__cage_global_memory__" && proj_pb.is_dir() {
        if let Ok(c) = fs::canonicalize(&proj_pb) {
            // Refuse overly broad project roots (`/` or `$HOME`) so callers cannot defeat confinement.
            let is_fs_root = c.parent().is_none();
            let is_home_root = home_canon.as_ref().is_some_and(|h| h == &c);
            if is_fs_root || is_home_root {
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：拒绝使用过宽的项目根目录 {}",
                    c.display()
                )));
            }
            allowed_roots.push(c);
        }
    }
    if let Some(home) = dirs::home_dir() {
        for rel in [
            ".claude",
            ".codex",
            ".gemini",
            ".zcode",
            ".pi",
            ".agents",
            ".agent",
            ".config/cage",
        ] {
            let candidate = home.join(rel);
            if let Ok(c) = fs::canonicalize(&candidate) {
                allowed_roots.push(c);
            }
        }
    }

    if allowed_roots.is_empty() {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：未解析到受信任的写入根目录，拒绝修改 {}",
            target.display()
        )));
    }
    if allowed_roots.iter().any(|root| resolved.starts_with(root)) {
        return Ok(());
    }
    Err(CageError::SafetyBlocked(format!(
        "安全护栏：写入目标 {} 超出当前项目与 Agent 记忆目录边界",
        target.display()
    )))
}

/// Cross-process advisory file lock + intra-process mutex around JSON state ledger RMW.
pub(crate) fn with_state_file_lock<T, F: FnOnce() -> Result<T>>(
    target_file: &Path,
    f: F,
) -> Result<T> {
    let _inproc = FILE_LOCK_MUTEX
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| CageError::Command("内部状态锁已损坏".into()))?;
    if let Some(parent) = target_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_name = format!(
        ".{}.lock",
        target_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cage_state")
    );
    let lock_path = target_file
        .parent()
        .map(|p| p.join(&lock_name))
        .unwrap_or_else(|| PathBuf::from(&lock_name));

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(CageError::Io(std::io::Error::last_os_error()));
        }
        let res = f();
        let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
        res
    }
    #[cfg(not(unix))]
    {
        let _ = lock_path;
        f()
    }
}

pub(crate) fn sha256_text(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

pub(crate) fn backup_base_dir() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    Ok(home.join(".config").join("cage").join("backups").join("memory"))
}


pub(crate) fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let orig_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cage_doc");
    let pid = std::process::id();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{orig_name}.{pid}.{seq}.cage.tmp"));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}


pub(super) fn short_label(project_path: &str, full_path: &str) -> String {
    Path::new(full_path)
        .strip_prefix(project_path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| {
            Path::new(full_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(full_path)
                .to_string()
        })
}

pub(super) fn fnv1a(input: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}



mod apply;
mod llm_promote;
mod suggest;
mod undo;

#[cfg(test)]
mod tests;

pub use apply::{
    batch_apply_memory_fixes, replace_memory_line, replace_memory_line_checked,
    resolve_memory_conflict,
};
pub use llm_promote::{
    analyze_memory_fact_with_llm, draft_memory_rewrite_with_llm, promote_memory_to_doc,
};
pub(crate) use llm_promote::promote_candidate_with_optional_sync_in;
pub use suggest::{compute_suggested_fix, find_cross_file_occurrences, sample_git_renames};
pub(crate) use suggest::is_command_negated_in_line;
pub use undo::{
    load_undo_history_for_project, remove_memory_line_checked, undo_memory_edit,
    undo_memory_edit_checked,
};
pub(crate) use undo::{
    create_file_backup, record_undo_entry_in, record_undo_entry_with_candidate_in,
    remove_memory_line_checked_in,
};
#[cfg(test)]
pub(crate) use undo::{undo_memory_edit_checked_in, undo_memory_edit_in};
