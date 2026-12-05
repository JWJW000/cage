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

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
static FILE_LOCK_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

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

fn validate_writable_doc(path: &Path) -> Result<()> {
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

fn history_file_in(bak_dir: &Path) -> PathBuf {
    bak_dir.join("history.json")
}

fn load_all_history_in(bak_dir: &Path) -> Vec<MemoryUndoEntry> {
    let p = history_file_in(bak_dir);
    if !p.exists() {
        return Vec::new();
    }
    fs::read_to_string(&p)
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<MemoryUndoEntry>>(&t).ok())
        .unwrap_or_default()
}

fn retain_bounded_history(entries: &[MemoryUndoEntry]) -> (Vec<MemoryUndoEntry>, Vec<String>) {
    // Keep up to 25 entries per project, capped at 200 global entries (newest wins).
    const PER_PROJECT_LIMIT: usize = 25;
    const GLOBAL_LIMIT: usize = 200;

    let mut per_proj_counts: HashMap<String, usize> = HashMap::new();
    let mut kept_rev: Vec<MemoryUndoEntry> = Vec::new();
    let mut evicted_baks: Vec<String> = Vec::new();

    for entry in entries.iter().rev() {
        let key = normalize_proj_key(&entry.project_path);
        let cnt = per_proj_counts.entry(key).or_insert(0);
        if *cnt < PER_PROJECT_LIMIT && kept_rev.len() < GLOBAL_LIMIT {
            *cnt += 1;
            kept_rev.push(entry.clone());
        } else {
            for f in &entry.files {
                if !f.backup_path.is_empty() {
                    evicted_baks.push(f.backup_path.clone());
                }
            }
        }
    }
    kept_rev.reverse();
    let live_baks: HashSet<&str> = kept_rev
        .iter()
        .flat_map(|e| e.files.iter().map(|f| f.backup_path.as_str()))
        .collect();
    let gc_baks: Vec<String> = evicted_baks
        .into_iter()
        .filter(|b| !live_baks.contains(b.as_str()))
        .collect();
    (kept_rev, gc_baks)
}

fn save_all_history_in(bak_dir: &Path, entries: &[MemoryUndoEntry]) -> Result<()> {
    fs::create_dir_all(bak_dir)?;
    let p = history_file_in(bak_dir);
    let (retained, gc_baks) = retain_bounded_history(entries);
    let body = format!("{}\n", serde_json::to_string_pretty(&retained)?);
    atomic_write_text(&p, &body)?;
    // Garbage-collect evicted .bak files inside bak_dir to avoid disk/plaintext leakage (FM-9).
    if let Ok(canon_bak_dir) = fs::canonicalize(bak_dir) {
        for bak_str in gc_baks {
            let bp = PathBuf::from(&bak_str);
            if let Ok(canon_bp) = fs::canonicalize(&bp) {
                if canon_bp.starts_with(&canon_bak_dir) && canon_bp.is_file() {
                    let _ = fs::remove_file(&canon_bp);
                }
            }
        }
    }
    Ok(())
}

pub fn load_undo_history_for_project(project_path: &str) -> Vec<MemoryUndoEntry> {
    let Ok(bak_dir) = backup_base_dir() else {
        return Vec::new();
    };
    load_undo_history_in(&bak_dir, project_path)
}

fn load_undo_history_in(bak_dir: &Path, project_path: &str) -> Vec<MemoryUndoEntry> {
    let norm = normalize_proj_key(project_path);
    let mut list: Vec<MemoryUndoEntry> = load_all_history_in(bak_dir)
        .into_iter()
        .filter(|e| normalize_proj_key(&e.project_path) == norm)
        .collect();
    list.reverse();
    list.truncate(20);
    list
}

fn normalize_proj_key(p: &str) -> String {
    let trimmed = p.trim_end_matches('/');
    if trimmed == "__cage_global_memory__" || trimmed.is_empty() {
        return trimmed.to_string();
    }
    fs::canonicalize(trimmed)
        .map(|c| c.display().to_string().trim_end_matches('/').to_string())
        .unwrap_or_else(|_| trimmed.to_string())
}

pub(crate) fn record_undo_entry_in(
    bak_dir: &Path,
    project_path: &str,
    action_kind: &str,
    summary: String,
    files: Vec<MemoryUndoFileRecord>,
) -> Result<String> {
    record_undo_entry_with_candidate_in(bak_dir, project_path, action_kind, summary, files, None)
}

pub(crate) fn record_undo_entry_with_candidate_in(
    bak_dir: &Path,
    project_path: &str,
    action_kind: &str,
    summary: String,
    files: Vec<MemoryUndoFileRecord>,
    candidate_id: Option<String>,
) -> Result<String> {
    let hist_path = history_file_in(bak_dir);
    with_state_file_lock(&hist_path, || {
        let stamp = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let norm_proj = normalize_proj_key(project_path);
        let id = format!(
            "undo-{:016x}",
            fnv1a(&format!("{norm_proj}:{action_kind}:{stamp}:{seq}"))
        );
        let mut history = load_all_history_in(bak_dir);
        history.push(MemoryUndoEntry {
            id: id.clone(),
            project_path: norm_proj,
            timestamp: Utc::now().to_rfc3339(),
            action_kind: action_kind.to_string(),
            summary,
            files,
            undone: false,
            candidate_id,
        });
        save_all_history_in(bak_dir, &history)?;
        Ok(id)
    })
}

pub(crate) fn create_file_backup(
    bak_dir: &Path,
    target: &Path,
    seq: usize,
) -> Result<MemoryUndoFileRecord> {
    fs::create_dir_all(bak_dir)?;
    if !target.exists() {
        return Ok(MemoryUndoFileRecord {
            target_path: target.display().to_string(),
            backup_path: String::new(),
            existed_before: false,
            pre_sha256: None,
            post_sha256: None,
        });
    }
    let pre_raw = fs::read_to_string(target)?;
    let pre_hash = sha256_text(&pre_raw);
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("doc.md")
        .replace(['/', '\\', ' '], "_");
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let pid = std::process::id();
    let uniq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let bak = bak_dir.join(format!("{fname}.{stamp}.{pid}.{uniq}.{seq}.bak"));
    atomic_write_text(&bak, &pre_raw)?;
    Ok(MemoryUndoFileRecord {
        target_path: target.display().to_string(),
        backup_path: bak.display().to_string(),
        existed_before: true,
        pre_sha256: Some(pre_hash),
        post_sha256: None,
    })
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

pub fn undo_memory_edit(undo_id: &str) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    undo_memory_edit_checked_in(&bak_dir, undo_id, true)
}

/// CAS-aware Undo: when `force == false`, refuses to overwrite files that were modified externally
/// after the recorded Cage edit and returns `CageError::Conflict`. When `force == true`, saves a
/// pre-undo safety snapshot before restoring so newer manual edits are never permanently destroyed.
pub fn undo_memory_edit_checked(undo_id: &str, force: bool) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    undo_memory_edit_checked_in(&bak_dir, undo_id, force)
}

#[cfg(test)]
pub(crate) fn undo_memory_edit_in(bak_dir: &Path, undo_id: &str) -> Result<MemoryMutationResult> {
    undo_memory_edit_checked_in(bak_dir, undo_id, true)
}

pub(crate) fn undo_memory_edit_checked_in(
    bak_dir: &Path,
    undo_id: &str,
    force: bool,
) -> Result<MemoryMutationResult> {
    let hist_path = history_file_in(bak_dir);
    let (entry, restored_files, pre_undo_snapshots) = with_state_file_lock(&hist_path, || {
        let mut history = load_all_history_in(bak_dir);
        let Some(pos) = history.iter().position(|e| e.id == undo_id) else {
            return Err(CageError::NotFound("未找到对应的撤销记录".into()));
        };
        if history[pos].undone {
            return Err(CageError::Command("该条修改已撤销过".into()));
        }

        let entry = history[pos].clone();

        // Phase 1: Validate all targets + CAS check before mutating any file on disk.
        let mut pre_snapshots: Vec<String> = Vec::new();
        for rec in &entry.files {
            let target = PathBuf::from(&rec.target_path);
            validate_writable_doc(&target)?;
            ensure_writable_memory_path_confined(&entry.project_path, &target)?;
            if rec.existed_before {
                let bak = PathBuf::from(&rec.backup_path);
                if !bak.is_file() {
                    return Err(CageError::NotFound(format!(
                        "备份文件缺失，无法撤销: {}",
                        bak.display()
                    )));
                }
            }
            if let Some(ref expected_post) = rec.post_sha256 {
                let current_raw = if target.is_file() {
                    fs::read_to_string(&target)?
                } else {
                    String::new()
                };
                let current_hash = sha256_text(&current_raw);
                if &current_hash != expected_post {
                    if !force {
                        return Err(CageError::Conflict {
                            path: rec.target_path.clone(),
                            line_number: 1,
                            expected: format!("post_sha256={}", &expected_post[..expected_post.len().min(12)]),
                            actual: format!("current_sha256={}", &current_hash[..current_hash.len().min(12)]),
                            current_sha256: current_hash,
                        });
                    }
                    // Safe forced undo: preserve current modified file in a `.pre-undo.bak` snapshot.
                    if target.is_file() {
                        if let Ok(snap) = create_file_backup(bak_dir, &target, 999) {
                            if !snap.backup_path.is_empty() {
                                pre_snapshots.push(snap.backup_path);
                            }
                        }
                    }
                }
            }
        }

        // Phase 2: Restore all files atomically.
        let mut restored_files = Vec::new();
        for rec in &entry.files {
            let target = PathBuf::from(&rec.target_path);
            if rec.existed_before {
                let bak = PathBuf::from(&rec.backup_path);
                let content = fs::read_to_string(&bak)?;
                atomic_write_text(&target, &content)?;
            } else if target.exists() {
                fs::remove_file(&target)?;
            }
            restored_files.push(rec.target_path.clone());
        }

        history[pos].undone = true;
        save_all_history_in(bak_dir, &history)?;
        Ok((entry, restored_files, pre_snapshots))
    })?;

    if let Some(ref cid) = entry.candidate_id {
        let _ = crate::memory_distill::revert_candidate_approval(cid);
    }
    invalidate_memory_cache();

    let snap_note = if pre_undo_snapshots.is_empty() {
        String::new()
    } else {
        "（撤销前已自动保留当前版本快照）".into()
    };
    Ok(MemoryMutationResult {
        ok: true,
        dry_run: false,
        undo_id: Some(entry.id),
        changed_files: restored_files.clone(),
        diffs: Vec::new(),
        message: format!(
            "已撤销「{}」，恢复 {} 个文件{snap_note}",
            entry.summary,
            restored_files.len()
        ),
    })
}

/// Unified, CAS-guarded single-line deletion used by `memory::remove_memory_line`, CLI, MCP, and Desktop.
#[allow(clippy::too_many_arguments)]
pub fn remove_memory_line_checked(
    project_path: Option<&str>,
    source_path: &str,
    line_number: usize,
    expected_old_line: Option<&str>,
    expected_file_sha256: Option<&str>,
    dry_run: bool,
) -> Result<crate::memory::MemoryLineEditResult> {
    let bak_dir = backup_base_dir()?;
    remove_memory_line_checked_in(
        &bak_dir,
        project_path,
        source_path,
        line_number,
        expected_old_line,
        expected_file_sha256,
        dry_run,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn remove_memory_line_checked_in(
    bak_dir: &Path,
    project_path: Option<&str>,
    source_path: &str,
    line_number: usize,
    expected_old_line: Option<&str>,
    expected_file_sha256: Option<&str>,
    dry_run: bool,
) -> Result<crate::memory::MemoryLineEditResult> {
    let path = PathBuf::from(source_path);
    if !path.is_file() {
        return Err(CageError::NotFound(format!("文件不存在: {source_path}")));
    }
    validate_writable_doc(&path)?;
    let proj_root = project_path
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            path.parent()
                .map(crate::memory::find_git_root_or_self_pub)
                .map(|p| fs::canonicalize(&p).unwrap_or(p).display().to_string())
                .unwrap_or_else(|| "__cage_global_memory__".into())
        });
    ensure_writable_memory_path_confined(&proj_root, &path)?;

    let raw = fs::read_to_string(&path)?;
    let current_sha = sha256_text(&raw);
    if let Some(exp_sha) = expected_file_sha256.filter(|s| !s.trim().is_empty()) {
        if exp_sha != current_sha {
            let actual_line = raw
                .lines()
                .nth(line_number.saturating_sub(1))
                .unwrap_or("")
                .to_string();
            return Err(CageError::Conflict {
                path: source_path.to_string(),
                line_number,
                expected: expected_old_line.unwrap_or(exp_sha).to_string(),
                actual: actual_line,
                current_sha256: current_sha,
            });
        }
    }

    let mut lines: Vec<&str> = raw.lines().collect();
    if line_number == 0 || line_number > lines.len() {
        return Err(CageError::NotFound(format!(
            "行号越界（文件共 {} 行，请求第 {line_number} 行）",
            lines.len()
        )));
    }
    let target_line = lines[line_number - 1].to_string();
    if let Some(exp_line) = expected_old_line {
        if target_line != exp_line {
            return Err(CageError::Conflict {
                path: source_path.to_string(),
                line_number,
                expected: exp_line.to_string(),
                actual: target_line,
                current_sha256: current_sha,
            });
        }
    }

    if dry_run {
        let preview_snip: String = target_line.trim().chars().take(52).collect();
        return Ok(crate::memory::MemoryLineEditResult {
            path: source_path.into(),
            line_number,
            dry_run: true,
            removed_line: target_line,
            backup_path: None,
            undo_id: None,
            message: format!("预览：将备份原文件并删除第 {line_number} 行「{preview_snip}」"),
        });
    }

    let orig_fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("doc.md")
        .to_string();
    let mut bak_rec = create_file_backup(bak_dir, &path, 0)?;

    lines.remove(line_number - 1);
    let mut next_content = lines.join("\n");
    if raw.ends_with('\n') && !next_content.is_empty() {
        next_content.push('\n');
    }
    atomic_write_text(&path, &next_content)?;
    bak_rec.post_sha256 = Some(sha256_text(&next_content));
    let backup_path_str = bak_rec.backup_path.clone();

    let undo_id = record_undo_entry_in(
        bak_dir,
        &proj_root,
        "delete",
        format!("删除 {orig_fname} 第 {line_number} 行"),
        vec![bak_rec],
    )?;

    invalidate_memory_cache();
    Ok(crate::memory::MemoryLineEditResult {
        path: source_path.into(),
        line_number,
        dry_run: false,
        removed_line: target_line,
        backup_path: Some(backup_path_str),
        undo_id: Some(undo_id),
        message: format!("已删除第 {line_number} 行"),
    })
}

// ---------------------------------------------------------------------------
// Git Rename Tracking & Deterministic Zero-Token Fix Proposals
// ---------------------------------------------------------------------------

/// Scan recent Git history for file renames (`old -> new`) and resolve transitive chains.
pub fn sample_git_renames(root: &Path) -> HashMap<String, String> {
    let mut direct: Vec<(String, String)> = Vec::new();
    let Ok(out) = Command::new("git")
        .current_dir(root)
        .args([
            "log",
            "-n",
            "80",
            "--diff-filter=R",
            "--name-status",
            "--pretty=format:",
        ])
        .output()
    else {
        return HashMap::new();
    };
    if !out.status.success() {
        return HashMap::new();
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split('\t');
        let Some(status) = parts.next() else {
            continue;
        };
        if !status.starts_with('R') {
            continue;
        }
        if let (Some(old_p), Some(new_p)) = (parts.next(), parts.next()) {
            let o = old_p.trim().replace('\\', "/");
            let n = new_p.trim().replace('\\', "/");
            if !o.is_empty() && !n.is_empty() && o != n {
                direct.push((o, n));
            }
        }
    }

    // `git log` returns newest commits first; build latest destination mapping.
    let mut map: HashMap<String, String> = HashMap::new();
    for (old_p, new_p) in direct {
        let final_dest = map.get(&new_p).cloned().unwrap_or(new_p);
        map.entry(old_p).or_insert(final_dest);
    }
    map
}

#[allow(clippy::too_many_arguments)]
pub fn compute_suggested_fix(
    raw_line: &str,
    ref_paths: &[PathCheck],
    rel_paths: &HashSet<String>,
    renamed_paths: &HashMap<String, String>,
    package_managers: &HashSet<String>,
    scripts: &HashSet<String>,
    script_re: &Regex,
) -> Option<MemorySuggestedFix> {
    // 1. Missing path -> Git rename first, then fuzzy filename/path similarity
    if let Some(missing) = ref_paths.iter().find(|p| !p.exists) {
        let old_raw = missing.path.as_str();
        let norm = old_raw.strip_prefix("./").unwrap_or(old_raw).trim_end_matches('/');

        // 1a. Git rename exact or suffix match
        if let Some(dest) = find_git_rename_target(norm, renamed_paths, rel_paths) {
            let new_tok = preserve_dot_slash(old_raw, &dest);
            if let Some(repl) = replace_first_token(raw_line, old_raw, &new_tok) {
                return Some(MemorySuggestedFix {
                    kind: "path_rename".into(),
                    confidence: "high".into(),
                    label: format!("替换为 {new_tok}"),
                    old_token: old_raw.to_string(),
                    new_token: new_tok,
                    original_line: raw_line.to_string(),
                    replacement_line: repl,
                    alternatives: Vec::new(),
                });
            }
        }

        // 1b. Fuzzy match against real file tree
        let candidates = find_fuzzy_path_candidates(norm, rel_paths);
        if let Some((best, score)) = candidates.first() {
            let new_tok = preserve_dot_slash(old_raw, best);
            let unique_exact_base = *score >= 95
                && candidates.get(1).map(|(_, s2)| *s2 < 85).unwrap_or(true);
            let confidence = if unique_exact_base { "high" } else { "medium" };
            let alts: Vec<String> = candidates
                .iter()
                .skip(1)
                .take(3)
                .map(|(p, _)| preserve_dot_slash(old_raw, p))
                .collect();
            if let Some(repl) = replace_first_token(raw_line, old_raw, &new_tok) {
                return Some(MemorySuggestedFix {
                    kind: "path_fuzzy".into(),
                    confidence: confidence.into(),
                    label: format!("替换为 {new_tok}"),
                    old_token: old_raw.to_string(),
                    new_token: new_tok,
                    original_line: raw_line.to_string(),
                    replacement_line: repl,
                    alternatives: alts,
                });
            }
        }
    }

    // 2. Package manager / script drift (skip negated/prohibition commands like "禁止运行 npm run build")
    for cap in script_re.captures_iter(raw_line) {
        let Some(m0) = cap.get(0) else { continue };
        if is_command_negated_in_line(raw_line, m0.start(), m0.end()) {
            continue;
        }
        let full_match = m0.as_str();
        let mentioned_pm = cap.get(1)?.as_str();
        let pm_lc = mentioned_pm.to_ascii_lowercase();
        let script_name = cap.get(2)?.as_str();

        if package_managers.len() == 1 && !package_managers.contains(&pm_lc) {
            if let Some(real_pm) = package_managers.iter().next() {
                if matches!(pm_lc.as_str(), "npm" | "yarn" | "pnpm" | "bun") {
                    let new_cmd = full_match.replacen(mentioned_pm, real_pm, 1);
                    if let Some(repl) = replace_token_at_span(raw_line, m0.start(), m0.end(), &new_cmd) {
                        return Some(MemorySuggestedFix {
                            kind: "command_pm".into(),
                            confidence: "high".into(),
                            label: format!("替换为 {new_cmd}"),
                            old_token: full_match.to_string(),
                            new_token: new_cmd,
                            original_line: raw_line.to_string(),
                            replacement_line: repl,
                            alternatives: Vec::new(),
                        });
                    }
                }
            }
        }

        if !scripts.is_empty() && !scripts.contains(script_name) {
            let mut scored: Vec<(String, usize)> = scripts
                .iter()
                .filter_map(|s| {
                    let sim = normalized_similarity(
                        &script_name.to_ascii_lowercase(),
                        &s.to_ascii_lowercase(),
                    );
                    if sim >= 55 {
                        Some((s.clone(), sim))
                    } else {
                        None
                    }
                })
                .collect();
            scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            if let Some((best_script, _)) = scored.first() {
                let new_cmd = full_match.replacen(script_name, best_script, 1);
                let alts: Vec<String> = scored
                    .iter()
                    .skip(1)
                    .take(3)
                    .map(|(s, _)| full_match.replacen(script_name, s, 1))
                    .collect();
                if let Some(repl) = replace_token_at_span(raw_line, m0.start(), m0.end(), &new_cmd) {
                    return Some(MemorySuggestedFix {
                        kind: "script_fuzzy".into(),
                        confidence: "medium".into(),
                        label: format!("替换为 {new_cmd}"),
                        old_token: full_match.to_string(),
                        new_token: new_cmd,
                        original_line: raw_line.to_string(),
                        replacement_line: repl,
                        alternatives: alts,
                    });
                }
            }
        }
    }

    None
}

/// Checks whether a matched token/command span is locally negated or prohibited
/// (e.g., "禁止运行 `npm run build`", "never use `npm run dev`", "`npm run build` 已废弃").
pub(crate) fn is_command_negated_in_line(line: &str, start: usize, end: usize) -> bool {
    let mut pre_start = start.saturating_sub(42);
    while pre_start > 0 && !line.is_char_boundary(pre_start) {
        pre_start -= 1;
    }
    // Limit prefix to the current clause (after last comma/semicolon/period) so a prior positive clause isn't misread
    let raw_prefix = &line[pre_start..start.min(line.len())];
    let clause_prefix = raw_prefix
        .rsplit(['；', ';', '。', '，', ','])
        .next()
        .unwrap_or(raw_prefix)
        .to_ascii_lowercase();

    let mut suf_end = (end + 28).min(line.len());
    while suf_end < line.len() && !line.is_char_boundary(suf_end) {
        suf_end += 1;
    }
    let raw_suffix = &line[end.min(line.len())..suf_end];
    let clause_suffix = raw_suffix
        .split(['；', ';', '。', '，', ','])
        .next()
        .unwrap_or(raw_suffix)
        .to_ascii_lowercase();

    const PREFIX_NEGS: &[&str] = &[
        "禁止", "不要", "别用", "勿用", "严禁", "避免", "不用", "不得", "切忌", "而非", "不要再",
        "不可", "废弃", "弃用", "never ", "avoid ", "don't ", "do not ", "forbidden",
        "instead of ", "rather than ", "not ", "no longer ", "deprecated",
    ];
    const SUFFIX_NEGS: &[&str] = &[
        "已废弃", "已弃用", "已淘汰", "已移除", "不再使用", "不要用", "禁止", "是错的",
        "deprecated", "obsolete", "removed", "forbidden", "no longer",
    ];

    PREFIX_NEGS.iter().any(|k| clause_prefix.contains(k))
        || SUFFIX_NEGS.iter().any(|k| clause_suffix.contains(k))
}

fn replace_token_at_span(line: &str, start: usize, end: usize, new_tok: &str) -> Option<String> {
    if start > end || end > line.len() || &line[start..end] == new_tok {
        return None;
    }
    let mut out = String::with_capacity(line.len() + new_tok.len());
    out.push_str(&line[..start]);
    out.push_str(new_tok);
    out.push_str(&line[end..]);
    Some(out)
}

fn find_git_rename_target(
    norm: &str,
    renamed: &HashMap<String, String>,
    rel_paths: &HashSet<String>,
) -> Option<String> {
    if let Some(dest) = renamed.get(norm) {
        if rel_paths.contains(dest) {
            return Some(dest.clone());
        }
    }
    let suffix = format!("/{norm}");
    for (old_p, dest) in renamed {
        if old_p.ends_with(&suffix) && rel_paths.contains(dest) {
            return Some(dest.clone());
        }
    }
    None
}

fn is_generic_basename(base: &str) -> bool {
    matches!(
        base,
        "src"
            | "lib"
            | "app"
            | "bin"
            | "pkg"
            | "cmd"
            | "internal"
            | "common"
            | "utils"
            | "util"
            | "docs"
            | "doc"
            | "test"
            | "tests"
            | "config"
            | "components"
            | "views"
            | "pages"
            | "api"
            | "core"
            | "mod.rs"
            | "lib.rs"
            | "main.rs"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "index.jsx"
            | "__init__.py"
            | "package.json"
            | "cargo.toml"
            | "readme.md"
    )
}

fn find_fuzzy_path_candidates(norm: &str, rel_paths: &HashSet<String>) -> Vec<(String, usize)> {
    let clean_norm = norm.trim_end_matches('/');
    let target_base = clean_norm
        .rsplit('/')
        .next()
        .unwrap_or(clean_norm)
        .to_ascii_lowercase();
    let generic_base = is_generic_basename(&target_base);
    let target_ext = Path::new(&target_base)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let target_stem = Path::new(&target_base)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&target_base)
        .to_string();
    let target_parent = clean_norm
        .rsplit_once('/')
        .map(|(p, _)| p)
        .unwrap_or("");
    let target_segs: HashSet<&str> = clean_norm.split('/').filter(|s| !s.is_empty()).collect();

    let mut scored: Vec<(String, usize)> = Vec::new();
    for cand in rel_paths {
        let clean_cand = cand.trim_end_matches('/');
        // Prefer actual files (having extension) when target has an extension
        let c_base = clean_cand
            .rsplit('/')
            .next()
            .unwrap_or(clean_cand)
            .to_ascii_lowercase();
        let c_ext = Path::new(&c_base)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !target_ext.is_empty() && c_ext.is_empty() {
            continue;
        }

        if generic_base {
            // Generic basenames like `src`, `index.ts`, `mod.rs` must never match unrelated subtrees!
            if c_base != target_base {
                continue;
            }
            let c_parent = clean_cand
                .rsplit_once('/')
                .map(|(p, _)| p)
                .unwrap_or("");
            let parent_sim = normalized_similarity(target_parent, c_parent);
            if parent_sim < 76 {
                continue;
            }
            scored.push((cand.clone(), parent_sim));
            continue;
        }

        let mut score: usize = if c_base == target_base {
            96
        } else {
            let c_stem = Path::new(&c_base)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&c_base);
            if !target_stem.is_empty() && c_stem == target_stem {
                84
            } else {
                let stem_sim = normalized_similarity(&target_stem, c_stem);
                if stem_sim < 62 {
                    continue;
                }
                stem_sim
            }
        };

        if !target_ext.is_empty() && c_ext == target_ext {
            score = score.saturating_add(4);
        }
        let overlap = clean_cand
            .split('/')
            .filter(|s| target_segs.contains(s))
            .count();
        score = score.saturating_add((overlap * 4).min(12));

        if score >= 68 {
            scored.push((cand.clone(), score));
        }
    }

    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.len().cmp(&b.0.len())).then(a.0.cmp(&b.0)));
    scored.truncate(4);
    scored
}

fn preserve_dot_slash(old_raw: &str, new_rel: &str) -> String {
    if old_raw.starts_with("./") && !new_rel.starts_with("./") {
        format!("./{new_rel}")
    } else {
        new_rel.to_string()
    }
}

fn replace_first_token(line: &str, old_tok: &str, new_tok: &str) -> Option<String> {
    if old_tok.is_empty() || old_tok == new_tok || !line.contains(old_tok) {
        return None;
    }
    Some(line.replacen(old_tok, new_tok, 1))
}

fn normalized_similarity(a: &str, b: &str) -> usize {
    if a == b {
        return 100;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let max_len = a_chars.len().max(b_chars.len());
    if max_len == 0 {
        return 100;
    }
    let dist = levenshtein(&a_chars, &b_chars);
    ((max_len.saturating_sub(dist)) * 100) / max_len
}

fn levenshtein(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

// ---------------------------------------------------------------------------
// Cross-File Sync Discovery (Sibling Agent Docs)
// ---------------------------------------------------------------------------

fn is_boundary_char(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
}

/// Replaces occurrences of `old_tok` in `line` ONLY at strict token boundaries and skips negated spans.
fn replace_token_bounded(line: &str, old_tok: &str, new_tok: &str) -> Option<String> {
    if old_tok.is_empty() || old_tok == new_tok {
        return None;
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let mut replaced = false;

    while let Some(rel) = line[cursor..].find(old_tok) {
        let start = cursor + rel;
        let end = start + old_tok.len();
        let left_ok = start == 0 || is_boundary_char(bytes[start - 1]);
        let right_ok = end >= bytes.len() || is_boundary_char(bytes[end]);
        if left_ok && right_ok && !is_command_negated_in_line(line, start, end) {
            out.push_str(&line[cursor..start]);
            out.push_str(new_tok);
            cursor = end;
            replaced = true;
        } else {
            let next_char_end = line[start..]
                .chars()
                .next()
                .map(|c| start + c.len_utf8())
                .unwrap_or(start + 1);
            out.push_str(&line[cursor..next_char_end]);
            cursor = next_char_end;
        }
    }
    if !replaced {
        return None;
    }
    out.push_str(&line[cursor..]);
    Some(out)
}

pub fn find_cross_file_occurrences(
    project_path: &str,
    exclude_path: &str,
    old_token: &str,
    new_token: &str,
) -> Vec<CrossFileSyncCandidate> {
    let old_tok = old_token.trim();
    let new_tok = new_token.trim();
    if old_tok.len() < 3 || old_tok == new_tok {
        return Vec::new();
    }
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Vec::new();
    }
    let excl_canon = fs::canonicalize(exclude_path).unwrap_or_else(|_| PathBuf::from(exclude_path));

    let mut files = collect_project_writable_docs(&root);
    files.sort();
    let mut out = Vec::new();

    for f in files {
        let f_canon = fs::canonicalize(&f).unwrap_or_else(|_| f.clone());
        if f_canon == excl_canon {
            continue;
        }
        let label = f
            .strip_prefix(&root)
            .map(|r| r.display().to_string())
            .unwrap_or_else(|_| f.display().to_string());
        let label_lc = label.to_ascii_lowercase();
        if label_lc.contains("/plans/")
            || label_lc.contains("/specs/")
            || label_lc.contains("/releases/")
            || label_lc.contains("changelog")
        {
            continue;
        }
        let Ok(content) = fs::read_to_string(&f) else {
            continue;
        };
        let mut in_code_fence = false;
        for (idx, line) in content.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_code_fence = !in_code_fence;
                continue;
            }
            if in_code_fence {
                continue;
            }
            if let Some(new_line) = replace_token_bounded(line, old_tok, new_tok) {
                out.push(CrossFileSyncCandidate {
                    path: f.display().to_string(),
                    label: label.clone(),
                    line_number: idx + 1,
                    old_line: line.to_string(),
                    new_line,
                });
                if out.len() >= 32 {
                    return out;
                }
            }
        }
    }
    out
}

fn collect_project_writable_docs(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    let walker = WalkDir::new(root)
        .max_depth(4)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git" | "node_modules" | "target" | "dist" | "build" | ".next" | ".venv" | "venv"
            )
        });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if !is_writable_memory_doc(p) {
            continue;
        }
        let rel = p.strip_prefix(root).unwrap_or(p);
        let rel_str = rel.to_string_lossy();
        let depth = rel.components().count();
        let in_docs_or_rules = rel_str.starts_with("docs/")
            || rel_str.starts_with(".cursor/")
            || rel_str.starts_with(".claude/")
            || rel_str.starts_with(".agent/")
            || rel_str.starts_with(".agents/")
            || rel_str.starts_with(".github/");
        if depth <= 2 || in_docs_or_rules {
            if let Ok(meta) = entry.metadata() {
                if meta.len() <= 512_000 && seen.insert(p.to_path_buf()) {
                    files.push(p.to_path_buf());
                }
            }
        }
    }
    files
}

// ---------------------------------------------------------------------------
// 1. In-Place Line Rewrite (+ Optional Cross-File Sync + Atomic Undo)
// ---------------------------------------------------------------------------

pub fn replace_memory_line(
    project_path: &str,
    source_path: &str,
    line_number: usize,
    new_line: &str,
    sync_items: &[CrossFileSyncItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    replace_memory_line_checked_in(
        &bak_dir,
        project_path,
        source_path,
        line_number,
        new_line,
        None,
        None,
        sync_items,
        dry_run,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn replace_memory_line_checked(
    project_path: &str,
    source_path: &str,
    line_number: usize,
    new_line: &str,
    expected_old_line: Option<&str>,
    expected_file_sha256: Option<&str>,
    sync_items: &[CrossFileSyncItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    replace_memory_line_checked_in(
        &bak_dir,
        project_path,
        source_path,
        line_number,
        new_line,
        expected_old_line,
        expected_file_sha256,
        sync_items,
        dry_run,
    )
}

#[cfg(test)]
fn replace_memory_line_in(
    bak_dir: &Path,
    project_path: &str,
    source_path: &str,
    line_number: usize,
    new_line: &str,
    sync_items: &[CrossFileSyncItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    replace_memory_line_checked_in(
        bak_dir,
        project_path,
        source_path,
        line_number,
        new_line,
        None,
        None,
        sync_items,
        dry_run,
    )
}

#[allow(clippy::too_many_arguments)]
fn replace_memory_line_checked_in(
    bak_dir: &Path,
    project_path: &str,
    source_path: &str,
    line_number: usize,
    new_line: &str,
    expected_old_line: Option<&str>,
    expected_file_sha256: Option<&str>,
    sync_items: &[CrossFileSyncItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let mut batch = vec![BatchFixItem {
        source_path: source_path.to_string(),
        line_number,
        new_line: new_line.to_string(),
        expected_old_line: expected_old_line.map(|s| s.to_string()),
        expected_file_sha256: expected_file_sha256.map(|s| s.to_string()),
    }];
    for s in sync_items {
        batch.push(BatchFixItem {
            source_path: s.path.clone(),
            line_number: s.line_number,
            new_line: s.new_line.clone(),
            expected_old_line: s.expected_old_line.clone(),
            expected_file_sha256: s.expected_file_sha256.clone(),
        });
    }
    let summary = if sync_items.is_empty() {
        format!(
            "改写 {} 第 {} 行",
            short_label(project_path, source_path),
            line_number
        )
    } else {
        format!(
            "改写 {} 并同步 {} 处引用",
            short_label(project_path, source_path),
            sync_items.len()
        )
    };
    apply_line_replacements_in(bak_dir, project_path, "replace", &summary, &batch, dry_run)
}

// ---------------------------------------------------------------------------
// 2. Batch Deterministic Fixes (Single Atomic Undo Transaction)
// ---------------------------------------------------------------------------

pub fn batch_apply_memory_fixes(
    project_path: &str,
    items: &[BatchFixItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    let summary = format!("批量修复 {} 处记忆漂移", items.len());
    apply_line_replacements_in(&bak_dir, project_path, "batch", &summary, items, dry_run)
}

fn apply_line_replacements_in(
    bak_dir: &Path,
    project_path: &str,
    action_kind: &str,
    summary: &str,
    items: &[BatchFixItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    if items.is_empty() {
        return Err(CageError::Command("未选择需要应用的修改项".into()));
    }

    // Group edits by canonical target file path, rejecting conflicting edits to the exact same line.
    let mut grouped: BTreeMap<String, Vec<&BatchFixItem>> = BTreeMap::new();
    let mut seen_line_targets: HashSet<(String, usize)> = HashSet::new();
    for it in items {
        let p = PathBuf::from(&it.source_path);
        if !p.is_file() {
            return Err(CageError::NotFound(format!("文件不存在: {}", it.source_path)));
        }
        validate_writable_doc(&p)?;
        ensure_writable_memory_path_confined(project_path, &p)?;
        if it.new_line.contains('\n') || it.new_line.contains('\r') {
            return Err(CageError::SafetyBlocked(
                "单行替换内容不可包含换行符".into(),
            ));
        }
        let canon_key = fs::canonicalize(&p)
            .unwrap_or_else(|_| p.clone())
            .display()
            .to_string();
        if !seen_line_targets.insert((canon_key, it.line_number)) {
            return Err(CageError::Command(format!(
                "同一行存在重复冲突的修改项：{}:L{}",
                short_label(project_path, &it.source_path),
                it.line_number
            )));
        }
        grouped
            .entry(it.source_path.clone())
            .or_default()
            .push(it);
    }

    let mut diffs = Vec::new();
    let mut staged_writes: Vec<(PathBuf, String)> = Vec::new();

    for (path_str, edits) in &grouped {
        let path = PathBuf::from(path_str);
        let raw = fs::read_to_string(&path)?;
        let current_sha = sha256_text(&raw);
        let mut lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
        let label = short_label(project_path, path_str);

        for it in edits {
            let ln = it.line_number;
            if let Some(ref exp_sha) = it.expected_file_sha256 {
                if !exp_sha.trim().is_empty() && exp_sha != &current_sha {
                    let actual_line = lines
                        .get(ln.saturating_sub(1))
                        .cloned()
                        .unwrap_or_default();
                    return Err(CageError::Conflict {
                        path: path_str.clone(),
                        line_number: ln,
                        expected: it
                            .expected_old_line
                            .clone()
                            .unwrap_or_else(|| exp_sha.clone()),
                        actual: actual_line,
                        current_sha256: current_sha,
                    });
                }
            }
            if ln == 0 || ln > lines.len() {
                return Err(CageError::NotFound(format!(
                    "行号越界: {label} 共 {} 行，请求第 {ln} 行",
                    lines.len()
                )));
            }
            let old_line = lines[ln - 1].clone();
            if let Some(ref exp_line) = it.expected_old_line {
                if &old_line != exp_line {
                    return Err(CageError::Conflict {
                        path: path_str.clone(),
                        line_number: ln,
                        expected: exp_line.clone(),
                        actual: old_line,
                        current_sha256: current_sha,
                    });
                }
            }
            if old_line != it.new_line {
                diffs.push(MemoryLineDiff {
                    path: path_str.clone(),
                    label: label.clone(),
                    line_number: ln,
                    old_line,
                    new_line: it.new_line.clone(),
                });
                lines[ln - 1] = it.new_line.clone();
            }
        }

        let mut next_content = lines.join("\n");
        if raw.ends_with('\n') {
            next_content.push('\n');
        }
        staged_writes.push((path, next_content));
    }

    if diffs.is_empty() {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run,
            undo_id: None,
            changed_files: Vec::new(),
            diffs,
            message: "内容未发生变化".into(),
        });
    }

    if dry_run {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run: true,
            undo_id: None,
            changed_files: grouped.keys().cloned().collect(),
            diffs: diffs.clone(),
            message: format!("预览：将更新 {} 个文件共 {} 行", grouped.len(), diffs.len()),
        });
    }

    let mut undo_files: Vec<MemoryUndoFileRecord> = Vec::new();
    let mut changed_files = Vec::new();
    for (idx, (path, next_content)) in staged_writes.iter().enumerate() {
        let mut bak_rec = create_file_backup(bak_dir, path, idx)?;
        if let Err(err) = atomic_write_text(path, next_content) {
            // Roll back any earlier files written in this batch so partial failure never leaves orphan drift.
            for prev in undo_files.iter().rev() {
                let target = PathBuf::from(&prev.target_path);
                if prev.existed_before {
                    if let Ok(orig) = fs::read_to_string(&prev.backup_path) {
                        let _ = atomic_write_text(&target, &orig);
                    }
                }
            }
            return Err(err);
        }
        bak_rec.post_sha256 = Some(sha256_text(next_content));
        undo_files.push(bak_rec);
        changed_files.push(path.display().to_string());
    }

    let undo_id = record_undo_entry_in(bak_dir, project_path, action_kind, summary.into(), undo_files)?;
    invalidate_memory_cache();

    Ok(MemoryMutationResult {
        ok: true,
        dry_run: false,
        undo_id: Some(undo_id),
        changed_files: changed_files.clone(),
        diffs: diffs.clone(),
        message: format!("已更新 {} 个文件共 {} 处记忆", changed_files.len(), diffs.len()),
    })
}

// ---------------------------------------------------------------------------
// 3. Cross-Document Conflict Resolution ("Keep Left / Keep Right")
// ---------------------------------------------------------------------------

pub fn resolve_memory_conflict(
    project_path: &str,
    winner_fact_id: &str,
    loser_fact_id: &str,
    custom_replacement: Option<&str>,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    resolve_memory_conflict_in(
        &bak_dir,
        project_path,
        winner_fact_id,
        loser_fact_id,
        custom_replacement,
        dry_run,
    )
}

fn resolve_memory_conflict_in(
    bak_dir: &Path,
    project_path: &str,
    winner_fact_id: &str,
    loser_fact_id: &str,
    custom_replacement: Option<&str>,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let detail = inspect_project_memory(project_path)?;
    let winner = detail
        .facts
        .iter()
        .find(|f| f.id == winner_fact_id)
        .ok_or_else(|| CageError::NotFound("未找到胜出方记忆".into()))?;
    let loser = detail
        .facts
        .iter()
        .find(|f| f.id == loser_fact_id)
        .ok_or_else(|| CageError::NotFound("未找到待修正方记忆".into()))?;

    let loser_line_num = loser.line_number.ok_or_else(|| {
        CageError::SafetyBlocked("该冲突条目来自只读来源，请直接忽略或手动编辑原文档".into())
    })?;
    let loser_path = PathBuf::from(&loser.source_path);
    validate_writable_doc(&loser_path)?;
    ensure_writable_memory_path_confined(project_path, &loser_path)?;
    let loser_raw = fs::read_to_string(&loser_path)?;
    let loser_sha = sha256_text(&loser_raw);
    let loser_lines: Vec<&str> = loser_raw.lines().collect();
    if loser_line_num == 0 || loser_line_num > loser_lines.len() {
        return Err(CageError::NotFound("待修正行号已失效，请刷新后重试".into()));
    }
    let old_line = loser_lines[loser_line_num - 1];
    if let Some(ref exp_line) = loser.raw_line {
        if old_line != exp_line {
            return Err(CageError::Conflict {
                path: loser.source_path.clone(),
                line_number: loser_line_num,
                expected: exp_line.clone(),
                actual: old_line.to_string(),
                current_sha256: loser_sha,
            });
        }
    }

    // Load full untruncated winner line from disk (never write 220-char-truncated `winner.detail` with `…`!).
    let winner_full = load_fact_original_line(winner);
    let replacement = if let Some(custom) = custom_replacement.filter(|s| !s.trim().is_empty()) {
        custom.trim_end_matches(['\r', '\n']).to_string()
    } else {
        synthesize_conflict_replacement(old_line, &winner_full)
    };

    let summary = format!(
        "冲突裁决：以 {} 为准更新 {}",
        winner.source_label, loser.source_label
    );
    let res = apply_line_replacements_in(
        bak_dir,
        project_path,
        "conflict",
        &summary,
        &[BatchFixItem {
            source_path: loser.source_path.clone(),
            line_number: loser_line_num,
            new_line: replacement,
            expected_old_line: Some(old_line.to_string()),
            expected_file_sha256: Some(loser_sha),
        }],
        dry_run,
    )?;

    #[cfg(not(test))]
    if !dry_run {
        let _ = crate::memory::toggle_pin_memory_fact(&winner.id, true);
    }
    Ok(res)
}

fn replace_pm_word_bounded(line: &str, old_pm: &str, new_pm: &str) -> String {
    // Only replace standalone PM command invocations (never corrupt filenames like `pnpm-lock.yaml`!).
    let re = match Regex::new(&format!(r"(?i)\b{}\b(\s+(?:run|install|add|remove|exec|dlx|test|build|dev|ci)\b)", regex::escape(old_pm))) {
        Ok(r) => r,
        Err(_) => return line.to_string(),
    };
    re.replace_all(line, format!("{new_pm}$1")).into_owned()
}

fn synthesize_conflict_replacement(loser_old_line: &str, winner_full_line: &str) -> String {
    let w_lc = winner_full_line.to_ascii_lowercase();
    let l_lc = loser_old_line.to_ascii_lowercase();

    // Package manager smart replacement preserves full sentence structure and protects lockfile names!
    if w_lc.contains("pnpm") && (l_lc.contains("npm ") || l_lc.contains("yarn ")) {
        let mut s = replace_pm_word_bounded(loser_old_line, "npm", "pnpm");
        s = replace_pm_word_bounded(&s, "yarn", "pnpm");
        if s != loser_old_line {
            return s;
        }
    }
    if (w_lc.contains("npm run") || w_lc.contains("npm install")) && l_lc.contains("pnpm") {
        let s = replace_pm_word_bounded(loser_old_line, "pnpm", "npm");
        if s != loser_old_line {
            return s;
        }
    }

    // Preserve markdown list prefix/indentation from loser line
    let prefix = extract_line_prefix(loser_old_line);
    let clean_winner = winner_full_line
        .trim()
        .trim_start_matches(['-', '*', '>', ' '])
        .trim();
    format!("{prefix}{clean_winner}")
}

fn extract_line_prefix(line: &str) -> String {
    let leading_ws: String = line.chars().take_while(|c| c.is_whitespace()).collect();
    let rest = &line[leading_ws.len()..];
    for marker in ["- ", "* ", "> "] {
        if rest.starts_with(marker) {
            return format!("{leading_ws}{marker}");
        }
    }
    leading_ws
}

// ---------------------------------------------------------------------------
// 4. AI Fact Analysis + Feedback-Guided Rewrite Draft (Human-in-the-Loop)
// ---------------------------------------------------------------------------

fn detect_text_lang(text: &str) -> &'static str {
    let mut cjk = 0usize;
    let mut ascii_alpha = 0usize;
    for ch in text.chars() {
        if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            cjk += 1;
        } else if ch.is_ascii_alphabetic() {
            ascii_alpha += 1;
        }
    }
    if cjk == 0 && ascii_alpha >= 6 {
        "en"
    } else if cjk > 0 && ascii_alpha > cjk * 4 {
        "mixed"
    } else {
        "zh"
    }
}

fn load_fact_original_line(fact: &crate::memory::MemoryFact) -> String {
    if let Some(ln) = fact.line_number {
        fs::read_to_string(&fact.source_path)
            .ok()
            .and_then(|s| s.lines().nth(ln.saturating_sub(1)).map(|l| l.to_string()))
            .unwrap_or_else(|| fact.detail.clone())
    } else {
        fact.detail.clone()
    }
}

fn build_fact_context_summary(
    detail: &crate::memory::ProjectMemoryDetail,
    fact: &crate::memory::MemoryFact,
    original_line: &str,
) -> String {
    let ctx_block: String = fact
        .context_lines
        .iter()
        .map(|c| {
            format!(
                "{:>4}{} {}",
                c.line_number,
                if c.is_match { " >" } else { "  " },
                c.text
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let ref_paths_str = if fact.referenced_paths.is_empty() {
        "无显式路径引用".to_string()
    } else {
        fact.referenced_paths
            .iter()
            .map(|p| format!("`{}`({})", p.path, if p.exists { "存在" } else { "不存在" }))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let missing_hint = fact
        .suggested_fix
        .as_ref()
        .map(|sf| {
            format!(
                "确定性候选替换: `{}` -> `{}` (其他候选: {:?})",
                sf.old_token, sf.new_token, sf.alternatives
            )
        })
        .unwrap_or_else(|| "无自动路径候选".into());

    let doc_updated = fact.updated_at.as_deref().unwrap_or("未知");
    let last_commit = detail
        .truth_anchor
        .last_commit_at
        .as_deref()
        .unwrap_or("未知");

    format!(
        "项目: {}\n技术栈: {:?}\n真实包管理器: {:?}\n顶层目录: {:?}\n近期活跃目录: {:?}\n仓库最新提交时间: {}\n\n来源文档: {} (可写: {}, 更新时间: {})\n类别: {} | 已置顶保护: {}\n当前状态: {}\n告警依据: {}\n路径核验: {}\n{}\n\n原文档上下文:\n{}\n\n目标原文行:\n{}",
        detail.summary.name,
        detail.truth_anchor.tech_stack,
        detail.truth_anchor.package_manager,
        detail.truth_anchor.top_dirs,
        detail.truth_anchor.recent_hot_dirs,
        last_commit,
        fact.source_label,
        fact.editable,
        doc_updated,
        fact.category,
        fact.pinned,
        fact.status,
        fact.evidence,
        ref_paths_str,
        missing_hint,
        ctx_block,
        original_line
    )
}

/// Analyze a single project memory fact with LLM: translate English to clear Chinese,
/// cross-check against repo truth anchors, and advise the user on how to handle it.
pub fn analyze_memory_fact_with_llm(
    project_path: &str,
    fact_id: &str,
) -> Result<MemoryFactAnalysis> {
    let detail = inspect_project_memory(project_path)?;
    let fact = detail
        .facts
        .iter()
        .find(|f| f.id == fact_id)
        .ok_or_else(|| CageError::NotFound("未找到目标记忆条目".into()))?;

    let original_line = load_fact_original_line(fact);
    let detected_lang = detect_text_lang(&original_line).to_string();
    let user_prompt = build_fact_context_summary(&detail, fact, &original_line);

    let system_prompt = r#"你是资深架构师与代码库文档审校专家。请针对指定的单条【项目记忆】，结合【仓库真实锚点】、【路径核验】与【上下文】，用清晰简洁的中文向开发者做深度解析，帮助其决定如何修正。
要求（遵循三分类认知克制原则，禁止轻率覆写稳定约束）：
1. 若原文包含英文，zh_translation 必须给出准确、地道的中文翻译（保留代码路径、命令、变量名原文不翻译）；若原文已是中文，zh_translation 用一句话提炼其核心含义。
2. 先输出 analysis（推理先于结论！）：用 2~3 句中文客观核查该条记忆与当前仓库真实文件/提交时间的对应关系，并判断属于：
   - 明确过时或错误（仓库证据确定推翻）→ 建议 rewrite 或 delete；
   - 局部情境/临时说明 → 保留主规则，仅补充边界说明；
   - 已置顶保护（pinned=true）或核心安全约束（constraint）且无确定反证 → 默认 keep，禁止凭臆测降级。
3. recommended_direction 用 1 句具体建议告诉开发者如何修改。
4. 严格按以下字段顺序输出合法 JSON（先 analysis 后 verdict / recommended_action，不要 markdown 代码块）：
{"zh_translation":"中文翻译或核心意译","analysis":"结合仓库锚点的客观研判","verdict":"accurate|outdated|incorrect|ambiguous","recommended_action":"keep|rewrite|delete|promote","recommended_direction":"一句话修改方向建议"}"#;

    let completion = crate::llm::chat_complete_for_role("audit", system_prompt, &user_prompt)?;
    parse_fact_analysis_json(
        &fact.id,
        original_line,
        detected_lang,
        &completion.content,
        format!("{} / {}", completion.provider_name, completion.model_id),
        completion.latency_ms,
    )
}

fn parse_fact_analysis_json(
    fact_id: &str,
    original_line: String,
    detected_lang: String,
    raw_content: &str,
    model_used: String,
    latency_ms: u64,
) -> Result<MemoryFactAnalysis> {
    let parsed = parse_json_object(raw_content)?;
    let zh_translation = parsed
        .get("zh_translation")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CageError::Command("模型未返回有效中文解读，请重试".into()))?;
    let verdict_raw = parsed
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("ambiguous")
        .trim()
        .to_ascii_lowercase();
    let verdict = match verdict_raw.as_str() {
        "accurate" | "outdated" | "incorrect" | "ambiguous" => verdict_raw,
        _ => "ambiguous".into(),
    };
    let analysis = parsed
        .get("analysis")
        .and_then(|v| v.as_str())
        .unwrap_or("已结合仓库上下文完成分析。")
        .trim()
        .to_string();
    let action_raw = parsed
        .get("recommended_action")
        .and_then(|v| v.as_str())
        .unwrap_or("rewrite")
        .trim()
        .to_ascii_lowercase();
    let recommended_action = match action_raw.as_str() {
        "keep" | "rewrite" | "delete" | "promote" => action_raw,
        _ => "rewrite".into(),
    };
    let recommended_direction = parsed
        .get("recommended_direction")
        .and_then(|v| v.as_str())
        .unwrap_or("请结合实际代码输入修改意见。")
        .trim()
        .to_string();

    Ok(MemoryFactAnalysis {
        fact_id: fact_id.to_string(),
        original_line,
        detected_lang,
        zh_translation,
        verdict,
        analysis,
        recommended_action,
        recommended_direction,
        model_used,
        latency_ms,
    })
}

/// Generate or iteratively refine a single-line rewrite draft using the configured LLM Hub.
/// Supports explicit user instructions and multi-round revision; never writes to disk automatically.
pub fn draft_memory_rewrite_with_llm(
    project_path: &str,
    fact_id: &str,
    user_instruction: Option<&str>,
    current_draft: Option<&str>,
    previous_analysis: Option<&str>,
) -> Result<MemoryRewriteDraft> {
    let detail = inspect_project_memory(project_path)?;
    let fact = detail
        .facts
        .iter()
        .find(|f| f.id == fact_id)
        .ok_or_else(|| CageError::NotFound("未找到目标记忆条目".into()))?;

    let original_line = load_fact_original_line(fact);
    let base_ctx = build_fact_context_summary(&detail, fact, &original_line);

    let mut extra = String::new();
    if let Some(an) = previous_analysis.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        extra.push_str(&format!("\n\n前置 AI 分析结论:\n{an}"));
    }
    if let Some(draft) = current_draft.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        extra.push_str(&format!("\n\n上一轮改写草稿:\n{draft}"));
    }
    if let Some(instr) = user_instruction.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        extra.push_str(&format!("\n\n【用户明确修改意见（最高优先级，必须严格落实）】:\n{instr}"));
    }

    let system_prompt = r#"你是严谨的代码库文档纠偏助手。请根据【仓库真实锚点】、【上下文】以及【用户明确修改意见】（若提供），精准改写目标那一行记忆，供用户评估确认。
要求：
1. 若用户给出了修改意见，必须以用户意见为最高优先级准确落实；若有上一轮草稿，则在上一轮草稿基础上继续迭代优化；若未给出用户指令且条目为已置顶/安全约束，仅修正确凿漂移路径或命令，切勿削弱核心安全前提。
2. 严禁编造仓库中不存在的新文件路径或未验证命令。
3. 严格保留目标行原有的缩进与 Markdown 列表前缀（如 `- `），且 replacement_line 必须是**单行文本**（不含换行符）。
4. 语言策略：除非用户明确要求翻译或改用中文/英文，否则严格保持原文档所在语言（英文文档保持地道英文，中文文档保持中文）。
5. zh_preview：用清晰中文解释改写后的完整语义（尤其是当 replacement_line 为英文时，提供准确中文对照方便用户快速评估）。
6. 严格按以下字段顺序输出合法 JSON（先 reason 再输出 replacement_line，不要 markdown 代码块）：
{"reason": "不超过40字的改动依据", "replacement_line": "改写后的完整单行文本", "zh_preview": "改写结果的中文对照语义"}"#;

    let user_prompt = format!("{base_ctx}{extra}");
    let completion = crate::llm::chat_complete_for_role("default", system_prompt, &user_prompt)?;
    parse_rewrite_draft_json(
        &fact.id,
        original_line,
        &completion.content,
        format!("{} / {}", completion.provider_name, completion.model_id),
        completion.latency_ms,
    )
}

fn parse_rewrite_draft_json(
    fact_id: &str,
    original_line: String,
    raw_content: &str,
    model_used: String,
    latency_ms: u64,
) -> Result<MemoryRewriteDraft> {
    let parsed = parse_json_object(raw_content)?;
    let suggested_line = parsed
        .get("replacement_line")
        .and_then(|v| v.as_str())
        .map(|s| s.replace(['\r', '\n'], " ").trim_end().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CageError::Command("模型未返回有效改写文本，请重试".into()))?;
    let zh_preview = parsed
        .get("zh_preview")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let reason = parsed
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("已按修改意见完成改写")
        .trim()
        .to_string();

    Ok(MemoryRewriteDraft {
        fact_id: fact_id.to_string(),
        original_line,
        suggested_line,
        zh_preview,
        reason,
        model_used,
        latency_ms,
    })
}

fn parse_json_object(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if end > start {
            if let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end]) {
                return Ok(v);
            }
        }
    }
    Err(CageError::Command("AI 返回格式无法解析，请重试".into()))
}

// ---------------------------------------------------------------------------
// 5. Promote Read-Only Memory Fact to Project Doc (AGENTS.md / CLAUDE.md)
// ---------------------------------------------------------------------------

pub fn promote_memory_to_doc(
    project_path: &str,
    target_rel_path: &str,
    content_line: &str,
    dismiss_fact_id: Option<&str>,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    promote_memory_to_doc_in(
        &bak_dir,
        project_path,
        target_rel_path,
        content_line,
        dismiss_fact_id,
        dry_run,
    )
}

fn promote_memory_to_doc_in(
    bak_dir: &Path,
    project_path: &str,
    target_rel_path: &str,
    content_line: &str,
    dismiss_fact_id: Option<&str>,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound("仅支持写入本地项目目录".into()));
    }
    let clean_rel = target_rel_path.trim().trim_start_matches('/');
    if clean_rel.is_empty() || clean_rel.contains("..") {
        return Err(CageError::SafetyBlocked("无效的目标文档相对路径".into()));
    }
    let target = root.join(clean_rel);
    validate_writable_doc(&target)?;
    ensure_writable_memory_path_confined(project_path, &target)?;

    let body_text = content_line
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string();
    if body_text.is_empty() {
        return Err(CageError::Command("写入内容不能为空".into()));
    }
    let bullet_line = if body_text.starts_with("- ") || body_text.starts_with("* ") {
        body_text
    } else {
        format!("- {body_text}")
    };

    let existing = if target.exists() {
        fs::read_to_string(&target)?
    } else {
        String::new()
    };

    // Idempotency guard: prevent duplicate bullets when promoting/approving an already-present rule.
    let norm_new: String = bullet_line
        .trim_start_matches(['-', '*', ' '])
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(|c| c.to_lowercase())
        .collect();
    if !norm_new.is_empty()
        && existing.lines().any(|l| {
            let nl: String = l
                .trim()
                .trim_start_matches(['-', '*', '>', ' '])
                .chars()
                .filter(|c| !c.is_whitespace())
                .flat_map(|c| c.to_lowercase())
                .collect();
            nl == norm_new
        })
    {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run,
            undo_id: None,
            changed_files: Vec::new(),
            diffs: Vec::new(),
            message: format!("{clean_rel} 已包含相同记忆条目，无需重复写入"),
        });
    }

    let mut next_content = existing.clone();
    let heading = "## 项目关键记忆";
    let inserted_line_num;

    if existing.trim().is_empty() {
        next_content = format!("# 项目约定\n\n{heading}\n\n{bullet_line}\n");
        inserted_line_num = 5;
    } else if let Some(sec_idx) = existing.lines().position(|l| l.trim() == heading) {
        let mut lines: Vec<String> = existing.lines().map(|l| l.to_string()).collect();
        let mut insert_at = lines.len();
        for (i, l) in lines.iter().enumerate().skip(sec_idx + 1) {
            let t = l.trim_start();
            if t.starts_with("# ") || t.starts_with("## ") {
                insert_at = i;
                break;
            }
        }
        // Keep blank lines before the next heading outside the inserted bullet
        while insert_at > sec_idx + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
        lines.insert(insert_at, bullet_line.clone());
        inserted_line_num = insert_at + 1;
        next_content = lines.join("\n");
        next_content.push('\n');
    } else {
        if !next_content.ends_with('\n') {
            next_content.push('\n');
        }
        next_content.push('\n');
        next_content.push_str(heading);
        next_content.push_str("\n\n");
        inserted_line_num = next_content.lines().count() + 1;
        next_content.push_str(&bullet_line);
        next_content.push('\n');
    }

    let diff = MemoryLineDiff {
        path: target.display().to_string(),
        label: clean_rel.to_string(),
        line_number: inserted_line_num,
        old_line: String::new(),
        new_line: bullet_line.clone(),
    };

    if dry_run {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run: true,
            undo_id: None,
            changed_files: vec![target.display().to_string()],
            diffs: vec![diff],
            message: format!("预览：将写入 {clean_rel}"),
        });
    }

    let mut bak_rec = create_file_backup(bak_dir, &target, 0)?;
    atomic_write_text(&target, &next_content)?;
    bak_rec.post_sha256 = Some(sha256_text(&next_content));
    let summary = format!("沉淀关键记忆至 {clean_rel}");
    let undo_id = record_undo_entry_in(bak_dir, project_path, "promote", summary, vec![bak_rec])?;
    if let Some(fid) = dismiss_fact_id {
        let _ = toggle_dismiss_memory_fact(fid, true);
    }
    invalidate_memory_cache();

    Ok(MemoryMutationResult {
        ok: true,
        dry_run: false,
        undo_id: Some(undo_id),
        changed_files: vec![target.display().to_string()],
        diffs: vec![diff],
        message: format!("已写入 {clean_rel}"),
    })
}

/// Atomically promotes a candidate rule into `target_rel_path` AND optionally syncs sibling
/// canonical rule targets under ONE single `MemoryUndoEntry` (fixing FM-5 split-undo drift).
#[allow(clippy::too_many_arguments)]
pub(crate) fn promote_candidate_with_optional_sync_in(
    bak_dir: &Path,
    project_path: &str,
    candidate_id: &str,
    target_rel_path: &str,
    content_line: &str,
    also_sync_all: bool,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound("仅支持写入本地项目目录".into()));
    }
    let clean_rel = target_rel_path.trim().trim_start_matches('/');
    if clean_rel.is_empty() || clean_rel.contains("..") {
        return Err(CageError::SafetyBlocked("无效的目标文档相对路径".into()));
    }
    let target = root.join(clean_rel);
    validate_writable_doc(&target)?;
    ensure_writable_memory_path_confined(project_path, &target)?;

    let body_text = content_line
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string();
    if body_text.is_empty() {
        return Err(CageError::Command("写入内容不能为空".into()));
    }
    let bullet_line = if body_text.starts_with("- ") || body_text.starts_with("* ") {
        body_text
    } else {
        format!("- {body_text}")
    };

    let existing = if target.exists() {
        fs::read_to_string(&target)?
    } else {
        String::new()
    };

    let norm_new: String = bullet_line
        .trim_start_matches(['-', '*', ' '])
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(|c| c.to_lowercase())
        .collect();
    let already_present = !norm_new.is_empty()
        && existing.lines().any(|l| {
            let nl: String = l
                .trim()
                .trim_start_matches(['-', '*', '>', ' '])
                .chars()
                .filter(|c| !c.is_whitespace())
                .flat_map(|c| c.to_lowercase())
                .collect();
            nl == norm_new
        });

    let heading = "## 项目关键记忆";
    let (next_primary, inserted_line_num) = if already_present {
        (existing.clone(), 1usize)
    } else if existing.trim().is_empty() {
        (format!("# 项目约定\n\n{heading}\n\n{bullet_line}\n"), 5)
    } else if let Some(sec_idx) = existing.lines().position(|l| l.trim() == heading) {
        let mut lines: Vec<String> = existing.lines().map(|l| l.to_string()).collect();
        let mut insert_at = lines.len();
        for (i, l) in lines.iter().enumerate().skip(sec_idx + 1) {
            let t = l.trim_start();
            if t.starts_with("# ") || t.starts_with("## ") {
                insert_at = i;
                break;
            }
        }
        while insert_at > sec_idx + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
        lines.insert(insert_at, bullet_line.clone());
        let mut joined = lines.join("\n");
        joined.push('\n');
        (joined, insert_at + 1)
    } else {
        let mut buf = existing.clone();
        if !buf.ends_with('\n') {
            buf.push('\n');
        }
        buf.push('\n');
        buf.push_str(heading);
        buf.push_str("\n\n");
        let ln = buf.lines().count() + 1;
        buf.push_str(&bullet_line);
        buf.push('\n');
        (buf, ln)
    };

    let mut staged: Vec<(PathBuf, String, MemoryLineDiff)> = Vec::new();
    if !already_present {
        staged.push((
            target.clone(),
            next_primary.clone(),
            MemoryLineDiff {
                path: target.display().to_string(),
                label: clean_rel.to_string(),
                line_number: inserted_line_num,
                old_line: String::new(),
                new_line: bullet_line.clone(),
            },
        ));
    }

    if also_sync_all {
        let sync_staged = crate::memory_sync::stage_canonical_rule_sync_from_body(
            &root,
            clean_rel,
            &next_primary,
            &[],
        )?;
        staged.extend(sync_staged);
    }

    if staged.is_empty() {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run,
            undo_id: None,
            changed_files: Vec::new(),
            diffs: Vec::new(),
            message: format!("{clean_rel} 及同步目标已包含相同内容，无需重复写入"),
        });
    }

    let changed_files: Vec<String> = staged
        .iter()
        .map(|(p, _, _)| p.display().to_string())
        .collect();
    let diffs: Vec<MemoryLineDiff> = staged.iter().map(|(_, _, d)| d.clone()).collect();

    if dry_run {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run: true,
            undo_id: None,
            changed_files: changed_files.clone(),
            diffs,
            message: format!(
                "演练预览：将写入 {clean_rel}{}",
                if changed_files.len() > 1 {
                    format!(" 并同步 {} 份规则文件", changed_files.len() - 1)
                } else {
                    String::new()
                }
            ),
        });
    }

    // Validate confinement on every staged target before writing anything.
    for (p, _, _) in &staged {
        validate_writable_doc(p)?;
        ensure_writable_memory_path_confined(project_path, p)?;
    }

    let mut backups: Vec<MemoryUndoFileRecord> = Vec::new();
    for (seq, (p, content, _)) in staged.iter().enumerate() {
        let mut bak_rec = create_file_backup(bak_dir, p, seq)?;
        if let Err(err) = atomic_write_text(p, content) {
            for prev in backups.iter().rev() {
                let pt = PathBuf::from(&prev.target_path);
                if prev.existed_before {
                    if let Ok(orig) = fs::read_to_string(&prev.backup_path) {
                        let _ = atomic_write_text(&pt, &orig);
                    }
                } else {
                    let _ = fs::remove_file(&pt);
                }
            }
            return Err(err);
        }
        bak_rec.post_sha256 = Some(sha256_text(content));
        backups.push(bak_rec);
    }

    let summary = if changed_files.len() > 1 {
        format!(
            "批准候选记忆写入 {clean_rel} 并同步 {} 份规则",
            changed_files.len() - 1
        )
    } else {
        format!("批准候选记忆写入 {clean_rel}")
    };
    let undo_id = record_undo_entry_with_candidate_in(
        bak_dir,
        project_path,
        "approve_candidate",
        summary,
        backups,
        Some(candidate_id.to_string()),
    )?;
    invalidate_memory_cache();

    Ok(MemoryMutationResult {
        ok: true,
        dry_run: false,
        undo_id: Some(undo_id),
        changed_files,
        diffs,
        message: format!("已写入 {clean_rel}"),
    })
}

fn short_label(project_path: &str, full_path: &str) -> String {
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

fn fnv1a(input: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_git_rename_fuzzy_path_and_pm_replacements() {
        let script_re =
            Regex::new(r"(?i)\b(npm|yarn|pnpm|bun)\s+(?:run\s+)?([a-zA-Z0-9:_-]{2,32})").unwrap();

        let mut rel_paths = HashSet::new();
        rel_paths.insert("src/app/router.tsx".to_string());
        rel_paths.insert("src/components/memory_panel.tsx".to_string());
        let mut renamed = HashMap::new();
        renamed.insert("src/old_router.tsx".to_string(), "src/app/router.tsx".to_string());
        let mut pms = HashSet::new();
        pms.insert("pnpm".to_string());
        let mut scripts = HashSet::new();
        scripts.insert("build".to_string());

        // 1. Git rename -> high confidence exact proposal
        let fix_rename = compute_suggested_fix(
            "- 路由入口位于 `src/old_router.tsx`，禁止随意改动。",
            &[PathCheck {
                path: "src/old_router.tsx".into(),
                exists: false,
            }],
            &rel_paths,
            &renamed,
            &pms,
            &scripts,
            &script_re,
        )
        .unwrap();
        assert_eq!(fix_rename.kind, "path_rename");
        assert_eq!(fix_rename.confidence, "high");
        assert!(fix_rename.replacement_line.contains("src/app/router.tsx"));

        // 2. Fuzzy basename match -> suggests real moved path
        let fix_fuzzy = compute_suggested_fix(
            "- 记忆面板在 `src/views/memory_panel.tsx`。",
            &[PathCheck {
                path: "src/views/memory_panel.tsx".into(),
                exists: false,
            }],
            &rel_paths,
            &HashMap::new(),
            &pms,
            &scripts,
            &script_re,
        )
        .unwrap();
        assert_eq!(fix_fuzzy.kind, "path_fuzzy");
        assert_eq!(fix_fuzzy.new_token, "src/components/memory_panel.tsx");

        // 3. Package manager drift -> replaces npm run build with pnpm run build
        let fix_pm = compute_suggested_fix(
            "- 打包请运行 `npm run build`。",
            &[],
            &rel_paths,
            &HashMap::new(),
            &pms,
            &scripts,
            &script_re,
        )
        .unwrap();
        assert_eq!(fix_pm.kind, "command_pm");
        assert_eq!(fix_pm.confidence, "high");
        assert_eq!(fix_pm.replacement_line, "- 打包请运行 `pnpm run build`。");

        // 4. Generic basename (`src`) must NOT suggest unrelated platform subtree
        let mut generic_paths = rel_paths.clone();
        generic_paths.insert("flutter/android/app/src".to_string());
        let no_bad_fix = compute_suggested_fix(
            "- Web 逻辑位于 `flutter/web/js/src/`。",
            &[PathCheck {
                path: "flutter/web/js/src/".into(),
                exists: false,
            }],
            &generic_paths,
            &HashMap::new(),
            &pms,
            &scripts,
            &script_re,
        );
        assert!(no_bad_fix.is_none());
    }

    #[test]
    fn replaces_line_with_cross_file_sync_and_undoes_atomically() {
        let root = std::env::temp_dir().join(format!("cage_mfix_sync_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let agents_md = root.join("AGENTS.md");
        let claude_md = root.join("CLAUDE.md");
        fs::write(&agents_md, "# 约定\n- 入口在 `src/old.rs`\n").unwrap();
        fs::write(&claude_md, "# Claude\n- 入口文件 `src/old.rs`\n").unwrap();

        let syncs = find_cross_file_occurrences(
            root.to_str().unwrap(),
            agents_md.to_str().unwrap(),
            "src/old.rs",
            "src/new.rs",
        );
        assert_eq!(syncs.len(), 1);
        assert_eq!(syncs[0].label, "CLAUDE.md");

        let res = replace_memory_line_in(
            &bak,
            root.to_str().unwrap(),
            agents_md.to_str().unwrap(),
            2,
            "- 入口在 `src/new.rs`",
            &[CrossFileSyncItem {
                path: syncs[0].path.clone(),
                line_number: syncs[0].line_number,
                new_line: syncs[0].new_line.clone(),
                expected_old_line: None,
                expected_file_sha256: None,
            }],
            false,
        )
        .unwrap();
        assert_eq!(res.changed_files.len(), 2);
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/new.rs"));
        assert!(fs::read_to_string(&claude_md).unwrap().contains("src/new.rs"));

        let undo_id = res.undo_id.unwrap();
        let undo_res = undo_memory_edit_in(&bak, &undo_id).unwrap();
        assert_eq!(undo_res.changed_files.len(), 2);
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/old.rs"));
        assert!(fs::read_to_string(&claude_md).unwrap().contains("src/old.rs"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn promotes_readonly_fact_to_agents_md_and_undoes_cleanly() {
        let root = std::env::temp_dir().join(format!("cage_mfix_prom_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let res = promote_memory_to_doc_in(
            &bak,
            root.to_str().unwrap(),
            "AGENTS.md",
            "默认使用 pnpm 管理前端依赖",
            None,
            false,
        )
        .unwrap();
        let target = root.join("AGENTS.md");
        assert!(target.exists());
        assert!(fs::read_to_string(&target)
            .unwrap()
            .contains("- 默认使用 pnpm 管理前端依赖"));

        // Undo deletes the newly created file because existed_before == false!
        undo_memory_edit_in(&bak, &res.undo_id.unwrap()).unwrap();
        assert!(!target.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_cross_doc_conflict_and_undoes() {
        let root = std::env::temp_dir().join(format!("cage_mfix_conf_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("docs")).unwrap();

        let agents_md = root.join("AGENTS.md");
        let old_notes = root.join("docs/old-notes.md");
        fs::write(&agents_md, "- 生产数据库统一使用 PostgreSQL 存储核心业务数据。\n").unwrap();
        fs::write(&old_notes, "- 数据库默认采用 SQLite 本地嵌入式文件存储。\n").unwrap();

        let detail = inspect_project_memory(root.to_str().unwrap()).unwrap();
        assert!(!detail.conflicts.is_empty());
        let conf = &detail.conflicts[0];
        let (winner_id, loser_id) = if conf.left_label == "AGENTS.md" {
            (&conf.left_fact_id, &conf.right_fact_id)
        } else {
            (&conf.right_fact_id, &conf.left_fact_id)
        };

        // Dry run shows diff without changing file
        let preview = resolve_memory_conflict_in(
            &bak,
            root.to_str().unwrap(),
            winner_id,
            loser_id,
            None,
            true,
        )
        .unwrap();
        assert!(preview.dry_run);
        assert_eq!(preview.diffs.len(), 1);
        assert!(preview.diffs[0].new_line.contains("PostgreSQL"));
        assert!(fs::read_to_string(&old_notes).unwrap().contains("SQLite"));

        // Real apply rewrites losing doc and creates Undo entry
        let applied = resolve_memory_conflict_in(
            &bak,
            root.to_str().unwrap(),
            winner_id,
            loser_id,
            None,
            false,
        )
        .unwrap();
        assert!(fs::read_to_string(&old_notes).unwrap().contains("PostgreSQL"));

        // Undo restores SQLite cleanly
        undo_memory_edit_in(&bak, &applied.undo_id.unwrap()).unwrap();
        assert!(fs::read_to_string(&old_notes).unwrap().contains("SQLite"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn batch_applies_multi_file_fixes_and_undoes_atomically() {
        let root = std::env::temp_dir().join(format!("cage_mfix_batch_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let f1 = root.join("AGENTS.md");
        let f2 = root.join("CLAUDE.md");
        fs::write(&f1, "# A\n- Run `npm run build`\n- Entry `src/old.rs`\n").unwrap();
        fs::write(&f2, "# C\n- Run `npm run test`\n").unwrap();

        let items = vec![
            BatchFixItem {
                source_path: f1.display().to_string(),
                line_number: 2,
                new_line: "- Run `pnpm run build`".into(),
                expected_old_line: None,
                expected_file_sha256: None,
            },
            BatchFixItem {
                source_path: f1.display().to_string(),
                line_number: 3,
                new_line: "- Entry `src/new.rs`".into(),
                expected_old_line: None,
                expected_file_sha256: None,
            },
            BatchFixItem {
                source_path: f2.display().to_string(),
                line_number: 2,
                new_line: "- Run `pnpm run test`".into(),
                expected_old_line: None,
                expected_file_sha256: None,
            },
        ];

        let res = apply_line_replacements_in(
            &bak,
            root.to_str().unwrap(),
            "batch",
            "批量修复 3 处记忆漂移",
            &items,
            false,
        )
        .unwrap();
        assert_eq!(res.changed_files.len(), 2);
        assert_eq!(res.diffs.len(), 3);
        assert!(fs::read_to_string(&f1).unwrap().contains("pnpm run build"));
        assert!(fs::read_to_string(&f1).unwrap().contains("src/new.rs"));
        assert!(fs::read_to_string(&f2).unwrap().contains("pnpm run test"));

        // Single undo restores both files atomically
        undo_memory_edit_in(&bak, &res.undo_id.unwrap()).unwrap();
        assert!(fs::read_to_string(&f1).unwrap().contains("npm run build"));
        assert!(fs::read_to_string(&f1).unwrap().contains("src/old.rs"));
        assert!(fs::read_to_string(&f2).unwrap().contains("npm run test"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_lang_and_parses_ai_analysis_and_guided_rewrite_json() {
        assert_eq!(
            detect_text_lang("- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`."),
            "en"
        );
        assert_eq!(detect_text_lang("- 默认使用 pnpm 管理前端依赖。"), "zh");

        let raw_analysis = r#"```json
        {"zh_translation":"对应的 Web 端逻辑必须使用 TS/JS 编写并放置在 `flutter/web/js/src/` 目录下。","verdict":"outdated","analysis":"当前仓库中该路径已不存在，前端逻辑已迁移。","recommended_action":"rewrite","recommended_direction":"核实当前 Web 目录位置后更新路径，保留语言约束。"}
        ```"#;
        let analysis = parse_fact_analysis_json(
            "fact-en-1",
            "- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`.".into(),
            "en".into(),
            raw_analysis,
            "DeepSeek / deepseek-reasoner".into(),
            612,
        )
        .unwrap();
        assert_eq!(analysis.verdict, "outdated");
        assert_eq!(analysis.recommended_action, "rewrite");
        assert!(analysis.zh_translation.contains("flutter/web/js/src/"));

        let raw_draft = r#"{"replacement_line":"- The matching Web-side logic must be written in TypeScript under `web/src/`.","zh_preview":"对应的 Web 端逻辑必须使用 TypeScript 编写在 `web/src/` 目录下。","reason":"已按用户意见保留英文并将路径更新为 web/src/"}"#;
        let draft = parse_rewrite_draft_json(
            "fact-en-1",
            "- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`.".into(),
            raw_draft,
            "DeepSeek / deepseek-chat".into(),
            390,
        )
        .unwrap();
        assert!(draft.suggested_line.contains("web/src/"));
        assert!(draft.zh_preview.unwrap().contains("TypeScript"));
    }

    #[test]
    fn promote_memory_to_doc_inserts_under_existing_section_before_next_heading() {
        let root = std::env::temp_dir().join(format!(
            "cage_promote_section_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let bak = root.join(".bak");
        fs::create_dir_all(&bak).unwrap();
        let doc = root.join("AGENTS.md");
        fs::write(
            &doc,
            "# 规范\n\n## 项目关键记忆\n\n- 旧规则一\n\n## 发布流程\n\n- 使用 git tag\n",
        )
        .unwrap();

        let res = promote_memory_to_doc_in(
            &bak,
            root.to_str().unwrap(),
            "AGENTS.md",
            "新规则二",
            None,
            false,
        )
        .unwrap();
        let content = fs::read_to_string(&doc).unwrap();
        let idx_new = content.find("- 新规则二").expect("new bullet present");
        let idx_next = content.find("## 发布流程").expect("next heading present");
        assert!(
            idx_new < idx_next,
            "new bullet should be inserted inside ## 项目关键记忆 before ## 发布流程, got:\n{content}"
        );
        assert_eq!(res.diffs[0].line_number, 6);

        // FM-9: promoting an identical rule a second time must be an idempotent no-op (no duplicate bullet!)
        let dup = promote_memory_to_doc_in(
            &bak,
            root.to_str().unwrap(),
            "AGENTS.md",
            "新规则二",
            None,
            false,
        )
        .unwrap();
        assert!(dup.changed_files.is_empty());
        assert_eq!(fs::read_to_string(&doc).unwrap().matches("新规则二").count(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fm2_negation_guard_prevents_inverting_rules_and_corrupting_lockfiles() {
        let script_re =
            Regex::new(r"(?i)\b(npm|yarn|pnpm|bun)\s+(?:run\s+)?([a-zA-Z0-9:_-]{2,32})").unwrap();
        let mut pms = HashSet::new();
        pms.insert("pnpm".to_string());
        let mut scripts = HashSet::new();
        scripts.insert("build".to_string());

        // Negated prohibition must NOT propose replacing npm with pnpm (which would invert the rule!)
        let fix = compute_suggested_fix(
            "- 禁止运行 `npm run build`，请统一使用 `pnpm run build`。",
            &[],
            &HashSet::new(),
            &HashMap::new(),
            &pms,
            &scripts,
            &script_re,
        );
        assert!(
            fix.is_none(),
            "negated command must not trigger inverted fix, got: {fix:?}"
        );

        // Word-bounded PM conflict replacement must NEVER corrupt `pnpm-lock.yaml` into `npm-lock.yaml`
        let replaced = synthesize_conflict_replacement(
            "- 依赖锁文件是 `pnpm-lock.yaml`，构建请执行 `pnpm run build`。",
            "- 构建使用 `npm run build`。",
        );
        assert!(
            replaced.contains("pnpm-lock.yaml"),
            "lockfile name must stay intact, got: {replaced}"
        );
        assert!(
            replaced.contains("npm run build"),
            "command invocation should update to npm run build, got: {replaced}"
        );

        // Cross-file occurrence search must respect token boundaries, skip code fences, and skip negated lines
        let root = std::env::temp_dir().join(format!("cage_mfix_bounds_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let src_doc = root.join("AGENTS.md");
        let sibling = root.join("CLAUDE.md");
        fs::write(&src_doc, "- 入口 `src/app`\n").unwrap();
        fs::write(
            &sibling,
            "# Notes\n\
             - 配置在 `src/app_config.rs` 中\n\
             - 禁止修改 `src/app` 旧入口\n\
             ```\n\
             src/app\n\
             ```\n\
             - 真实入口为 `src/app` 目录\n",
        )
        .unwrap();
        let cands = find_cross_file_occurrences(
            root.to_str().unwrap(),
            src_doc.to_str().unwrap(),
            "src/app",
            "src/runtime",
        );
        assert_eq!(cands.len(), 1, "expected only 1 safe match, got: {cands:?}");
        assert_eq!(cands[0].line_number, 7);
        assert_eq!(cands[0].new_line, "- 真实入口为 `src/runtime` 目录");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fm5_cas_guards_reject_stale_edits_and_protect_undo_from_silent_clobber() {
        let root = std::env::temp_dir().join(format!("cage_mfix_cas_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let doc = root.join("AGENTS.md");
        fs::write(&doc, "# 规范\n- 旧规则 A\n").unwrap();
        let old_sha = sha256_text(&fs::read_to_string(&doc).unwrap());

        // Simulate external concurrent edit shifting line 2 before Cage writes
        fs::write(&doc, "# 规范\n- 外部刚插入的新行\n- 旧规则 A\n").unwrap();

        // CAS with stale expected_old_line or expected_file_sha256 MUST fail with CageError::Conflict
        let err = replace_memory_line_checked_in(
            &bak,
            root.to_str().unwrap(),
            doc.to_str().unwrap(),
            2,
            "- 新规则 B",
            Some("- 旧规则 A"),
            Some(&old_sha),
            &[],
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, CageError::Conflict { line_number: 2, .. }),
            "expected CageError::Conflict, got: {err:?}"
        );
        // Disk must remain untouched
        assert!(fs::read_to_string(&doc).unwrap().contains("外部刚插入的新行"));

        // Now apply with fresh SHA + matching line
        let fresh_sha = sha256_text(&fs::read_to_string(&doc).unwrap());
        let applied = replace_memory_line_checked_in(
            &bak,
            root.to_str().unwrap(),
            doc.to_str().unwrap(),
            3,
            "- 新规则 B",
            Some("- 旧规则 A"),
            Some(&fresh_sha),
            &[],
            false,
        )
        .unwrap();
        let undo_id = applied.undo_id.unwrap();

        // External edit happens AFTER Cage mutation -> non-forced Undo must return Conflict!
        fs::write(&doc, "# 规范\n- 外部刚插入的新行\n- 新规则 B\n- 人工追加的重要备注\n").unwrap();
        let undo_err = undo_memory_edit_checked_in(&bak, &undo_id, false).unwrap_err();
        assert!(
            matches!(undo_err, CageError::Conflict { .. }),
            "non-forced undo after external modification must return Conflict, got: {undo_err:?}"
        );

        // Forced Undo restores backup AND writes a pre-undo safety snapshot in bak_dir
        let bak_count_before = fs::read_dir(&bak).unwrap().count();
        let forced = undo_memory_edit_checked_in(&bak, &undo_id, true).unwrap();
        assert!(forced.message.contains("撤销前已自动保留当前版本快照"));
        assert!(fs::read_to_string(&doc).unwrap().contains("旧规则 A"));
        let bak_count_after = fs::read_dir(&bak).unwrap().count();
        assert!(
            bak_count_after > bak_count_before,
            "forced undo must save a pre-undo safety snapshot"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fm7_rejects_writes_outside_project_confinement() {
        let base = std::env::temp_dir().join(format!("cage_mfix_confine_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside");
        let bak = base.join("_bak");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let outside_md = outside.join("secret.md");
        fs::write(&outside_md, "# Outside\n- do not touch\n").unwrap();

        let err = replace_memory_line_checked_in(
            &bak,
            repo.to_str().unwrap(),
            outside_md.to_str().unwrap(),
            2,
            "- hacked",
            None,
            None,
            &[],
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, CageError::SafetyBlocked(_)),
            "expected SafetyBlocked for out-of-repo write, got: {err:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase5_memory_fix_blocks_root_home_confinement_and_build_txt_manifests() {
        assert!(!is_writable_memory_doc(Path::new("/repo/CMakeLists.txt")));
        assert!(!is_writable_memory_doc(Path::new("/repo/requirements.txt")));
        assert!(!is_writable_memory_doc(Path::new("/repo/.env.md")));
        assert!(is_writable_memory_doc(Path::new("/repo/AGENTS.md")));
        assert!(is_writable_memory_doc(Path::new("/repo/.cursorrules")));

        let base = std::env::temp_dir().join(format!(
            "cage_mfix_p5_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let target = base.join("note.md");
        fs::write(&target, "# Note\n").unwrap();

        assert!(matches!(
            ensure_writable_memory_path_confined("/", &target),
            Err(CageError::SafetyBlocked(_))
        ));
        if let Some(home) = dirs::home_dir() {
            assert!(matches!(
                ensure_writable_memory_path_confined(&home.display().to_string(), &target),
                Err(CageError::SafetyBlocked(_))
            ));
        }

        let _ = fs::remove_dir_all(&base);
    }
}
