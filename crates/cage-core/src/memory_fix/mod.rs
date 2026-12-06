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
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use walkdir::WalkDir;

pub(super) static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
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
// Writable Document Guard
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

fn is_forbidden_project_root(canon: &Path, home_canon: Option<&Path>) -> bool {
    if canon.parent().is_none() {
        return true;
    }
    if let Some(h) = home_canon {
        if h == canon || h.starts_with(canon) {
            return true;
        }
        for rel in [
            ".claude",
            ".codex",
            ".gemini",
            ".zcode",
            ".pi",
            ".agents",
            ".agent",
            ".cursor",
            ".config",
            ".config/cage",
        ] {
            let root = h.join(rel);
            let canon_root = fs::canonicalize(&root).unwrap_or(root);
            if canon == canon_root || canon.starts_with(&canon_root) {
                return true;
            }
        }
    }
    if matches!(
        canon.to_str(),
        Some(
            "/" | "/Users"
                | "/home"
                | "/tmp"
                | "/private/tmp"
                | "/var"
                | "/private/var"
                | "/private"
                | "/Volumes"
        )
    ) {
        return true;
    }
    for sys_prefix in [
        "/etc",
        "/private/etc",
        "/usr",
        "/System",
        "/Library",
        "/Applications",
        "/opt",
        "/root",
    ] {
        let p = Path::new(sys_prefix);
        if canon == p || canon.starts_with(p) {
            return true;
        }
    }
    let tmp = std::env::temp_dir();
    let canon_tmp = fs::canonicalize(&tmp).unwrap_or_else(|_| tmp.clone());
    canon == tmp || canon == canon_tmp
}

pub fn validate_writable_project_root(project_path: &str) -> Result<PathBuf> {
    let root_canon = fs::canonicalize(project_path)?;
    let home_canon = dirs::home_dir().and_then(|h| fs::canonicalize(&h).ok());
    if is_forbidden_project_root(&root_canon, home_canon.as_deref()) {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：拒绝使用过宽的项目根目录 {}",
            root_canon.display()
        )));
    }
    Ok(root_canon)
}

/// Reject symlinks at every intermediate component under `root` and guarantee the target path
/// remains strictly inside `root` (never permitting escapes into `~/.claude`, `~/.gemini`, etc.).
pub(crate) fn ensure_repo_relative_memory_path_confined(
    root: &Path,
    rel: &str,
) -> Result<PathBuf> {
    let clean = rel.trim().trim_start_matches("./");
    if clean.is_empty()
        || clean.contains("..")
        || clean.starts_with('/')
        || clean.starts_with('\\')
        || clean.contains('\0')
        || clean.contains('\r')
        || clean.contains('\n')
    {
        return Err(CageError::SafetyBlocked("无效的目标文档相对路径".into()));
    }
    let rel_path = Path::new(clean);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                let lc = s.to_ascii_lowercase();
                if lc == ".git" || lc == ".env" || lc.starts_with(".env.") {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝将敏感路径 `{clean}` 用作记忆文档目标"
                    )));
                }
            }
            _ => {
                return Err(CageError::SafetyBlocked("无效的目标文档相对路径".into()));
            }
        }
    }
    let root_canon = validate_writable_project_root(&root.display().to_string())?;
    let mut cur = root_canon.clone();
    for comp in rel_path.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(CageError::SafetyBlocked(format!(
                        "安全护栏：拒绝跟随符号链接目标 `{clean}`"
                    )));
                }
            }
        }
    }
    validate_writable_doc(&cur)?;
    if cur.exists() {
        let resolved = fs::canonicalize(&cur)?;
        if !resolved.starts_with(&root_canon) {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：写入目标 `{clean}` 超出项目目录边界"
            )));
        }
    }
    Ok(cur)
}

/// Read an optional UTF-8 regular file with `O_NOFOLLOW` and a hard byte cap.
/// Returns `Ok(None)` when the path does not exist, and `Err(SafetyBlocked)` on symlinks or oversize files.
pub(crate) fn read_confined_text_capped(path: &Path, max_bytes: usize) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：拒绝读取符号链接文档 {}",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Ok(None);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CageError::Io(e)),
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：拒绝读取符号链接文档 {}",
                path.display()
            )));
        }
        Err(e) => return Err(CageError::Io(e)),
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：文档体积超出上限 ({} KiB)：{}",
            max_bytes / 1024,
            path.display()
        )));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| CageError::SafetyBlocked(format!("文档包含非 UTF-8 内容：{}", path.display())))
}

/// Rejects direct or intermediate symlink targets and ensures the canonical path stays confined inside either
/// `project_path` (when a local directory) or a known user agent-memory root (`~/.claude`, `~/.codex`, etc.).
pub(crate) fn ensure_writable_memory_path_confined(
    project_path: &str,
    target: &Path,
) -> Result<()> {
    let target_str = target.to_string_lossy();
    if target_str.contains('\0') || target_str.contains('\r') || target_str.contains('\n') {
        return Err(CageError::SafetyBlocked(
            "安全护栏：写入路径包含非法控制字符".into(),
        ));
    }
    for comp in target.components() {
        match comp {
            Component::ParentDir | Component::CurDir => {
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：拒绝包含相对遍历段（./ 或 ..）的写入路径 {}",
                    target.display()
                )));
            }
            Component::Normal(seg) => {
                let lc = seg.to_string_lossy().to_ascii_lowercase();
                if lc == ".git" || lc == ".env" || lc.starts_with(".env.") {
                    return Err(CageError::SafetyBlocked(format!(
                        "安全护栏：拒绝写入敏感路径 {}",
                        target.display()
                    )));
                }
            }
            _ => {}
        }
    }

    // Walk all existing ancestors of `target` (exempting macOS /tmp and /var system symlinks)
    // so intermediate symlink directories (e.g. `<repo>/.agent -> ~/.gemini/config`) cannot escape.
    {
        let mut check_anc: Vec<PathBuf> = Vec::new();
        let mut cur_opt = Some(target);
        while let Some(p) = cur_opt {
            if p == Path::new("/") || p == Path::new("/tmp") || p == Path::new("/var") {
                break;
            }
            check_anc.push(p.to_path_buf());
            cur_opt = p.parent();
        }
        for p in check_anc {
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() {
                    return Err(CageError::SafetyBlocked(format!(
                        "安全护栏：拒绝通过符号链接路径写入 {}",
                        target.display()
                    )));
                }
            }
        }
    }

    let resolved = if target.exists() {
        fs::canonicalize(target)?
    } else {
        let mut cur = target.parent();
        let mut suffix_parts = Vec::new();
        if let Some(fname) = target.file_name() {
            suffix_parts.push(fname.to_os_string());
        }
        let canon_ancestor = loop {
            match cur {
                Some(p) if p.exists() => break fs::canonicalize(p)?,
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
            if is_forbidden_project_root(&c, home_canon.as_deref()) {
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：拒绝使用过宽的项目根目录 {}",
                    c.display()
                )));
            }
            if target.starts_with(&proj_pb) || target.starts_with(&c) {
                if resolved.starts_with(&c) {
                    return Ok(());
                }
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：项目内目标 {} 超出当前仓库目录边界",
                    target.display()
                )));
            }
            // Project-scoped edits may target the repo itself or this repo's own Claude auto-memory dir,
            // never unrelated global agent instructions (`~/.claude/CLAUDE.md`, `~/.codex/`, `~/.agents/`).
            if let Some(home) = dirs::home_dir() {
                let claude_projects = home.join(".claude").join("projects");
                if let Ok(canon_cp) = fs::canonicalize(&claude_projects) {
                    for name in crate::memory::claude_project_dir_candidates(&proj_pb, &c) {
                        let mem_dir = claude_projects.join(&name).join("memory");
                        if let Ok(cm) = fs::canonicalize(&mem_dir) {
                            if cm.starts_with(&canon_cp) && !allowed_roots.contains(&cm) {
                                allowed_roots.push(cm);
                            }
                        }
                    }
                }
            }
            allowed_roots.push(c);
        }
    } else if project_path == "__cage_global_memory__" {
        if let Some(home) = dirs::home_dir() {
            for rel in [
                ".claude",
                ".codex",
                ".gemini",
                ".zcode",
                ".pi",
                ".agents",
                ".agent",
                ".dsh",
                ".orca/bots",
                ".config/cage",
            ] {
                let candidate = home.join(rel);
                if let Ok(c) = fs::canonicalize(&candidate) {
                    allowed_roots.push(c);
                }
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
        .unwrap_or_else(|e| e.into_inner());
    if let Some(parent) = target_file.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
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
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        loop {
            let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(CageError::Io(err));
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

pub(super) fn detect_line_ending(raw: &str) -> &'static str {
    if raw.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

pub(crate) fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
    #[cfg(unix)]
    let existing_mode = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：拒绝原子覆写符号链接目标 {}",
                    path.display()
                )));
            }
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o777)
        }
        Err(_) => None,
    };
    #[cfg(not(unix))]
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：拒绝原子覆写符号链接目标 {}",
                path.display()
            )));
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let orig_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cage_doc");
    let pid = std::process::id();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{orig_name}.{pid}.{seq}.cage.tmp"));
    let write_res: std::io::Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
            if let Some(mode) = existing_mode {
                opts.mode(mode);
            }
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        if let Some(mode) = existing_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(mode));
        }
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(err));
    }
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
    load_undo_history_for_project, preview_undo_memory_edit_checked, remove_memory_line_checked,
    undo_memory_edit, undo_memory_edit_checked,
};
pub(crate) use undo::{
    create_file_backup_from_content, find_undo_entry_by_id, history_file_in,
    record_undo_entry_unlocked_in, remove_memory_line_checked_in,
    rollback_staged_writes_and_cleanup, undo_memory_edit_checked_in,
};
#[cfg(test)]
pub(crate) use undo::undo_memory_edit_in;
