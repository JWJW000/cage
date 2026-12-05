use crate::memory::invalidate_memory_cache;
use crate::memory_fix::{
    atomic_write_text, backup_base_dir, create_file_backup,
    ensure_repo_relative_memory_path_confined, read_confined_text_capped, record_undo_entry_in,
    MemoryLineDiff, MemoryMutationResult,
};
use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static HOOK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const MAX_SYNC_DOC_BYTES: usize = 2 * 1024 * 1024;
const MAX_HOOK_FILE_BYTES: usize = 256 * 1024;

const SYNC_START_PREFIX: &str = "<!-- CAGE:SYNC:START";
const SYNC_END_MARKER: &str = "<!-- CAGE:SYNC:END -->";
const HOOK_START_MARKER: &str = "# CAGE-MEMORY-HOOK-START";
const HOOK_END_MARKER: &str = "# CAGE-MEMORY-HOOK-END";
const PRE_COMMIT_START_MARKER: &str = "# CAGE-PRE-COMMIT-HOOK-START";
const PRE_COMMIT_END_MARKER: &str = "# CAGE-PRE-COMMIT-HOOK-END";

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

struct TargetDef {
    id: &'static str,
    label: &'static str,
    rel_path: &'static str,
    is_cursor_mdc: bool,
}

const SYNC_TARGETS: &[TargetDef] = &[
    TargetDef {
        id: "agents",
        label: "AGENTS.md",
        rel_path: "AGENTS.md",
        is_cursor_mdc: false,
    },
    TargetDef {
        id: "claude",
        label: "CLAUDE.md",
        rel_path: "CLAUDE.md",
        is_cursor_mdc: false,
    },
    TargetDef {
        id: "gemini",
        label: "GEMINI.md",
        rel_path: "GEMINI.md",
        is_cursor_mdc: false,
    },
    TargetDef {
        id: "cursor",
        label: "Cursor Rule",
        rel_path: ".cursor/rules/cage-synced.mdc",
        is_cursor_mdc: true,
    },
    TargetDef {
        id: "copilot",
        label: "Copilot Instructions",
        rel_path: ".github/copilot-instructions.md",
        is_cursor_mdc: false,
    },
    TargetDef {
        id: "antigravity",
        label: "Antigravity Rule",
        rel_path: ".agent/rules/cage-synced.md",
        is_cursor_mdc: false,
    },
];

const CANONICAL_CANDIDATES: &[&str] = &[
    "AGENTS.md",
    "CLAUDE.md",
    "PROJECT_MEMORY.md",
    "GEMINI.md",
];

fn normalize_rel_prefix(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else {
            break;
        }
    }
    s.to_string()
}

fn pick_canonical_rel(root: &Path, requested: Option<&str>) -> (String, Vec<String>) {
    let mut available: Vec<String> = CANONICAL_CANDIDATES
        .iter()
        .filter(|rel| root.join(rel).is_file())
        .map(|s| (*s).to_string())
        .collect();

    if let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = normalize_rel_prefix(req);
        if !available.contains(&clean) && root.join(&clean).is_file() {
            available.insert(0, clean.clone());
        }
        return (clean, available);
    }

    let chosen = available
        .first()
        .cloned()
        .unwrap_or_else(|| "AGENTS.md".to_string());
    (chosen, available)
}

/// Strip any existing managed sync wrapper markers from canonical content so nested sync never recurses.
fn strip_existing_sync_markers(raw: &str) -> String {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with(SYNC_START_PREFIX) || t == SYNC_END_MARKER {
            continue;
        }
        out.push(line);
    }
    out.join("\n").trim().to_string()
}

fn build_managed_block(canonical_rel: &str, canonical_body: &str) -> String {
    let clean_body = strip_existing_sync_markers(canonical_body);
    format!(
        "<!-- CAGE:SYNC:START source=\"{canonical_rel}\" -->\n{clean_body}\n{SYNC_END_MARKER}"
    )
}

/// Locate a managed `<!-- CAGE:SYNC:START ... -->` .. `<!-- CAGE:SYNC:END -->` block
/// strictly on standalone trimmed lines outside Markdown code fences, stopping at the first
/// matching end marker so custom user content (or later fenced examples) is never wiped.
pub(crate) fn find_managed_sync_block_span(text: &str) -> Option<(usize, usize)> {
    let mut start_offset: Option<usize> = None;
    let mut in_fence = false;
    let mut offset = 0usize;
    for segment in text.split_inclusive('\n') {
        let line_no_nl = segment.trim_end_matches(['\r', '\n']);
        let trimmed = line_no_nl.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
        } else if !in_fence {
            if start_offset.is_none() {
                if trimmed.starts_with(SYNC_START_PREFIX) && trimmed.ends_with("-->") {
                    start_offset = Some(offset);
                }
            } else if trimmed == SYNC_END_MARKER {
                return Some((start_offset?, offset + line_no_nl.len()));
            }
        }
        offset += segment.len();
    }
    None
}

fn render_synced_target_content(
    existing: Option<&str>,
    canonical_rel: &str,
    canonical_body: &str,
    is_cursor_mdc: bool,
) -> String {
    let block = build_managed_block(canonical_rel, canonical_body);
    match existing {
        None => {
            if is_cursor_mdc {
                format!(
                    "---\ndescription: Synced project rules from {canonical_rel}\nalwaysApply: true\n---\n\n{block}\n"
                )
            } else {
                format!("{block}\n")
            }
        }
        Some(old) => {
            if let Some((start_idx, end_idx)) = find_managed_sync_block_span(old) {
                let mut out = String::with_capacity(old.len() + block.len());
                out.push_str(&old[..start_idx]);
                out.push_str(&block);
                out.push_str(&old[end_idx..]);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                return out;
            }
            if old.trim().is_empty() {
                if is_cursor_mdc {
                    format!(
                        "---\ndescription: Synced project rules from {canonical_rel}\nalwaysApply: true\n---\n\n{block}\n"
                    )
                } else {
                    format!("{block}\n")
                }
            } else {
                let mut out = old.trim_end().to_string();
                out.push_str("\n\n");
                out.push_str(&block);
                out.push('\n');
                out
            }
        }
    }
}

fn count_diff_lines(old: &str, new: &str) -> usize {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let shared = old_lines.len().min(new_lines.len());
    let mut changed = old_lines.len().abs_diff(new_lines.len());
    for i in 0..shared {
        if old_lines[i] != new_lines[i] {
            changed += 1;
        }
    }
    changed
}

fn validate_canonical_sync_source(root: &Path, canonical_rel: &str) -> Result<PathBuf> {
    ensure_repo_relative_memory_path_confined(root, canonical_rel)
}

/// Preview syncing a canonical project instruction file (`AGENTS.md`, `CLAUDE.md`, etc.)
/// into all cross-agent target rule files without modifying disk.
pub fn preview_canonical_rule_sync(
    project_path: &str,
    canonical_rel_path: Option<&str>,
) -> Result<RuleSyncPlan> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let (canonical_rel, available_sources) = pick_canonical_rel(&root, canonical_rel_path);
    let canonical_full = validate_canonical_sync_source(&root, &canonical_rel)?;
    let canonical_opt = read_confined_text_capped(&canonical_full, MAX_SYNC_DOC_BYTES)?;
    let canonical_exists = canonical_opt.is_some();
    let canonical_body = canonical_opt.unwrap_or_default();
    let canonical_line_count = canonical_body.lines().count();

    let mut targets = Vec::new();
    for def in SYNC_TARGETS {
        if def.rel_path.eq_ignore_ascii_case(&canonical_rel) {
            continue;
        }
        let target_full = ensure_repo_relative_memory_path_confined(&root, def.rel_path)?;
        let existing = read_confined_text_capped(&target_full, MAX_SYNC_DOC_BYTES)?;
        let exists = existing.is_some();
        let already_synced = existing
            .as_deref()
            .and_then(find_managed_sync_block_span)
            .is_some();

        let (in_sync, status, changed_lines) = if !canonical_exists || canonical_body.trim().is_empty() {
            (false, if exists { "merge" } else { "create" }.into(), 0)
        } else {
            let next = render_synced_target_content(
                existing.as_deref(),
                &canonical_rel,
                &canonical_body,
                def.is_cursor_mdc,
            );
            let old_str = existing.as_deref().unwrap_or("");
            if old_str == next {
                (true, "in_sync".into(), 0)
            } else {
                let st = if !exists {
                    "create"
                } else if already_synced {
                    "outdated"
                } else {
                    "merge"
                };
                (false, st.into(), count_diff_lines(old_str, &next))
            }
        };

        targets.push(RuleSyncTargetPreview {
            id: def.id.into(),
            label: def.label.into(),
            rel_path: def.rel_path.into(),
            exists,
            already_synced,
            in_sync,
            status,
            changed_lines,
        });
    }

    Ok(RuleSyncPlan {
        project_path: project_path.to_string(),
        canonical_rel_path: canonical_rel,
        canonical_exists,
        canonical_line_count,
        available_sources,
        targets,
    })
}

/// Apply canonical rule synchronization into selected target IDs (empty = all non-in-sync targets)
/// with atomic backups recorded in Cage's Undo Ledger.
pub fn apply_canonical_rule_sync(
    project_path: &str,
    canonical_rel_path: Option<&str>,
    target_ids: &[String],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    apply_canonical_rule_sync_in(&bak_dir, project_path, canonical_rel_path, target_ids, dry_run)
}

fn apply_canonical_rule_sync_in(
    bak_dir: &Path,
    project_path: &str,
    canonical_rel_path: Option<&str>,
    target_ids: &[String],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let (canonical_rel, _) = pick_canonical_rel(&root, canonical_rel_path);
    let canonical_full = validate_canonical_sync_source(&root, &canonical_rel)?;
    let Some(canonical_body) = read_confined_text_capped(&canonical_full, MAX_SYNC_DOC_BYTES)? else {
        return Err(CageError::NotFound(format!(
            "未找到主规则文件 {canonical_rel}，请先创建后再同步"
        )));
    };
    if canonical_body.trim().is_empty() {
        return Err(CageError::Command(format!(
            "{canonical_rel} 内容为空，无需同步"
        )));
    }
    if crate::guard::redact_secrets_in_text(&canonical_body) != canonical_body {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：主规则文件 `{canonical_rel}` 包含疑似敏感密钥，已阻止同步扩散至其他 Agent 规则文件"
        )));
    }

    let staged = stage_canonical_rule_sync_from_body(&root, &canonical_rel, &canonical_body, target_ids)?;
    if staged.is_empty() {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run,
            undo_id: None,
            changed_files: vec![],
            diffs: vec![],
            message: format!("所选目标已与 {canonical_rel} 保持一致"),
        });
    }

    let changed_files: Vec<String> = staged
        .iter()
        .map(|(full, _, _)| full.display().to_string())
        .collect();
    let diffs: Vec<MemoryLineDiff> = staged.iter().map(|(_, _, d)| d.clone()).collect();

    if dry_run {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run: true,
            undo_id: None,
            changed_files,
            diffs,
            message: format!(
                "演练预览：将从 {canonical_rel} 同步 {} 份 Agent 规则文件",
                staged.len()
            ),
        });
    }

    for (full, _, _) in &staged {
        crate::memory_fix::ensure_writable_memory_path_confined(project_path, full)?;
    }

    let mut backups: Vec<crate::memory_fix::MemoryUndoFileRecord> = Vec::new();
    for (seq, (full, next, _)) in staged.iter().enumerate() {
        let mut bak = create_file_backup(bak_dir, full, seq)?;
        if let Err(err) = atomic_write_text(full, next) {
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
        bak.post_sha256 = Some(crate::memory_fix::sha256_text(next));
        backups.push(bak);
    }

    let target_labels: Vec<&str> = diffs.iter().map(|d| d.label.as_str()).collect();
    let summary = format!(
        "从 {canonical_rel} 同步规则至 {}",
        target_labels.join(" · ")
    );
    let undo_id = record_undo_entry_in(bak_dir, project_path, "sync_rules", summary, backups)?;
    invalidate_memory_cache();

    Ok(MemoryMutationResult {
        ok: true,
        dry_run: false,
        undo_id: Some(undo_id),
        changed_files,
        diffs,
        message: format!(
            "已从 {canonical_rel} 同步 {} 份规则文件（支持一键撤销）",
            staged.len()
        ),
    })
}

/// Computes staged target writes & diffs for canonical rule sync without touching disk.
/// Shared by `apply_canonical_rule_sync_in` and `memory_fix::promote_candidate_with_optional_sync_in`.
pub(crate) fn stage_canonical_rule_sync_from_body(
    root: &Path,
    canonical_rel: &str,
    canonical_body: &str,
    target_ids: &[String],
) -> Result<Vec<(PathBuf, String, MemoryLineDiff)>> {
    if crate::guard::redact_secrets_in_text(canonical_body) != canonical_body {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：主规则文件 `{canonical_rel}` 包含疑似敏感密钥，已阻止同步扩散至其他 Agent 规则文件"
        )));
    }
    let clean_canonical_rel = normalize_rel_prefix(canonical_rel);
    let canonical_target_full =
        ensure_repo_relative_memory_path_confined(root, &clean_canonical_rel)?;
    let mut staged = Vec::new();
    for def in SYNC_TARGETS {
        if def.rel_path.eq_ignore_ascii_case(&clean_canonical_rel) {
            continue;
        }
        if !target_ids.is_empty()
            && !target_ids
                .iter()
                .any(|t| t.eq_ignore_ascii_case(def.id) || t.eq_ignore_ascii_case(def.rel_path))
        {
            continue;
        }
        let target_full = ensure_repo_relative_memory_path_confined(root, def.rel_path)?;
        if target_full == canonical_target_full {
            continue;
        }
        let existing = read_confined_text_capped(&target_full, MAX_SYNC_DOC_BYTES)?;
        let next = render_synced_target_content(
            existing.as_deref(),
            &clean_canonical_rel,
            canonical_body,
            def.is_cursor_mdc,
        );
        if existing.as_deref() == Some(next.as_str()) {
            continue;
        }
        let old_summary = match existing {
            Some(ref s) if find_managed_sync_block_span(s).is_some() => {
                format!("更新托管区块（原 {} 行）", s.lines().count())
            }
            Some(ref s) => format!("保留原内容 {} 行并追加同步区块", s.lines().count()),
            None => "新建文件".into(),
        };
        let diff = MemoryLineDiff {
            path: target_full.display().to_string(),
            label: def.rel_path.into(),
            line_number: 1,
            old_line: old_summary,
            new_line: format!(
                "写入来自 {canonical_rel} 的同步区块（共 {} 行）",
                next.lines().count()
            ),
        };
        staged.push((target_full, next, diff));
    }
    Ok(staged)
}

pub(crate) fn resolve_git_dir_pub(root: &Path) -> Option<PathBuf> {
    resolve_git_dir(root)
}

// ---------------------------------------------------------------------------
// Git `post-commit` Auto-Refresh Hook
// ---------------------------------------------------------------------------

/// Verify a linked-worktree `.git` file's bidirectional backlink:
/// `<gitdir>/gitdir` must be a non-symlink regular file resolving back to `<root_canon>/.git`.
fn verify_gitdir_backlink(root_canon: &Path, gitdir_canon: &Path) -> bool {
    let expected_dot_git = root_canon.join(".git");
    let backlink_file = gitdir_canon.join("gitdir");
    if let Ok(Some(back_txt)) = read_confined_text_capped(&backlink_file, 4096) {
        let raw = back_txt.trim();
        if !raw.is_empty() {
            let p = PathBuf::from(raw);
            let abs = if p.is_absolute() { p } else { gitdir_canon.join(p) };
            if let Ok(resolved) = fs::canonicalize(&abs) {
                if resolved == expected_dot_git {
                    return true;
                }
            }
        }
    }
    false
}

fn resolve_git_dir(root: &Path) -> Option<PathBuf> {
    let root_canon = fs::canonicalize(root).ok()?;
    let dot_git = root_canon.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if meta.is_dir() {
        return Some(dot_git);
    }
    if meta.is_file() {
        let content = read_confined_text_capped(&dot_git, 4096).ok().flatten()?;
        let rel = content.trim().strip_prefix("gitdir:")?.trim();
        let p = PathBuf::from(rel);
        let candidate = if p.is_absolute() { p } else { root_canon.join(p) };
        let cm = fs::symlink_metadata(&candidate).ok()?;
        if !cm.file_type().is_symlink() && cm.is_dir() && candidate.join("HEAD").is_file() {
            let cand_canon = fs::canonicalize(&candidate).ok()?;
            if verify_gitdir_backlink(&root_canon, &cand_canon) {
                return Some(cand_canon);
            }
        }
    }
    None
}

fn ensure_no_symlink_components_under(base_canon: &Path, candidate: &Path) -> Result<()> {
    let rel = candidate.strip_prefix(base_canon).map_err(|_| {
        CageError::SafetyBlocked(format!(
            "安全护栏：钩子路径 {} 超出仓库边界",
            candidate.display()
        ))
    })?;
    let mut cur = base_canon.to_path_buf();
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(CageError::SafetyBlocked(format!(
                        "安全护栏：拒绝在符号链接钩子路径 {} 上读写",
                        candidate.display()
                    )));
                }
            }
        } else {
            return Err(CageError::SafetyBlocked("非法的 Git 钩子路径组件".into()));
        }
    }
    Ok(())
}

/// Resolve and confine the effective Git hooks directory for `root`:
/// - Requires `<root>/.git` directly in `root` (no parent walk into an enclosing repo)
/// - Rejects symlinked `.git`, forged `.git/commondir`, forged `gitdir:` without bidirectional backlink,
///   symlinked `hooks` directories, and external `core.hooksPath`
/// - Allows valid repository-local hooks (`<repo>/.git/hooks`, `<repo>/.husky`, etc.) and verified linked-worktree `<git-common-dir>/hooks`.
fn resolve_confined_git_hooks_dir(root: &Path) -> Result<Option<PathBuf>> {
    let root_canon = fs::canonicalize(root)?;
    let dot_git = root_canon.join(".git");
    let dot_git_meta = match fs::symlink_metadata(&dot_git) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CageError::Io(e)),
    };
    if dot_git_meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "安全护栏：拒绝操作符号链接 .git 目录".into(),
        ));
    }

    let is_dot_git_dir = dot_git_meta.is_dir();
    if !is_dot_git_dir {
        if !dot_git_meta.is_file() {
            return Ok(None);
        }
        // Forged `.git` file pointing at another repo without a bidirectional backlink MUST be rejected.
        let content = read_confined_text_capped(&dot_git, 4096)?.unwrap_or_default();
        let Some(rel) = content.trim().strip_prefix("gitdir:").map(str::trim) else {
            return Err(CageError::SafetyBlocked(
                "安全护栏：.git 文件缺少合法 gitdir 指向，已拒绝操作".into(),
            ));
        };
        let p = PathBuf::from(rel);
        let candidate = if p.is_absolute() { p } else { root_canon.join(p) };
        let cm = fs::symlink_metadata(&candidate).map_err(|_| {
            CageError::SafetyBlocked("安全护栏：.git 指向的 gitdir 不存在，已拒绝操作".into())
        })?;
        if cm.file_type().is_symlink() || !cm.is_dir() {
            return Err(CageError::SafetyBlocked(
                "安全护栏：.git 指向了符号链接或非目录目标，已拒绝操作".into(),
            ));
        }
        let gitdir_canon = fs::canonicalize(&candidate)?;
        if !verify_gitdir_backlink(&root_canon, &gitdir_canon) {
            return Err(CageError::SafetyBlocked(
                "安全护栏：.git 指向外部仓库且缺少双向工作树回链，已拒绝越界修改钩子".into(),
            ));
        }
    }

    let fallback_local_git_hooks = || -> Result<Option<PathBuf>> {
        if is_dot_git_dir {
            let hooks = dot_git.join("hooks");
            ensure_no_symlink_components_under(&root_canon, &hooks)?;
            return Ok(Some(hooks));
        }
        Ok(None)
    };
    let common_out = std::process::Command::new("git")
        .current_dir(&root_canon)
        .args(["-c", "core.fsmonitor=false", "rev-parse", "--git-common-dir"])
        .output();
    let Ok(common_out) = common_out else {
        return fallback_local_git_hooks();
    };
    if !common_out.status.success() {
        return fallback_local_git_hooks();
    }
    let raw_common = String::from_utf8_lossy(&common_out.stdout).trim().to_string();
    if raw_common.is_empty() {
        return Ok(None);
    }
    let common_pb = PathBuf::from(&raw_common);
    let common_abs = if common_pb.is_absolute() {
        common_pb
    } else {
        root_canon.join(common_pb)
    };
    let common_canon = fs::canonicalize(&common_abs)?;

    // For a regular `.git/` directory, reject forged `.git/commondir` redirecting to another repo!
    if is_dot_git_dir && common_canon != dot_git {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：.git 目录的 git-common-dir ({}) 与当前仓库不匹配（疑似伪造 commondir），已拒绝操作",
            common_canon.display()
        )));
    }

    let hooks_out = std::process::Command::new("git")
        .current_dir(&root_canon)
        .args(["-c", "core.fsmonitor=false", "rev-parse", "--git-path", "hooks"])
        .output()?;
    if !hooks_out.status.success() {
        return Ok(None);
    }
    let raw_hooks = String::from_utf8_lossy(&hooks_out.stdout).trim().to_string();
    if raw_hooks.is_empty() {
        return Ok(None);
    }
    let hooks_pb = PathBuf::from(&raw_hooks);
    let hooks_abs = if hooks_pb.is_absolute() {
        hooks_pb
    } else {
        root_canon.join(hooks_pb)
    };

    if let Ok(meta) = fs::symlink_metadata(&hooks_abs) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：Git hooks 目录 {} 是符号链接，已拒绝操作",
                hooks_abs.display()
            )));
        }
    }
    let hooks_resolved = crate::system::canonicalize_deepest_existing(&hooks_abs)
        .unwrap_or_else(|| hooks_abs.clone());
    if hooks_resolved.starts_with(&root_canon) {
        ensure_no_symlink_components_under(&root_canon, &hooks_resolved)?;
        return Ok(Some(hooks_resolved));
    }
    if hooks_resolved.starts_with(&common_canon) {
        ensure_no_symlink_components_under(&common_canon, &hooks_resolved)?;
        return Ok(Some(hooks_resolved));
    }
    Err(CageError::SafetyBlocked(format!(
        "安全护栏：Git hooks 目录 {} 超出仓库及 git-common-dir 边界（拒绝修改外部 core.hooksPath）",
        hooks_resolved.display()
    )))
}

pub(crate) fn resolve_git_hooks_dir(root: &Path) -> Option<PathBuf> {
    resolve_confined_git_hooks_dir(root).ok().flatten()
}

fn read_hook_file_nofollow(hook_path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(hook_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：拒绝读写符号链接 Git 钩子 {}",
                    hook_path.display()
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
    let file = opts.open(hook_path)?;
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take((MAX_HOOK_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_HOOK_FILE_BYTES {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：Git 钩子体积超出上限 ({} KiB)：{}",
            MAX_HOOK_FILE_BYTES / 1024,
            hook_path.display()
        )));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| {
            CageError::SafetyBlocked(format!(
                "安全护栏：现有 Git 钩子包含非 UTF-8 内容，拒绝修改以防损坏：{}",
                hook_path.display()
            ))
        })
}

/// Ensure an existing hook file uses a POSIX shell shebang (or has no shebang) before splicing
/// shell snippets into it, so Python `pre-commit`, Node, or Ruby hooks are never corrupted.
fn ensure_posix_shell_hook(existing: &str, hook_path: &Path) -> Result<()> {
    let Some(first_line) = existing.lines().next() else {
        return Ok(());
    };
    let Some(shebang_body) = first_line.strip_prefix("#!") else {
        return Ok(());
    };
    let mut parts = shebang_body.split_whitespace();
    let Some(interp) = parts.next() else {
        return Ok(());
    };
    let interp_base = Path::new(interp)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(interp);
    let effective_shell = if interp_base == "env" {
        let mut next_tok = parts.next();
        while let Some(tok) = next_tok {
            if tok.starts_with('-') {
                next_tok = parts.next();
            } else {
                break;
            }
        }
        next_tok
            .and_then(|t| Path::new(t).file_name().and_then(|s| s.to_str()))
            .unwrap_or("")
    } else {
        interp_base
    };
    if matches!(
        effective_shell,
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "mksh"
    ) {
        return Ok(());
    }
    Err(CageError::SafetyBlocked(format!(
        "安全护栏：现有 Git 钩子 {} 使用非 POSIX Shell 解释器（{}），已拒绝注入以避免破坏原钩子",
        hook_path.display(),
        first_line.trim()
    )))
}

/// Atomically write an executable Git hook with `0o755` applied to the temp file BEFORE rename
/// (no post-rename non-executable window and no symlink-following `chmod`).
fn atomic_write_executable_hook(path: &Path, content: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：拒绝覆写符号链接 Git 钩子 {}",
                path.display()
            )));
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let orig_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hook");
    let pid = std::process::id();
    let seq = HOOK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{orig_name}.{pid}.{seq}.cage.tmp"));
    let write_res: std::io::Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o755);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o755))?;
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

fn has_closed_marker_block(raw: &str, start_marker: &str, end_marker: &str) -> bool {
    let mut saw_start = false;
    for line in raw.lines() {
        let t = line.trim();
        if !saw_start {
            if t == start_marker {
                saw_start = true;
            }
        } else if t == end_marker {
            return true;
        }
    }
    false
}

fn strip_marker_block(raw: &str, start_marker: &str, end_marker: &str) -> String {
    if !has_closed_marker_block(raw, start_marker, end_marker) {
        return raw.to_string();
    }
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in raw.lines() {
        let t = line.trim();
        if !inside && t == start_marker {
            inside = true;
            continue;
        }
        if inside && t == end_marker {
            inside = false;
            continue;
        }
        if !inside {
            out.push(line);
        }
    }
    out.join("\n")
}

/// Insert `block` immediately after a leading `#!...` shebang line (or create `#!/bin/sh` if absent)
/// so Cage's `pre-commit` gate always executes BEFORE user hooks that end with `exec` or `exit`.
fn prepend_block_after_shebang(cleaned: &str, block: &str) -> String {
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return format!("#!/bin/sh\n\n{block}\n");
    }
    let mut lines = cleaned.lines();
    if let Some(first) = lines.next() {
        if first.starts_with("#!") {
            let rest: Vec<&str> = lines.collect();
            let rest_str = rest.join("\n").trim().to_string();
            return if rest_str.is_empty() {
                format!("{first}\n\n{block}\n")
            } else {
                format!("{first}\n\n{block}\n\n{rest_str}\n")
            };
        }
    }
    format!("#!/bin/sh\n\n{block}\n\n{}\n", cleaned.trim_end())
}

fn strip_cage_hook_block(raw: &str) -> String {
    strip_marker_block(raw, HOOK_START_MARKER, HOOK_END_MARKER)
}

fn shell_quote_single(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn get_memory_git_hook_status(project_path: &str) -> Result<MemoryGitHookStatus> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());
    let graph_report_tracked = root.join("GRAPH_REPORT.md").is_file();

    let Some(hooks_dir) = resolve_git_hooks_dir(&root) else {
        return Ok(MemoryGitHookStatus {
            project_path: project_path.into(),
            is_git_repo: false,
            hook_path: String::new(),
            installed: false,
            has_other_hooks: false,
            cli_bin,
            graph_report_tracked,
        });
    };

    let hook_path = hooks_dir.join("post-commit");
    let content = read_hook_file_nofollow(&hook_path)
        .ok()
        .flatten()
        .unwrap_or_default();
    let installed = has_closed_marker_block(&content, HOOK_START_MARKER, HOOK_END_MARKER);
    let stripped = strip_cage_hook_block(&content);
    let has_other_hooks = stripped.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });

    Ok(MemoryGitHookStatus {
        project_path: project_path.into(),
        is_git_repo: true,
        hook_path: hook_path.display().to_string(),
        installed,
        has_other_hooks,
        cli_bin,
        graph_report_tracked,
    })
}

pub fn install_memory_git_hook(
    project_path: &str,
    dry_run: bool,
) -> Result<MemoryGitHookResult> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let hooks_dir = resolve_confined_git_hooks_dir(&root)?.ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库，无法安装 post-commit 钩子".into())
    })?;
    let hook_path = hooks_dir.join("post-commit");
    let existing = read_hook_file_nofollow(&hook_path)?.unwrap_or_default();
    ensure_posix_shell_hook(&existing, &hook_path)?;
    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());

    if dry_run {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: true,
            dry_run: true,
            hook_path: hook_path.display().to_string(),
            message: format!(
                "演练预览：将在 {} 写入非破坏性 post-commit 记忆刷新钩子",
                hook_path.display()
            ),
        });
    }

    fs::create_dir_all(&hooks_dir)?;
    let cleaned = strip_cage_hook_block(&existing);
    let base = if cleaned.trim().is_empty() {
        "#!/bin/sh".to_string()
    } else {
        cleaned.trim_end().to_string()
    };

    let q_bin = shell_quote_single(&cli_bin);
    // Resolve REPO_ROOT dynamically at hook runtime so shared hooks across linked Git worktrees
    // always target the active worktree rather than hardcoding the main repo path.
    let block = format!(
        "{HOOK_START_MARKER}\nREPO_ROOT=\"$(git rev-parse --show-toplevel 2>/dev/null || pwd)\"\nif [ -x {q_bin} ]; then\n  {q_bin} memory \"$REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &\nelif command -v cage >/dev/null 2>&1; then\n  cage memory \"$REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &\nfi\n{HOOK_END_MARKER}"
    );
    let next = format!("{base}\n\n{block}\n");
    atomic_write_executable_hook(&hook_path, &next)?;

    Ok(MemoryGitHookResult {
        ok: true,
        installed: true,
        dry_run: false,
        hook_path: hook_path.display().to_string(),
        message: "已安装 Git post-commit 自动刷新钩子".into(),
    })
}

pub fn uninstall_memory_git_hook(project_path: &str) -> Result<MemoryGitHookResult> {
    let root = PathBuf::from(project_path);
    let hooks_dir = resolve_confined_git_hooks_dir(&root)?.ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库".into())
    })?;
    let hook_path = hooks_dir.join("post-commit");
    let Some(existing) = read_hook_file_nofollow(&hook_path)? else {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "未检测到已安装的 post-commit 钩子".into(),
        });
    };

    if !has_closed_marker_block(&existing, HOOK_START_MARKER, HOOK_END_MARKER) {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "当前 post-commit 钩子不包含完整 Cage 托管区块，未做改动".into(),
        });
    }

    let cleaned = strip_cage_hook_block(&existing);
    let has_remaining_code = cleaned.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    if !has_remaining_code {
        fs::remove_file(&hook_path)?;
    } else {
        atomic_write_executable_hook(&hook_path, &format!("{}\n", cleaned.trim_end()))?;
    }

    Ok(MemoryGitHookResult {
        ok: true,
        installed: false,
        dry_run: false,
        hook_path: hook_path.display().to_string(),
        message: "已移除 Cage post-commit 钩子（保留了仓库原有自定义钩子）".into(),
    })
}

/// Inspect status of Cage's non-destructive `pre-commit` secret/trust guardrail gate hook.
pub fn get_pre_commit_git_hook_status(project_path: &str) -> Result<MemoryGitHookStatus> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());
    let Some(hooks_dir) = resolve_git_hooks_dir(&root) else {
        return Ok(MemoryGitHookStatus {
            project_path: project_path.into(),
            is_git_repo: false,
            hook_path: String::new(),
            installed: false,
            has_other_hooks: false,
            cli_bin,
            graph_report_tracked: false,
        });
    };
    let hook_path = hooks_dir.join("pre-commit");
    let content = read_hook_file_nofollow(&hook_path)
        .ok()
        .flatten()
        .unwrap_or_default();
    let installed =
        has_closed_marker_block(&content, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);
    let stripped = strip_marker_block(&content, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);
    let has_other_hooks = stripped.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    Ok(MemoryGitHookStatus {
        project_path: project_path.into(),
        is_git_repo: true,
        hook_path: hook_path.display().to_string(),
        installed,
        has_other_hooks,
        cli_bin,
        graph_report_tracked: false,
    })
}

/// Install a non-destructive `pre-commit` guardrail gate (staged secrets + PEM + forbidden files + repo-trust).
/// Preserves existing user hooks and respects `CAGE_SKIP_HOOK=1`.
pub fn install_pre_commit_git_hook(
    project_path: &str,
    fail_on_broken_memory: bool,
    dry_run: bool,
) -> Result<MemoryGitHookResult> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let hooks_dir = resolve_confined_git_hooks_dir(&root)?.ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库，无法安装 pre-commit 门禁".into())
    })?;
    let hook_path = hooks_dir.join("pre-commit");
    let existing = read_hook_file_nofollow(&hook_path)?.unwrap_or_default();
    ensure_posix_shell_hook(&existing, &hook_path)?;
    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());

    if dry_run {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: true,
            dry_run: true,
            hook_path: hook_path.display().to_string(),
            message: format!(
                "演练预览：将在 {} 写入非破坏性 pre-commit 密钥与门禁钩子",
                hook_path.display()
            ),
        });
    }

    fs::create_dir_all(&hooks_dir)?;
    let cleaned = strip_marker_block(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);

    let q_bin = shell_quote_single(&cli_bin);
    let mem_flag = if fail_on_broken_memory {
        " --fail-on-broken-memory"
    } else {
        ""
    };
    let block = format!(
        "{PRE_COMMIT_START_MARKER}\nif [ \"${{CAGE_SKIP_HOOK:-0}}\" != \"1\" ]; then\n  REPO_ROOT=\"$(git rev-parse --show-toplevel 2>/dev/null || pwd)\"\n  if [ -x {q_bin} ]; then\n    {q_bin} gate pre-commit --path \"$REPO_ROOT\"{mem_flag} || exit $?\n  elif command -v cage >/dev/null 2>&1; then\n    cage gate pre-commit --path \"$REPO_ROOT\"{mem_flag} || exit $?\n  fi\nfi\n{PRE_COMMIT_END_MARKER}"
    );
    let next = prepend_block_after_shebang(&cleaned, &block);
    atomic_write_executable_hook(&hook_path, &next)?;

    Ok(MemoryGitHookResult {
        ok: true,
        installed: true,
        dry_run: false,
        hook_path: hook_path.display().to_string(),
        message: "已安装 Git pre-commit 密钥与安全门禁钩子".into(),
    })
}

pub fn uninstall_pre_commit_git_hook(project_path: &str) -> Result<MemoryGitHookResult> {
    let root = PathBuf::from(project_path);
    let hooks_dir = resolve_confined_git_hooks_dir(&root)?.ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库".into())
    })?;
    let hook_path = hooks_dir.join("pre-commit");
    let Some(existing) = read_hook_file_nofollow(&hook_path)? else {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "未检测到已安装的 pre-commit 门禁钩子".into(),
        });
    };
    if !has_closed_marker_block(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER) {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "当前 pre-commit 钩子不包含完整 Cage 托管区块，未做改动".into(),
        });
    }
    let cleaned = strip_marker_block(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);
    let has_remaining_code = cleaned.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    if !has_remaining_code {
        fs::remove_file(&hook_path)?;
    } else {
        atomic_write_executable_hook(&hook_path, &format!("{}\n", cleaned.trim_end()))?;
    }
    Ok(MemoryGitHookResult {
        ok: true,
        installed: false,
        dry_run: false,
        hook_path: hook_path.display().to_string(),
        message: "已移除 Cage pre-commit 门禁钩子".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_fix::undo_memory_edit_in;

    #[test]
    fn canonical_rule_sync_preserves_custom_sections_updates_idempotently_and_undoes() {
        let root = std::env::temp_dir().join(format!("cage_rule_sync_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bak = root.join(".bak");
        fs::create_dir_all(&bak).unwrap();

        fs::write(root.join("AGENTS.md"), "# Team Rules\n- Use pnpm\n").unwrap();
        fs::write(
            root.join("CLAUDE.md"),
            "# Claude Local Notes\n- Keep answers brief\n",
        )
        .unwrap();

        let plan = preview_canonical_rule_sync(root.to_str().unwrap(), Some("AGENTS.md")).unwrap();
        assert_eq!(plan.canonical_rel_path, "AGENTS.md");
        assert!(plan.targets.iter().any(|t| t.id == "claude" && t.status == "merge"));
        assert!(plan.targets.iter().any(|t| t.id == "cursor" && t.status == "create"));

        let res = apply_canonical_rule_sync_in(
            &bak,
            root.to_str().unwrap(),
            Some("AGENTS.md"),
            &["claude".into(), "cursor".into()],
            false,
        )
        .unwrap();
        assert_eq!(res.changed_files.len(), 2);

        let claude_after = fs::read_to_string(root.join("CLAUDE.md")).unwrap();
        assert!(claude_after.contains("# Claude Local Notes"));
        assert!(claude_after.contains("Use pnpm"));
        assert!(claude_after.contains("CAGE:SYNC:START"));

        let cursor_after =
            fs::read_to_string(root.join(".cursor/rules/cage-synced.mdc")).unwrap();
        assert!(cursor_after.contains("alwaysApply: true"));
        assert!(cursor_after.contains("Use pnpm"));

        // Second sync should be a no-op (in_sync)
        let plan2 = preview_canonical_rule_sync(root.to_str().unwrap(), Some("AGENTS.md")).unwrap();
        assert!(plan2.targets.iter().find(|t| t.id == "claude").unwrap().in_sync);
        assert!(plan2.targets.iter().find(|t| t.id == "cursor").unwrap().in_sync);

        // Undo restores CLAUDE.md and deletes newly created cursor rule file
        undo_memory_edit_in(&bak, &res.undo_id.unwrap()).unwrap();
        let claude_restored = fs::read_to_string(root.join("CLAUDE.md")).unwrap();
        assert!(!claude_restored.contains("CAGE:SYNC:START"));
        assert!(claude_restored.contains("# Claude Local Notes"));
        assert!(!root.join(".cursor/rules/cage-synced.mdc").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn git_post_commit_hook_install_and_uninstall_preserve_existing_user_hook() {
        let root = std::env::temp_dir().join(format!("cage_git_hook_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".git/hooks")).unwrap();
        let hook = root.join(".git/hooks/post-commit");
        fs::write(&hook, "#!/bin/sh\necho \"custom user hook\"\n").unwrap();

        let st0 = get_memory_git_hook_status(root.to_str().unwrap()).unwrap();
        assert!(st0.is_git_repo);
        assert!(!st0.installed);
        assert!(st0.has_other_hooks);

        let inst = install_memory_git_hook(root.to_str().unwrap(), false).unwrap();
        assert!(inst.installed);
        let after_install = fs::read_to_string(&hook).unwrap();
        assert!(after_install.contains("echo \"custom user hook\""));
        assert!(after_install.contains(HOOK_START_MARKER));
        assert!(after_install.contains("--refresh-cache"));

        let st1 = get_memory_git_hook_status(root.to_str().unwrap()).unwrap();
        assert!(st1.installed);
        assert!(st1.has_other_hooks);

        let uninst = uninstall_memory_git_hook(root.to_str().unwrap()).unwrap();
        assert!(!uninst.installed);
        let after_uninstall = fs::read_to_string(&hook).unwrap();
        assert!(after_uninstall.contains("echo \"custom user hook\""));
        assert!(!after_uninstall.contains(HOOK_START_MARKER));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase5_rule_sync_blocks_env_symlinks_and_secret_exfiltration() {
        let base = std::env::temp_dir().join(format!(
            "cage_sync_p5_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let repo = base.join("repo");
        let outside = base.join("outside");
        let bak = base.join("_bak");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // 1. `.env` as canonical source must be rejected
        fs::write(repo.join(".env"), "API_KEY=plain\n").unwrap();
        assert!(matches!(
            apply_canonical_rule_sync_in(
                &bak,
                repo.to_str().unwrap(),
                Some(".env"),
                &["claude_md".into()],
                false,
            ),
            Err(CageError::SafetyBlocked(_))
        ));

        // 2. Symlink pointing outside repo must be rejected
        #[cfg(unix)]
        {
            let secret_doc = outside.join("private.md");
            fs::write(&secret_doc, "# Private Host Doc\n").unwrap();
            std::os::unix::fs::symlink(&secret_doc, repo.join("link.md")).unwrap();
            assert!(matches!(
                apply_canonical_rule_sync_in(
                    &bak,
                    repo.to_str().unwrap(),
                    Some("link.md"),
                    &["claude_md".into()],
                    false,
                ),
                Err(CageError::SafetyBlocked(_))
            ));
        }

        // 3. Canonical AGENTS.md containing raw secret must be refused before replication
        let fake_key = format!("{}{}", "sk-ant-api03-", "SyncLeakSecret112233445566778899");
        fs::write(repo.join("AGENTS.md"), format!("# Rules\n- use {fake_key}\n")).unwrap();
        assert!(matches!(
            apply_canonical_rule_sync_in(
                &bak,
                repo.to_str().unwrap(),
                Some("AGENTS.md"),
                &["claude_md".into()],
                false,
            ),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(!repo.join("CLAUDE.md").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase7_hardens_sync_symlinks_inline_end_marker_and_git_hooks() {
        let base = std::env::temp_dir().join(format!("cage_sync_p7_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside");
        let bak = base.join("_bak");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(outside.join("rules")).unwrap();

        // Finding 11: inline CAGE:SYNC:END mention must remain strictly idempotent across repeated syncs
        fs::write(
            repo.join("AGENTS.md"),
            "# Rules\n- Preserve `<!-- CAGE:SYNC:END -->` markers in docs.\n- Always run cargo test.\n",
        )
        .unwrap();
        apply_canonical_rule_sync_in(&bak, repo.to_str().unwrap(), Some("AGENTS.md"), &["claude".into()], false).unwrap();
        let first = fs::read_to_string(repo.join("CLAUDE.md")).unwrap();
        let second_res = apply_canonical_rule_sync_in(&bak, repo.to_str().unwrap(), Some("AGENTS.md"), &["claude".into()], false).unwrap();
        assert!(second_res.changed_files.is_empty(), "inline marker broke idempotency: {first}");
        let preview = preview_canonical_rule_sync(repo.to_str().unwrap(), Some("AGENTS.md")).unwrap();
        let claude_t = preview.targets.iter().find(|t| t.id == "claude").unwrap();
        assert!(claude_t.in_sync, "expected in_sync=true, got: {claude_t:?}");

        // Finding 1: intermediate symlink `.agent -> outside` (with real `rules/` inside) MUST be blocked on BOTH preview and apply
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, repo.join(".agent")).unwrap();
            assert!(matches!(
                preview_canonical_rule_sync(repo.to_str().unwrap(), Some("AGENTS.md")),
                Err(CageError::SafetyBlocked(_))
            ));
            assert!(matches!(
                apply_canonical_rule_sync_in(
                    &bak,
                    repo.to_str().unwrap(),
                    Some("AGENTS.md"),
                    &["antigravity".into()],
                    false,
                ),
                Err(CageError::SafetyBlocked(_))
            ));
            assert!(!outside.join("rules/cage-synced.md").exists());
            fs::remove_file(repo.join(".agent")).unwrap();
        }

        // Findings 2 & 8: Git hook confinement, prepend before `exec`, preserve 0755 on uninstall, unclosed marker safety
        let git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .current_dir(&repo)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        let hooks_dir = repo.join(".git/hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let pre_hook = hooks_dir.join("pre-commit");
        fs::write(&pre_hook, "#!/bin/sh\nexec echo custom-user-hook\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pre_hook, fs::Permissions::from_mode(0o755)).unwrap();
        }
        install_pre_commit_git_hook(repo.to_str().unwrap(), false, false).unwrap();
        let installed_body = fs::read_to_string(&pre_hook).unwrap();
        let cage_pos = installed_body.find(PRE_COMMIT_START_MARKER).unwrap();
        let exec_pos = installed_body.find("exec echo custom-user-hook").unwrap();
        assert!(
            cage_pos < exec_pos,
            "pre-commit block must run BEFORE user exec:\n{installed_body}"
        );
        uninstall_pre_commit_git_hook(repo.to_str().unwrap()).unwrap();
        let after_uninst = fs::read_to_string(&pre_hook).unwrap();
        assert!(after_uninst.contains("exec echo custom-user-hook"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&pre_hook).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "uninstall must preserve 0755 execute bit");
        }

        // Unclosed START marker must NOT delete remaining user lines
        let unclosed = format!("#!/bin/sh\n{PRE_COMMIT_START_MARKER}\necho user-line\n");
        assert_eq!(
            strip_marker_block(&unclosed, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER),
            unclosed
        );

        // External core.hooksPath outside repo MUST be blocked
        git(&["config", "core.hooksPath", outside.to_str().unwrap()]);
        assert!(matches!(
            install_pre_commit_git_hook(repo.to_str().unwrap(), false, false),
            Err(CageError::SafetyBlocked(_))
        ));
        git(&["config", "--unset", "core.hooksPath"]);

        // Forged non-git `.git` file `gitdir: <outside>` MUST be blocked
        let fake_repo = base.join("fake_repo");
        fs::create_dir_all(&fake_repo).unwrap();
        fs::write(fake_repo.join(".git"), format!("gitdir: {}\n", outside.display())).unwrap();
        assert!(matches!(
            install_memory_git_hook(fake_repo.to_str().unwrap(), false),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(!outside.join("hooks/post-commit").exists());

        // Phase 10 P0 #3: Forged `.git` file pointing to ANOTHER real git repo MUST be blocked!
        let victim_repo = base.join("victim_repo");
        fs::create_dir_all(&victim_repo).unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(&victim_repo)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        let evil_dir = base.join("evil_cross_repo");
        fs::create_dir_all(&evil_dir).unwrap();
        fs::write(
            evil_dir.join(".git"),
            format!("gitdir: {}\n", victim_repo.join(".git").display()),
        )
        .unwrap();
        assert!(matches!(
            install_pre_commit_git_hook(evil_dir.to_str().unwrap(), false, false),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(!victim_repo.join(".git/hooks/pre-commit").exists());

        // Phase 10 P0 #3b: Forged `.git/commondir` pointing to victim_repo MUST be blocked!
        let evil_commondir = base.join("evil_commondir");
        fs::create_dir_all(&evil_commondir).unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(&evil_commondir)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        fs::write(
            evil_commondir.join(".git/commondir"),
            format!("{}\n", victim_repo.join(".git").display()),
        )
        .unwrap();
        assert!(matches!(
            install_pre_commit_git_hook(evil_commondir.to_str().unwrap(), false, false),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(!victim_repo.join(".git/hooks/pre-commit").exists());

        // Phase 10 P0 #3c: Non-git subdirectory inside a real repo MUST NOT mutate parent repo's hooks
        let nested_sub = victim_repo.join("sub/dir");
        fs::create_dir_all(&nested_sub).unwrap();
        assert!(matches!(
            install_pre_commit_git_hook(nested_sub.to_str().unwrap(), false, false),
            Err(CageError::SafetyBlocked(_))
        ));

        // Phase 10 P1 #9: Non-POSIX-shell Python hook MUST NOT be corrupted
        let py_hook = victim_repo.join(".git/hooks/pre-commit");
        fs::write(&py_hook, "#!/usr/bin/env python3\nprint('ok')\n").unwrap();
        assert!(matches!(
            install_pre_commit_git_hook(victim_repo.to_str().unwrap(), false, false),
            Err(CageError::SafetyBlocked(_))
        ));
        assert_eq!(
            fs::read_to_string(&py_hook).unwrap(),
            "#!/usr/bin/env python3\nprint('ok')\n"
        );

        // Phase 10 P1 #8: Fenced SYNC_END_MARKER later in doc must NOT delete custom content between blocks
        let doc_with_fence = "<!-- CAGE:SYNC:START source=\"AGENTS.md\" -->\nold\n<!-- CAGE:SYNC:END -->\n\n## Custom User Rules\nKeep me!\n```md\n<!-- CAGE:SYNC:END -->\n```\n";
        let rendered = render_synced_target_content(Some(doc_with_fence), "AGENTS.md", "new rule", false);
        assert!(
            rendered.contains("## Custom User Rules\nKeep me!"),
            "custom user rules between sync block and fenced example must survive:\n{rendered}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
