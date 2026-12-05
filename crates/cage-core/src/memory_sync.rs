use crate::memory::invalidate_memory_cache;
use crate::memory_fix::{
    atomic_write_text, backup_base_dir, create_file_backup, is_writable_memory_doc,
    record_undo_entry_in, MemoryLineDiff, MemoryMutationResult,
};
use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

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

fn pick_canonical_rel(root: &Path, requested: Option<&str>) -> (String, Vec<String>) {
    let mut available: Vec<String> = CANONICAL_CANDIDATES
        .iter()
        .filter(|rel| root.join(rel).is_file())
        .map(|s| (*s).to_string())
        .collect();

    if let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = req.trim_start_matches("./").trim_start_matches('/').to_string();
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
            if let Some(start_idx) = old.find(SYNC_START_PREFIX) {
                if let Some(rel_end) = old[start_idx..].find(SYNC_END_MARKER) {
                    let end_idx = start_idx + rel_end + SYNC_END_MARKER.len();
                    let mut out = String::with_capacity(old.len() + block.len());
                    out.push_str(&old[..start_idx]);
                    out.push_str(&block);
                    out.push_str(&old[end_idx..]);
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    return out;
                }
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
    if canonical_rel.is_empty()
        || canonical_rel.contains("..")
        || canonical_rel.starts_with('/')
        || canonical_rel.starts_with('\\')
        || canonical_rel.contains('\0')
    {
        return Err(CageError::SafetyBlocked("无效的主规则文档相对路径".into()));
    }
    let rel_path = Path::new(canonical_rel);
    for comp in rel_path.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == ".git" || s == ".env" || s.starts_with(".env.") {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝将敏感文件 `{canonical_rel}` 作为规则同步源"
                    )));
                }
            }
            _ => {
                return Err(CageError::SafetyBlocked("无效的主规则文档相对路径".into()));
            }
        }
    }
    let canonical_full = root.join(rel_path);
    if !is_writable_memory_doc(&canonical_full) {
        return Err(CageError::SafetyBlocked(format!(
            "主规则源 `{canonical_rel}` 必须是合法的 Markdown 或 Agent 规则文档"
        )));
    }
    let root_canon = fs::canonicalize(root)?;
    // Walk relative path components to reject intermediate or leaf symlinks.
    let mut cur = root_canon.clone();
    for comp in rel_path.components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(CageError::SafetyBlocked(format!(
                        "安全护栏：拒绝跟随符号链接主规则源 `{canonical_rel}`"
                    )));
                }
            }
        }
    }
    if canonical_full.exists() {
        let resolved = fs::canonicalize(&canonical_full)?;
        if !resolved.starts_with(&root_canon) {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：主规则源 `{canonical_rel}` 超出项目目录边界"
            )));
        }
    }
    Ok(canonical_full)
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
    let canonical_exists = canonical_full.is_file();
    let canonical_body = if canonical_exists {
        fs::read_to_string(&canonical_full)?
    } else {
        String::new()
    };
    let canonical_line_count = canonical_body.lines().count();

    let mut targets = Vec::new();
    for def in SYNC_TARGETS {
        if def.rel_path.eq_ignore_ascii_case(&canonical_rel) {
            continue;
        }
        let target_full = root.join(def.rel_path);
        let exists = target_full.is_file();
        let existing = if exists {
            fs::read_to_string(&target_full).ok()
        } else {
            None
        };
        let already_synced = existing
            .as_deref()
            .map(|t| t.contains(SYNC_START_PREFIX) && t.contains(SYNC_END_MARKER))
            .unwrap_or(false);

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
    if !canonical_full.is_file() {
        return Err(CageError::NotFound(format!(
            "未找到主规则文件 {canonical_rel}，请先创建后再同步"
        )));
    }
    let canonical_body = fs::read_to_string(&canonical_full)?;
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
    let mut staged = Vec::new();
    for def in SYNC_TARGETS {
        if def.rel_path.eq_ignore_ascii_case(canonical_rel) {
            continue;
        }
        if !target_ids.is_empty()
            && !target_ids
                .iter()
                .any(|t| t.eq_ignore_ascii_case(def.id) || t.eq_ignore_ascii_case(def.rel_path))
        {
            continue;
        }
        let target_full = root.join(def.rel_path);
        if !is_writable_memory_doc(&target_full) {
            continue;
        }
        let existing = if target_full.is_file() {
            Some(fs::read_to_string(&target_full)?)
        } else {
            None
        };
        let next = render_synced_target_content(
            existing.as_deref(),
            canonical_rel,
            canonical_body,
            def.is_cursor_mdc,
        );
        if existing.as_deref() == Some(next.as_str()) {
            continue;
        }
        let old_summary = match existing {
            Some(ref s) if s.contains(SYNC_START_PREFIX) => {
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

fn resolve_git_dir(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if dot_git.is_file() {
        let content = fs::read_to_string(&dot_git).ok()?;
        let rel = content.trim().strip_prefix("gitdir:")?.trim();
        let p = PathBuf::from(rel);
        return Some(if p.is_absolute() { p } else { root.join(p) });
    }
    None
}

/// Resolve the effective Git hooks directory for `root`, handling both linked Git worktrees
/// (which execute hooks from `<commondir>/hooks`, not `.git/worktrees/<name>/hooks`)
/// and custom `core.hooksPath` (Husky / Lefthook / global hooks).
pub(crate) fn resolve_git_hooks_dir(root: &Path) -> Option<PathBuf> {
    if let Ok(out) = std::process::Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
    {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !raw.is_empty() {
                let p = PathBuf::from(&raw);
                return Some(if p.is_absolute() { p } else { root.join(p) });
            }
        }
    }
    resolve_git_dir(root).map(|d| d.join("hooks"))
}

fn strip_marker_block(raw: &str, start_marker: &str, end_marker: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in raw.lines() {
        let t = line.trim();
        if t == start_marker {
            inside = true;
            continue;
        }
        if t == end_marker {
            inside = false;
            continue;
        }
        if !inside {
            out.push(line);
        }
    }
    out.join("\n")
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
    let content = fs::read_to_string(&hook_path).unwrap_or_default();
    let installed = content.contains(HOOK_START_MARKER) && content.contains(HOOK_END_MARKER);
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
    let hooks_dir = resolve_git_hooks_dir(&root).ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库，无法安装 post-commit 钩子".into())
    })?;
    let hook_path = hooks_dir.join("post-commit");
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
    let existing = fs::read_to_string(&hook_path).unwrap_or_default();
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
    atomic_write_text(&hook_path, &next)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755));
    }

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
    let hooks_dir = resolve_git_hooks_dir(&root).ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库".into())
    })?;
    let hook_path = hooks_dir.join("post-commit");
    if !hook_path.is_file() {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "未检测到已安装的 post-commit 钩子".into(),
        });
    }

    let existing = fs::read_to_string(&hook_path)?;
    if !existing.contains(HOOK_START_MARKER) {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "当前 post-commit 钩子不包含 Cage 托管区块，未做改动".into(),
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
        atomic_write_text(&hook_path, &format!("{}\n", cleaned.trim_end()))?;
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
    let content = fs::read_to_string(&hook_path).unwrap_or_default();
    let installed =
        content.contains(PRE_COMMIT_START_MARKER) && content.contains(PRE_COMMIT_END_MARKER);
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
    let hooks_dir = resolve_git_hooks_dir(&root).ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库，无法安装 pre-commit 门禁".into())
    })?;
    let hook_path = hooks_dir.join("pre-commit");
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
    let existing = fs::read_to_string(&hook_path).unwrap_or_default();
    let cleaned = strip_marker_block(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);
    let base = if cleaned.trim().is_empty() {
        "#!/bin/sh".to_string()
    } else {
        cleaned.trim_end().to_string()
    };

    let q_bin = shell_quote_single(&cli_bin);
    let mem_flag = if fail_on_broken_memory {
        " --fail-on-broken-memory"
    } else {
        ""
    };
    let block = format!(
        "{PRE_COMMIT_START_MARKER}\nif [ \"${{CAGE_SKIP_HOOK:-0}}\" != \"1\" ]; then\n  REPO_ROOT=\"$(git rev-parse --show-toplevel 2>/dev/null || pwd)\"\n  if [ -x {q_bin} ]; then\n    {q_bin} gate pre-commit --path \"$REPO_ROOT\"{mem_flag} || exit $?\n  elif command -v cage >/dev/null 2>&1; then\n    cage gate pre-commit --path \"$REPO_ROOT\"{mem_flag} || exit $?\n  fi\nfi\n{PRE_COMMIT_END_MARKER}"
    );
    let next = format!("{base}\n\n{block}\n");
    atomic_write_text(&hook_path, &next)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755));
    }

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
    let hooks_dir = resolve_git_hooks_dir(&root).ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库".into())
    })?;
    let hook_path = hooks_dir.join("pre-commit");
    if !hook_path.is_file() {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "未检测到已安装的 pre-commit 门禁钩子".into(),
        });
    }
    let existing = fs::read_to_string(&hook_path)?;
    if !existing.contains(PRE_COMMIT_START_MARKER) {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "当前 pre-commit 钩子不包含 Cage 托管区块，未做改动".into(),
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
        atomic_write_text(&hook_path, &format!("{}\n", cleaned.trim_end()))?;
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
}
