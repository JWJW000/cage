use super::{RuleSyncPlan, RuleSyncTargetPreview};
use crate::memory::invalidate_memory_cache;
use crate::memory_fix::{
    atomic_write_text, backup_base_dir, create_file_backup_from_content,
    ensure_repo_relative_memory_path_confined, history_file_in, read_confined_text_capped,
    record_undo_entry_unlocked_in, rollback_staged_writes_and_cleanup, with_state_file_lock,
    MemoryLineDiff, MemoryMutationResult,
};
use crate::{CageError, Result};
use std::path::{Path, PathBuf};

const MAX_SYNC_DOC_BYTES: usize = 2 * 1024 * 1024;
const SYNC_START_PREFIX: &str = "<!-- CAGE:SYNC:START";
const SYNC_END_MARKER: &str = "<!-- CAGE:SYNC:END -->";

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

pub(crate) fn advance_markdown_fence(trimmed: &str, open_fence: &mut Option<(char, usize)>) -> bool {
    let fence_char = trimmed.chars().next().filter(|c| *c == '`' || *c == '~');
    let fence_len = fence_char
        .map(|fc| trimmed.chars().take_while(|c| *c == fc).count())
        .unwrap_or(0);
    if fence_len < 3 {
        return false;
    }
    let fc = fence_char.unwrap();
    match *open_fence {
        None => {
            let rest = &trimmed[fence_len..];
            if fc != '`' || !rest.contains('`') {
                *open_fence = Some((fc, fence_len));
                return true;
            }
            false
        }
        Some((cur_ch, cur_len)) => {
            if cur_ch == fc && fence_len >= cur_len && trimmed[fence_len..].trim().is_empty() {
                *open_fence = None;
                return true;
            }
            false
        }
    }
}

/// Strip any existing managed sync wrapper markers outside Markdown code fences so nested sync never recurses.
fn strip_existing_sync_markers(raw: &str) -> String {
    let mut out = Vec::new();
    let mut open_fence: Option<(char, usize)> = None;
    for line in raw.lines() {
        let t = line.trim();
        let is_fence = advance_markdown_fence(t, &mut open_fence);
        if !is_fence
            && open_fence.is_none()
            && ((t.starts_with(SYNC_START_PREFIX) && t.ends_with("-->")) || t == SYNC_END_MARKER)
        {
            continue;
        }
        out.push(line);
    }
    out.join("\n").trim().to_string()
}

fn build_managed_block(canonical_rel: &str, canonical_body: &str, eol: &str) -> String {
    let mut clean_body = strip_existing_sync_markers(canonical_body);
    let mut open_fence: Option<(char, usize)> = None;
    for line in clean_body.lines() {
        advance_markdown_fence(line.trim(), &mut open_fence);
    }
    if let Some((fc, flen)) = open_fence {
        if !clean_body.is_empty() {
            clean_body.push('\n');
        }
        for _ in 0..flen {
            clean_body.push(fc);
        }
    }
    let body_with_eol = if eol == "\r\n" {
        clean_body.replace('\n', "\r\n")
    } else {
        clean_body
    };
    format!(
        "<!-- CAGE:SYNC:START source=\"{canonical_rel}\" -->{eol}{body_with_eol}{eol}{SYNC_END_MARKER}"
    )
}

/// Locate a managed `<!-- CAGE:SYNC:START ... -->` .. `<!-- CAGE:SYNC:END -->` block
/// strictly on standalone trimmed lines outside Markdown code fences, stopping at the first
/// matching end marker so custom user content (or later fenced examples) is never wiped.
fn find_managed_sync_block_span(text: &str) -> Option<(usize, usize)> {
    let mut start_offset: Option<usize> = None;
    let mut open_fence: Option<(char, usize)> = None;
    let mut offset = 0usize;
    for segment in text.split_inclusive('\n') {
        let line_no_nl = segment.trim_end_matches(['\r', '\n']);
        let trimmed = line_no_nl.trim();
        if !advance_markdown_fence(trimmed, &mut open_fence) && open_fence.is_none() {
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

pub(super) fn render_synced_target_content(
    existing: Option<&str>,
    canonical_rel: &str,
    canonical_body: &str,
    is_cursor_mdc: bool,
) -> String {
    let eol = existing
        .map(crate::memory_fix::detect_line_ending)
        .unwrap_or("\n");
    let block = build_managed_block(canonical_rel, canonical_body, eol);
    let render_fresh = || {
        if is_cursor_mdc {
            format!(
                "---{eol}description: Synced project rules from {canonical_rel}{eol}alwaysApply: true{eol}---{eol}{eol}{block}{eol}"
            )
        } else {
            format!("{block}{eol}")
        }
    };
    match existing {
        None => render_fresh(),
        Some(old) => {
            if let Some((start_idx, end_idx)) = find_managed_sync_block_span(old) {
                let mut out = String::with_capacity(old.len() + block.len());
                out.push_str(&old[..start_idx]);
                out.push_str(&block);
                out.push_str(&old[end_idx..]);
                if !out.ends_with('\n') {
                    out.push_str(eol);
                }
                return out;
            }
            if old.trim().is_empty() {
                render_fresh()
            } else {
                let mut out = old.trim_end().to_string();
                out.push_str(eol);
                out.push_str(eol);
                out.push_str(&block);
                out.push_str(eol);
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
    let canonical_full = ensure_repo_relative_memory_path_confined(&root, &canonical_rel)?;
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

pub(super) fn apply_canonical_rule_sync_in(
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
    let canonical_full = ensure_repo_relative_memory_path_confined(&root, &canonical_rel)?;
    let hist_path = history_file_in(bak_dir);
    let res = with_state_file_lock(&hist_path, || {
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
            .map(|(full, _, _, _)| full.display().to_string())
            .collect();
        let diffs: Vec<MemoryLineDiff> = staged.iter().map(|(_, _, _, d)| d.clone()).collect();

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

        for (full, _, _, _) in &staged {
            crate::memory_fix::ensure_writable_memory_path_confined(project_path, full)?;
        }

        let mut backups: Vec<crate::memory_fix::MemoryUndoFileRecord> = Vec::new();
        for (seq, (full, orig_raw, next, _)) in staged.iter().enumerate() {
            let mut bak = match create_file_backup_from_content(
                bak_dir,
                full,
                seq,
                orig_raw.as_deref(),
            ) {
                Ok(b) => b,
                Err(err) => {
                    rollback_staged_writes_and_cleanup(&backups, None);
                    return Err(err);
                }
            };
            if let Err(err) = atomic_write_text(full, next) {
                rollback_staged_writes_and_cleanup(&backups, Some(&bak));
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
        let undo_id = match record_undo_entry_unlocked_in(
            bak_dir,
            project_path,
            "sync_rules",
            summary,
            backups.clone(),
            None,
        ) {
            Ok(id) => id,
            Err(err) => {
                rollback_staged_writes_and_cleanup(&backups, None);
                return Err(err);
            }
        };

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
    })?;
    if !res.dry_run && !res.changed_files.is_empty() {
        invalidate_memory_cache();
    }
    Ok(res)
}

pub(crate) type StagedSyncWrite = (PathBuf, Option<String>, String, MemoryLineDiff);

pub(crate) fn stage_canonical_rule_sync_from_body(
    root: &Path,
    canonical_rel: &str,
    canonical_body: &str,
    target_ids: &[String],
) -> Result<Vec<StagedSyncWrite>> {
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
        staged.push((target_full, existing, next, diff));
    }
    Ok(staged)
}
