use super::require_str;
use crate::memory::{
    export_project_graph_report, inspect_project_memory_fresh, refresh_project_memory_cache,
    toggle_dismiss_memory_fact, toggle_pin_memory_fact,
};
use crate::memory_distill::{
    approve_memory_candidate_with_options, dismiss_memory_candidate,
    harvest_session_memory_candidates, lookup_cached_candidate_line_for_project,
    restore_memory_candidate,
};
use crate::memory_fix::{
    batch_apply_memory_fixes, load_undo_history_for_project, promote_memory_to_doc,
    remove_memory_line_checked, replace_memory_line_checked, resolve_memory_conflict,
    undo_memory_edit_checked, BatchFixItem,
};
use crate::memory_sync::{apply_canonical_rule_sync, preview_canonical_rule_sync};
use crate::{CageError, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn check_single_policy_for_write(
    policy_dir: &Path,
    project_path: &str,
    target_paths: &[&str],
) -> Result<()> {
    let Some((policy_root, eff, _)) = crate::policy::load_effective_policy_for_cwd(policy_dir)
    else {
        return Ok(());
    };
    if eff.sandbox_profile.as_deref() == Some("review") {
        return Err(CageError::SafetyBlocked(
            "仓库 .cage.toml 策略处于只读 review 模式，禁止通过 MCP 工具写入或修改项目文件".into(),
        ));
    }
    for tp in target_paths {
        if let Some(verdict) = crate::guard::check_repo_protected_write_for_policy(
            tp,
            Some(project_path),
            &policy_root,
            &eff.protected_write_paths,
        ) {
            return Err(CageError::SafetyBlocked(format!(
                "仓库 .cage.toml 受保护路径策略阻断 MCP 写入 `{tp}`：{}",
                verdict.reason
            )));
        }
    }
    Ok(())
}

pub(super) fn deepest_existing_parent_dir(path: &Path) -> Option<PathBuf> {
    let mut cur = path.parent()?;
    loop {
        if let Ok(meta) = std::fs::symlink_metadata(cur) {
            if !meta.file_type().is_symlink() && meta.is_dir() {
                return Some(cur.to_path_buf());
            }
        }
        let parent = cur.parent()?;
        if parent == cur {
            return None;
        }
        cur = parent;
    }
}

pub(super) fn enforce_repo_write_policy(project_path: &str, target_paths: &[&str]) -> Result<()> {
    let proj_dir = Path::new(project_path);
    check_single_policy_for_write(proj_dir, project_path, target_paths)?;

    for tp in target_paths {
        let trimmed = tp.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tp_path = Path::new(trimmed);
        let full_target = if tp_path.is_absolute() {
            tp_path.to_path_buf()
        } else {
            proj_dir.join(tp_path)
        };
        if let Some(deepest_dir) = deepest_existing_parent_dir(&full_target) {
            if deepest_dir != proj_dir {
                check_single_policy_for_write(&deepest_dir, project_path, &[tp])?;
            }
        }
    }
    Ok(())
}

pub(super) fn execute(name: &str, args: &Value) -> Result<String> {
    match name {
        "refresh_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let write_graph = super::optional_bool(args, "write_graph_report", false)?;
            let touches_graph_report = write_graph
                || std::fs::symlink_metadata(
                    std::path::Path::new(project_path).join("GRAPH_REPORT.md"),
                )
                .is_ok();
            if touches_graph_report {
                enforce_repo_write_policy(project_path, &["GRAPH_REPORT.md"])?;
            }
            let detail = refresh_project_memory_cache(project_path)?;
            let graph_note = if write_graph {
                let exp = export_project_graph_report(project_path, true)?;
                format!("\n- Graph Report: {}", exp.message)
            } else {
                String::new()
            };
            Ok(format!(
                "# Refreshed Project Memory · {}\n\n- Trust Score: **{}/100** · Sources: {} · Active Facts: {} · Drift: {} · Conflicts: {} · Snapshot: `{}`{}",
                detail.summary.name,
                detail.summary.trust_score,
                detail.summary.total_sources,
                detail.summary.total_facts,
                detail.summary.hallucinated_count,
                detail.summary.conflict_count,
                detail.scanned_at.as_deref().unwrap_or("now"),
                graph_note
            ))
        }
        "edit_project_memory_line" => {
            let project_path = require_str(args, "project_path")?;
            let source_path = require_str(args, "source_path")?;
            let line_number = args
                .get("line_number")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .ok_or_else(|| CageError::Command("Missing required integer argument: line_number".into()))?;
            let new_line = args
                .get("new_line")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| CageError::Command("Missing required string argument: new_line".into()))?;
            let expected_old_line = super::optional_str_raw(args, "expected_old_line")?;
            let expected_file_sha256 = super::optional_str(args, "expected_file_sha256")?;
            let dry_run = super::optional_bool(args, "dry_run", true)?;
            if !dry_run {
                enforce_repo_write_policy(project_path, &[source_path])?;
            }
            let res = replace_memory_line_checked(
                project_path,
                BatchFixItem {
                    source_path: source_path.to_string(),
                    line_number,
                    new_line: new_line.to_string(),
                    expected_old_line: expected_old_line.map(str::to_string),
                    expected_file_sha256: expected_file_sha256.map(str::to_string),
                },
                &[],
                dry_run,
            )?;
            Ok(format_mutation_result_md("Edit Memory Line", &res))
        }
        "remove_project_memory_line" => {
            let project_path = require_str(args, "project_path")?;
            let source_path = require_str(args, "source_path")?;
            let line_number = args
                .get("line_number")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .ok_or_else(|| CageError::Command("Missing required integer argument: line_number".into()))?;
            let expected_old_line = super::optional_str_raw(args, "expected_old_line")?;
            let expected_file_sha256 = super::optional_str(args, "expected_file_sha256")?;
            let dry_run = super::optional_bool(args, "dry_run", true)?;
            if !dry_run {
                enforce_repo_write_policy(project_path, &[source_path])?;
            }
            let res = remove_memory_line_checked(
                Some(project_path),
                source_path,
                line_number,
                expected_old_line,
                expected_file_sha256,
                dry_run,
            )?;
            let mut out = format!(
                "# Remove Memory Line (`dry_run={}`)\n\n- Message: {}\n- Target: `{}`:L{}\n- Removed: `{}`\n",
                res.dry_run, res.message, res.path, res.line_number, res.removed_line
            );
            if let Some(ref uid) = res.undo_id {
                out.push_str(&format!("- Undo ID: `{uid}`\n"));
            }
            Ok(out)
        }
        "batch_fix_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let dry_run = super::optional_bool(args, "dry_run", true)?;
            let detail = inspect_project_memory_fresh(project_path)?;
            let items: Vec<BatchFixItem> = detail
                .facts
                .iter()
                .filter_map(|f| {
                    if f.dismissed || !f.editable {
                        return None;
                    }
                    let ln = f.line_number?;
                    let sf = f.suggested_fix.as_ref()?;
                    if sf.confidence != "high" {
                        return None;
                    }
                    Some(BatchFixItem {
                        source_path: f.source_path.clone(),
                        line_number: ln,
                        new_line: sf.replacement_line.clone(),
                        expected_old_line: f.raw_line.clone(),
                        expected_file_sha256: f.file_sha256.clone(),
                    })
                })
                .collect();
            if items.is_empty() {
                return Ok("No high-confidence deterministic memory fixes available.".into());
            }
            if !dry_run {
                let targets: Vec<&str> = items.iter().map(|i| i.source_path.as_str()).collect();
                enforce_repo_write_policy(&detail.summary.path, &targets)?;
            }
            let res = batch_apply_memory_fixes(&detail.summary.path, &items, dry_run)?;
            Ok(format_mutation_result_md("Batch Fix Memory", &res))
        }
        "resolve_memory_conflict" => {
            let project_path = require_str(args, "project_path")?;
            let winner_fact_id = require_str(args, "winner_fact_id")?;
            let loser_fact_id = require_str(args, "loser_fact_id")?;
            let custom_replacement = super::optional_str_raw(args, "custom_replacement")?;
            let dry_run = super::optional_bool(args, "dry_run", true)?;
            if !dry_run {
                let preview = resolve_memory_conflict(
                    project_path,
                    winner_fact_id,
                    loser_fact_id,
                    custom_replacement,
                    true,
                )?;
                let targets: Vec<&str> = preview.changed_files.iter().map(String::as_str).collect();
                enforce_repo_write_policy(project_path, &targets)?;
            }
            let res = resolve_memory_conflict(
                project_path,
                winner_fact_id,
                loser_fact_id,
                custom_replacement,
                dry_run,
            )?;
            Ok(format_mutation_result_md("Resolve Memory Conflict", &res))
        }
        "promote_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let content_line = require_str(args, "content_line")?;
            let target_rel_path =
                super::optional_str(args, "target_rel_path")?.unwrap_or("AGENTS.md");
            let dry_run = super::optional_bool(args, "dry_run", true)?;
            if !dry_run {
                enforce_repo_write_policy(project_path, &[target_rel_path])?;
            }
            let res = promote_memory_to_doc(project_path, target_rel_path, content_line, None, dry_run)?;
            Ok(format_mutation_result_md("Promote Memory Rule", &res))
        }
        "curate_memory_candidates" => {
            let project_path = require_str(args, "project_path")?;
            let action = require_str(args, "action")?;
            match action {
                "harvest" => {
                    let res = harvest_session_memory_candidates(project_path, false)?;
                    let mut out = format!(
                        "# Harvested Memory Candidates · `{}`\n\n- Sessions scanned: {} · Pending: {} · {} ms\n",
                        res.project_path,
                        res.sessions_scanned,
                        res.candidates.len(),
                        res.latency_ms
                    );
                    for c in &res.candidates {
                        out.push_str(&format!(
                            "- `{}` [{} · {} · {}]: {}\n",
                            c.id, c.category, c.confidence, c.source_agent, c.suggested_line
                        ));
                    }
                    Ok(out)
                }
                "approve" => {
                    let cid = require_str(args, "candidate_id")?;
                    let target_rel =
                        super::optional_str(args, "target_rel_path")?.unwrap_or("AGENTS.md");
                    let also_sync = super::optional_bool(args, "also_sync_all", true)?;
                    let dry_run = super::optional_bool(args, "dry_run", true)?;
                    let line = if let Some(custom) = super::optional_str(args, "content_line")? {
                        custom.to_string()
                    } else if let Some(cached) =
                        lookup_cached_candidate_line_for_project(project_path, cid)?
                    {
                        cached
                    } else {
                        let harvested = harvest_session_memory_candidates(project_path, false)?;
                        harvested
                            .candidates
                            .into_iter()
                            .find(|c| c.id == cid)
                            .map(|c| c.suggested_line)
                            .ok_or_else(|| {
                                CageError::NotFound(format!("未找到待审核候选记忆: {cid}"))
                            })?
                    };
                    if !dry_run {
                        let preview = approve_memory_candidate_with_options(
                            project_path,
                            cid,
                            target_rel,
                            &line,
                            also_sync,
                            true,
                        )?;
                        let mut targets: Vec<&str> = vec![target_rel];
                        for sf in &preview.synced_files {
                            targets.push(sf.as_str());
                        }
                        enforce_repo_write_policy(project_path, &targets)?;
                    }
                    let res = approve_memory_candidate_with_options(
                        project_path,
                        cid,
                        target_rel,
                        &line,
                        also_sync,
                        dry_run,
                    )?;
                    let mut out = format!(
                        "# Approve Memory Candidate (`dry_run={}`)\n\n- Candidate: `{}`\n- Message: {}\n- Files: {}\n",
                        dry_run,
                        res.candidate_id,
                        res.message,
                        res.synced_files.join(", ")
                    );
                    if let Some(ref uid) = res.undo_id {
                        out.push_str(&format!("- Undo ID: `{uid}`\n"));
                    }
                    Ok(out)
                }
                "dismiss" => {
                    let cid = require_str(args, "candidate_id")?;
                    let msg = dismiss_memory_candidate(cid)?;
                    Ok(format!("{msg} (`{cid}`)"))
                }
                "restore" => {
                    let cid = require_str(args, "candidate_id")?;
                    let msg = restore_memory_candidate(cid)?;
                    Ok(format!("{msg} (`{cid}`)"))
                }
                other => Err(CageError::Command(format!(
                    "Unsupported curate_memory_candidates action: {other}"
                ))),
            }
        }
        "sync_project_rules" => {
            let project_path = require_str(args, "project_path")?;
            let canonical_rel = super::optional_str(args, "canonical_rel_path")?;
            let target_ids: Vec<String> = match args.get("target_ids") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => {
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                            return Err(CageError::Command(
                                "Invalid argument 'target_ids': every element must be a non-empty string".into(),
                            ));
                        };
                        out.push(s.to_string());
                    }
                    out
                }
                Some(_) => {
                    return Err(CageError::Command(
                        "Invalid argument 'target_ids': expected array of strings".into(),
                    ));
                }
            };
            let dry_run = super::optional_bool(args, "dry_run", true)?;
            if dry_run && target_ids.is_empty() {
                let plan = preview_canonical_rule_sync(project_path, canonical_rel)?;
                let mut out = format!(
                    "# Rule Sync Plan (`dry_run=true`)\n\n- Canonical: `{}` (exists={}, {} lines)\n",
                    plan.canonical_rel_path, plan.canonical_exists, plan.canonical_line_count
                );
                for t in &plan.targets {
                    out.push_str(&format!(
                        "- `{}` (`{}`): status=`{}` · changed_lines={}\n",
                        t.id, t.rel_path, t.status, t.changed_lines
                    ));
                }
                Ok(out)
            } else {
                if !dry_run {
                    let preview =
                        apply_canonical_rule_sync(project_path, canonical_rel, &target_ids, true)?;
                    let targets: Vec<&str> =
                        preview.changed_files.iter().map(String::as_str).collect();
                    enforce_repo_write_policy(project_path, &targets)?;
                }
                let res =
                    apply_canonical_rule_sync(project_path, canonical_rel, &target_ids, dry_run)?;
                Ok(format_mutation_result_md("Sync Project Rules", &res))
            }
        }
        "manage_memory_state_and_undo" => {
            let action = require_str(args, "action")?;
            match action {
                "pin" => {
                    let fid = require_str(args, "fact_id")?;
                    toggle_pin_memory_fact(fid, true)?;
                    Ok(format!("Pinned memory fact `{fid}`."))
                }
                "unpin" => {
                    let fid = require_str(args, "fact_id")?;
                    toggle_pin_memory_fact(fid, false)?;
                    Ok(format!("Unpinned memory fact `{fid}`."))
                }
                "dismiss_fact" => {
                    let fid = require_str(args, "fact_id")?;
                    toggle_dismiss_memory_fact(fid, true)?;
                    Ok(format!("Dismissed memory fact `{fid}`."))
                }
                "restore_fact" => {
                    let fid = require_str(args, "fact_id")?;
                    toggle_dismiss_memory_fact(fid, false)?;
                    Ok(format!("Restored memory fact `{fid}`."))
                }
                "list_undo" => {
                    let project_path = require_str(args, "project_path")?;
                    let entries = load_undo_history_for_project(project_path);
                    if entries.is_empty() {
                        return Ok("No undo history entries for this project.".into());
                    }
                    let mut out = format!("# Memory Undo Ledger ({})\n\n", entries.len());
                    for e in entries {
                        out.push_str(&format!(
                            "- `{}` [{} · {} · undone={}] {} ({} files)\n",
                            e.id,
                            e.action_kind,
                            e.timestamp,
                            e.undone,
                            e.summary,
                            e.files.len()
                        ));
                    }
                    Ok(out)
                }
                "undo" => {
                    let uid = require_str(args, "undo_id")?;
                    let force = super::optional_bool(args, "force", false)?;
                    if let Some(entry) = crate::memory_fix::find_undo_entry_by_id(uid) {
                        let targets: Vec<&str> =
                            entry.files.iter().map(|f| f.target_path.as_str()).collect();
                        enforce_repo_write_policy(&entry.project_path, &targets)?;
                    }
                    let res = undo_memory_edit_checked(uid, force)?;
                    Ok(format_mutation_result_md("Undo Memory Mutation", &res))
                }
                other => Err(CageError::Command(format!(
                    "Unsupported manage_memory_state_and_undo action: {other}"
                ))),
            }
        }
        other => Err(CageError::NotFound(format!("Unknown MCP tool: {other}"))),
    }
}

fn format_mutation_result_md(title: &str, res: &crate::memory_fix::MemoryMutationResult) -> String {
    let mut out = format!(
        "# {title} (`dry_run={}`)\n\n- Status: {}\n- Message: {}\n",
        res.dry_run,
        if res.ok { "OK" } else { "FAILED" },
        res.message
    );
    if let Some(ref uid) = res.undo_id {
        out.push_str(&format!("- Undo ID: `{uid}`\n"));
    }
    if !res.changed_files.is_empty() {
        out.push_str(&format!("- Files: {}\n", res.changed_files.join(", ")));
    }
    if !res.diffs.is_empty() {
        out.push_str("\n## Diffs\n");
        for d in res.diffs.iter().take(20) {
            out.push_str(&format!(
                "- `{}:L{}`\n  - `- {}`\n  - `+ {}`\n",
                d.label, d.line_number, d.old_line, d.new_line
            ));
        }
    }
    out
}
