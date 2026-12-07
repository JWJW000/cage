use super::*;

/// Approve a harvested candidate: atomically append it into `target_rel_path` (e.g. `AGENTS.md`),
/// mark it approved, and optionally propagate via canonical cross-agent rule sync under ONE Undo entry.
pub fn approve_memory_candidate(
    project_path: &str,
    candidate_id: &str,
    target_rel_path: &str,
    content_line: &str,
    also_sync_all: bool,
) -> Result<CandidateApproveResult> {
    approve_memory_candidate_with_options(
        project_path,
        candidate_id,
        target_rel_path,
        content_line,
        also_sync_all,
        false,
    )
}

pub(crate) struct ApproveCandidateRequest<'a> {
    pub(crate) state_path: &'a Path,
    pub(crate) bak_dir: &'a Path,
    pub(crate) project_path: &'a str,
    pub(crate) candidate_id: &'a str,
    pub(crate) target_rel_path: &'a str,
    pub(crate) content_line: &'a str,
    pub(crate) also_sync_all: bool,
    pub(crate) dry_run: bool,
}

/// Extended candidate approval supporting `dry_run` preview and single-transaction compound undo.
pub fn approve_memory_candidate_with_options(
    project_path: &str,
    candidate_id: &str,
    target_rel_path: &str,
    content_line: &str,
    also_sync_all: bool,
    dry_run: bool,
) -> Result<CandidateApproveResult> {
    let state_path = state_store_path()
        .ok_or_else(|| CageError::NotFound("无法定位候选记忆状态文件".into()))?;
    let bak_dir = backup_base_dir()?;
    approve_memory_candidate_in_with_bak(&ApproveCandidateRequest {
        state_path: &state_path,
        bak_dir: &bak_dir,
        project_path,
        candidate_id,
        target_rel_path,
        content_line,
        also_sync_all,
        dry_run,
    })
}

#[cfg(test)]
pub(crate) fn approve_memory_candidate_in(
    state_path: &Path,
    project_path: &str,
    candidate_id: &str,
    target_rel_path: &str,
    content_line: &str,
    also_sync_all: bool,
) -> Result<CandidateApproveResult> {
    let bak_dir = backup_base_dir()?;
    approve_memory_candidate_in_with_bak(&ApproveCandidateRequest {
        state_path,
        bak_dir: &bak_dir,
        project_path,
        candidate_id,
        target_rel_path,
        content_line,
        also_sync_all,
        dry_run: false,
    })
}

pub(crate) fn approve_memory_candidate_in_with_bak(
    req: &ApproveCandidateRequest<'_>,
) -> Result<CandidateApproveResult> {
    let ApproveCandidateRequest {
        state_path,
        bak_dir,
        project_path,
        candidate_id,
        target_rel_path,
        content_line,
        also_sync_all,
        dry_run,
    } = *req;
    let req_canon = canonical_project_key(project_path);
    let (prior_decision, owner_project) = with_state_file_lock(state_path, || {
        let store = load_state_strict_in(state_path)?;
        Ok((
            store.decisions.get(candidate_id).cloned(),
            store.cached_projects.get(candidate_id).cloned(),
        ))
    })?;
    if let Some(owner) = owner_project {
        if owner != req_canon {
            return Err(CageError::SafetyBlocked(format!(
                "候选记忆 {candidate_id} 属于其他项目，拒绝跨项目批准写入当前仓库。"
            )));
        }
    }
    if prior_decision.as_deref() == Some("dismissed") {
        return Err(CageError::SafetyBlocked(format!(
            "候选记忆 {candidate_id} 已被忽略，为防止已删记忆复活，请先恢复后再批准写入。"
        )));
    }

    let res = promote_candidate_with_optional_sync_in(
        bak_dir,
        project_path,
        candidate_id,
        target_rel_path,
        content_line,
        also_sync_all,
        dry_run,
    )?;

    if !dry_run {
        let persist_res = with_state_file_lock(state_path, || {
            let mut store = load_state_strict_in(state_path)?;
            if store.decisions.get(candidate_id).map(String::as_str) == Some("dismissed") {
                return Ok(true);
            }
            store
                .decisions
                .insert(candidate_id.to_string(), "approved".into());
            store.cached_lines.remove(candidate_id);
            store.cached_projects.remove(candidate_id);
            if let Some(src_ids) = store.source_links.get(candidate_id).cloned() {
                for sid in src_ids {
                    if !has_other_undecided_sibling(&store, candidate_id, &sid) {
                        store.decisions.insert(sid, "approved".into());
                    }
                }
            }
            save_state_in(state_path, &store)?;
            Ok(false)
        });
        let concurrently_dismissed = match persist_res {
            Ok(v) => v,
            Err(err) => {
                if let Some(ref uid) = res.undo_id {
                    let _ = crate::memory_fix::undo_memory_edit_checked_in_with_state(
                        bak_dir,
                        Some(state_path),
                        uid,
                        true,
                    );
                }
                return Err(err);
            }
        };
        if concurrently_dismissed {
            if let Some(ref uid) = res.undo_id {
                let _ = crate::memory_fix::undo_memory_edit_checked_in_with_state(
                    bak_dir,
                    Some(state_path),
                    uid,
                    true,
                );
            }
            return Err(CageError::SafetyBlocked(format!(
                "候选记忆 {candidate_id} 在写入期间已被并发忽略，已自动回滚变更。"
            )));
        }
    }

    let synced_files = res.changed_files.clone();
    let message = if dry_run {
        res.message
    } else if also_sync_all && synced_files.len() > 1 {
        format!(
            "已写入 {target_rel_path} 并同步至 {} 份 Agent 规则",
            synced_files.len() - 1
        )
    } else if synced_files.is_empty() {
        res.message
    } else {
        format!("已批准并写入 {target_rel_path}")
    };

    Ok(CandidateApproveResult {
        ok: true,
        candidate_id: candidate_id.into(),
        target_rel_path: target_rel_path.into(),
        synced_files,
        undo_id: res.undo_id,
        message,
    })
}

pub fn dismiss_memory_candidate(candidate_id: &str) -> Result<String> {
    let state_path = state_store_path()
        .ok_or_else(|| CageError::NotFound("无法定位候选记忆状态文件".into()))?;
    dismiss_memory_candidate_in(&state_path, candidate_id)
}

fn has_other_undecided_sibling(
    store: &CandidateStateStore,
    candidate_id: &str,
    src_id: &str,
) -> bool {
    store.source_links.iter().any(|(other_cid, sids)| {
        other_cid != candidate_id
            && !store.decisions.contains_key(other_cid)
            && store.cached_lines.contains_key(other_cid)
            && sids.iter().any(|s| s == src_id)
    })
}

fn has_approved_sibling(
    store: &CandidateStateStore,
    candidate_id: &str,
    src_id: &str,
) -> bool {
    store.source_links.iter().any(|(other_cid, sids)| {
        other_cid != candidate_id
            && store.decisions.get(other_cid).map(String::as_str) == Some("approved")
            && sids.iter().any(|s| s == src_id)
    })
}

pub(crate) fn dismiss_memory_candidate_in(state_path: &Path, candidate_id: &str) -> Result<String> {
    with_state_file_lock(state_path, || {
        let mut store = load_state_strict_in(state_path)?;
        store
            .decisions
            .insert(candidate_id.to_string(), "dismissed".into());
        if let Some(src_ids) = store.source_links.get(candidate_id).cloned() {
            for sid in src_ids {
                if !has_other_undecided_sibling(&store, candidate_id, &sid) {
                    if store.decisions.get(&sid).map(String::as_str) == Some("approved")
                        || has_approved_sibling(&store, candidate_id, &sid)
                    {
                        store.decisions.insert(sid, "approved".into());
                    } else {
                        store.decisions.insert(sid, "dismissed".into());
                    }
                }
            }
        }
        save_state_in(state_path, &store)
    })?;
    Ok("已忽略该候选记忆".into())
}

/// Restore a previously dismissed or approved candidate back to pending state.
pub fn restore_memory_candidate(candidate_id: &str) -> Result<String> {
    let state_path = state_store_path()
        .ok_or_else(|| CageError::NotFound("无法定位候选记忆状态文件".into()))?;
    with_state_file_lock(&state_path, || {
        let mut store = load_state_strict_in(&state_path)?;
        store.decisions.remove(candidate_id);
        if let Some(src_ids) = store.source_links.get(candidate_id).cloned() {
            for sid in src_ids {
                store.decisions.remove(&sid);
            }
        }
        save_state_in(&state_path, &store)
    })?;
    Ok("已恢复该候选记忆为待审核状态".into())
}

pub(crate) fn revert_candidate_approval(candidate_id: &str) -> Result<()> {
    let Some(state_path) = state_store_path() else {
        return Ok(());
    };
    revert_candidate_approval_in(&state_path, candidate_id)
}

pub(crate) fn revert_candidate_approval_in(state_path: &Path, candidate_id: &str) -> Result<()> {
    with_state_file_lock(state_path, || {
        let mut store = load_state_strict_in(state_path)?;
        if store.decisions.get(candidate_id).map(|s| s.as_str()) == Some("approved") {
            store.decisions.remove(candidate_id);
            if let Some(src_ids) = store.source_links.get(candidate_id).cloned() {
                for sid in src_ids {
                    if store.decisions.get(&sid).map(|s| s.as_str()) == Some("approved")
                        && !has_approved_sibling(&store, candidate_id, &sid)
                    {
                        store.decisions.remove(&sid);
                    }
                }
            }
            save_state_in(state_path, &store)?;
        }
        Ok(())
    })
}

