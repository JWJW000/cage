use super::*;

pub(crate) fn history_file_in(bak_dir: &Path) -> PathBuf {
    bak_dir.join("history.json")
}

fn load_all_history_in(bak_dir: &Path) -> Vec<MemoryUndoEntry> {
    load_all_history_strict_in(bak_dir).unwrap_or_default()
}

fn load_all_history_strict_in(bak_dir: &Path) -> Result<Vec<MemoryUndoEntry>> {
    let p = history_file_in(bak_dir);
    crate::system::read_private_json_strict(&p, 8 * 1024 * 1024, "撤销账本 history.json")
}

fn retain_bounded_history(entries: &[MemoryUndoEntry]) -> (Vec<MemoryUndoEntry>, Vec<String>) {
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
    let p = history_file_in(bak_dir);
    let (retained, gc_baks) = retain_bounded_history(entries);
    let body = format!("{}\n", serde_json::to_string_pretty(&retained)?);
    crate::config::write_private_atomic_file(&p, body.as_bytes())?;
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

pub(crate) fn find_undo_entry_by_id(undo_id: &str) -> Option<MemoryUndoEntry> {
    let bak_dir = backup_base_dir().ok()?;
    load_all_history_in(&bak_dir)
        .into_iter()
        .find(|e| e.id == undo_id)
}

pub(super) fn load_undo_history_in(bak_dir: &Path, project_path: &str) -> Vec<MemoryUndoEntry> {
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

pub(crate) fn record_undo_entry_unlocked_in(
    bak_dir: &Path,
    project_path: &str,
    action_kind: &str,
    summary: String,
    files: Vec<MemoryUndoFileRecord>,
    candidate_id: Option<String>,
) -> Result<String> {
    let stamp = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let norm_proj = normalize_proj_key(project_path);
    let id = format!(
        "undo-{:016x}",
        fnv1a(&format!("{norm_proj}:{action_kind}:{stamp}:{seq}"))
    );
    let mut history = load_all_history_strict_in(bak_dir)?;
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
}

pub(crate) fn create_file_backup_from_content(
    bak_dir: &Path,
    target: &Path,
    seq: usize,
    pre_raw: Option<&str>,
) -> Result<MemoryUndoFileRecord> {
    crate::system::ensure_non_symlink_dir(bak_dir)?;
    let Some(pre_raw) = pre_raw else {
        return Ok(MemoryUndoFileRecord {
            target_path: target.display().to_string(),
            backup_path: String::new(),
            existed_before: false,
            pre_sha256: None,
            post_sha256: None,
        });
    };
    let pre_hash = sha256_text(pre_raw);
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("doc.md")
        .replace(['/', '\\', ' '], "_");
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let pid = std::process::id();
    let uniq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let bak = bak_dir.join(format!("{fname}.{stamp}.{pid}.{uniq}.{seq}.bak"));
    crate::config::write_private_atomic_file(&bak, pre_raw.as_bytes())?;
    Ok(MemoryUndoFileRecord {
        target_path: target.display().to_string(),
        backup_path: bak.display().to_string(),
        existed_before: true,
        pre_sha256: Some(pre_hash),
        post_sha256: None,
    })
}

fn create_file_backup(
    bak_dir: &Path,
    target: &Path,
    seq: usize,
) -> Result<MemoryUndoFileRecord> {
    if !target.exists() {
        return create_file_backup_from_content(bak_dir, target, seq, None);
    }
    let pre_raw = read_confined_text_capped(target, 4 * 1024 * 1024)?
        .ok_or_else(|| CageError::NotFound(format!("文件不存在: {}", target.display())))?;
    create_file_backup_from_content(bak_dir, target, seq, Some(&pre_raw))
}


pub(crate) fn rollback_staged_writes_and_cleanup(
    written: &[MemoryUndoFileRecord],
    failed_bak: Option<&MemoryUndoFileRecord>,
) {
    for prev in written.iter().rev() {
        let pt = PathBuf::from(&prev.target_path);
        let restored = if prev.existed_before {
            read_confined_text_capped(Path::new(&prev.backup_path), 4 * 1024 * 1024)
                .ok()
                .flatten()
                .is_some_and(|orig| atomic_write_text(&pt, &orig).is_ok())
        } else {
            !pt.exists() || fs::remove_file(&pt).is_ok()
        };
        if restored && !prev.backup_path.is_empty() {
            let _ = fs::remove_file(&prev.backup_path);
        }
    }
    if let Some(bak) = failed_bak {
        if !bak.backup_path.is_empty() {
            let _ = fs::remove_file(&bak.backup_path);
        }
    }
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

const ABSENT_FILE_SHA256: &str = "__cage_absent_file__";

fn validate_undo_entry_targets(
    bak_dir: &Path,
    bak_dir_canon: &Path,
    entry: &MemoryUndoEntry,
    force: bool,
    save_pre_snapshots: bool,
) -> Result<Vec<MemoryUndoFileRecord>> {
    let mut snapshot_targets: Vec<(usize, PathBuf)> = Vec::new();
    for (idx, rec) in entry.files.iter().enumerate() {
        let target = PathBuf::from(&rec.target_path);
        validate_writable_doc(&target)?;
        ensure_writable_memory_path_confined(&entry.project_path, &target)?;
        if rec.existed_before {
            let bak = PathBuf::from(&rec.backup_path);
            let safe_bak = crate::system::confined_non_symlink_under(bak_dir_canon, &bak, false)
                .or_else(|| crate::system::confined_non_symlink_under(bak_dir, &bak, false))
                .ok_or_else(|| {
                    CageError::SafetyBlocked(format!(
                        "安全护栏：撤销备份路径越界或为符号链接: {}",
                        bak.display()
                    ))
                })?;
            if !safe_bak.is_file() {
                return Err(CageError::NotFound(format!(
                    "备份文件缺失，无法撤销: {}",
                    bak.display()
                )));
            }
        }
        if let Some(ref expected_post) = rec.post_sha256 {
            let current_hash = match read_confined_text_capped(&target, 4 * 1024 * 1024)? {
                Some(raw) => sha256_text(&raw),
                None => ABSENT_FILE_SHA256.to_string(),
            };
            if &current_hash != expected_post {
                if !force {
                    return Err(CageError::Conflict {
                        path: rec.target_path.clone(),
                        line_number: 1,
                        expected: format!(
                            "post_sha256={}",
                            expected_post.chars().take(12).collect::<String>()
                        ),
                        actual: format!(
                            "current_sha256={}",
                            current_hash.chars().take(12).collect::<String>()
                        ),
                        current_sha256: current_hash,
                    });
                }
                if save_pre_snapshots && target.is_file() {
                    snapshot_targets.push((idx, target));
                }
            }
        }
    }
    let mut pre_snapshots: Vec<MemoryUndoFileRecord> = Vec::new();
    for (idx, target) in snapshot_targets {
        let snap = match create_file_backup(bak_dir, &target, 900 + idx) {
            Ok(s) => s,
            Err(err) => {
                cleanup_snapshot_files(&pre_snapshots);
                return Err(err);
            }
        };
        if !snap.backup_path.is_empty() {
            pre_snapshots.push(snap);
        }
    }
    Ok(pre_snapshots)
}

pub fn preview_undo_memory_edit_checked(undo_id: &str, force: bool) -> Result<MemoryUndoEntry> {
    let bak_dir = backup_base_dir()?;
    let hist_path = history_file_in(&bak_dir);
    with_state_file_lock(&hist_path, || {
        let history = load_all_history_strict_in(&bak_dir)?;
        let Some(entry) = history.iter().find(|e| e.id == undo_id) else {
            return Err(CageError::NotFound("未找到对应的撤销记录".into()));
        };
        if entry.undone {
            return Err(CageError::Command("该条修改已撤销过".into()));
        }
        let bak_dir_canon = fs::canonicalize(&bak_dir).unwrap_or_else(|_| bak_dir.clone());
        validate_undo_entry_targets(&bak_dir, &bak_dir_canon, entry, force, false)?;
        Ok(entry.clone())
    })
}

#[cfg(test)]
pub(crate) fn undo_memory_edit_in(bak_dir: &Path, undo_id: &str) -> Result<MemoryMutationResult> {
    undo_memory_edit_checked_in(bak_dir, undo_id, true)
}

fn is_default_backup_dir(bak_dir: &Path) -> bool {
    let Ok(default_dir) = backup_base_dir() else {
        return false;
    };
    if bak_dir == default_dir {
        return true;
    }
    match (fs::canonicalize(bak_dir), fs::canonicalize(&default_dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn cleanup_snapshot_files(snaps: &[MemoryUndoFileRecord]) {
    for snap in snaps {
        if !snap.backup_path.is_empty() {
            let _ = fs::remove_file(&snap.backup_path);
        }
    }
}

pub(crate) fn undo_memory_edit_checked_in(
    bak_dir: &Path,
    undo_id: &str,
    force: bool,
) -> Result<MemoryMutationResult> {
    undo_memory_edit_checked_in_with_state(bak_dir, None, undo_id, force)
}

pub(crate) fn undo_memory_edit_checked_in_with_state(
    bak_dir: &Path,
    state_path: Option<&Path>,
    undo_id: &str,
    force: bool,
) -> Result<MemoryMutationResult> {
    let hist_path = history_file_in(bak_dir);
    let (entry, restored_files, pre_undo_snapshots) = with_state_file_lock(&hist_path, || {
        let mut history = load_all_history_strict_in(bak_dir)?;
        let Some(pos) = history.iter().position(|e| e.id == undo_id) else {
            return Err(CageError::NotFound("未找到对应的撤销记录".into()));
        };
        if history[pos].undone {
            return Err(CageError::Command("该条修改已撤销过".into()));
        }

        let entry = history[pos].clone();
        let bak_dir_canon = fs::canonicalize(bak_dir).unwrap_or_else(|_| bak_dir.to_path_buf());
        let mut pre_snapshots =
            validate_undo_entry_targets(bak_dir, &bak_dir_canon, &entry, force, true)?;

        let mut pre_reads: Vec<(PathBuf, Option<String>)> = Vec::with_capacity(entry.files.len());
        for rec in &entry.files {
            let target = PathBuf::from(&rec.target_path);
            let prior_content = match read_confined_text_capped(&target, 4 * 1024 * 1024) {
                Ok(v) => v,
                Err(err) => {
                    cleanup_snapshot_files(&pre_snapshots);
                    return Err(err);
                }
            };
            pre_reads.push((target, prior_content));
        }

        let mut restored_files = Vec::new();
        let mut rollback_log: Vec<(PathBuf, Option<String>)> = Vec::new();
        for (rec, (target, prior_content)) in entry.files.iter().zip(pre_reads) {
            let step_res: Result<()> = (|| {
                if rec.existed_before {
                    let bak = PathBuf::from(&rec.backup_path);
                    let safe_bak =
                        crate::system::confined_non_symlink_under(&bak_dir_canon, &bak, false)
                            .or_else(|| {
                                crate::system::confined_non_symlink_under(bak_dir, &bak, false)
                            })
                            .ok_or_else(|| {
                                CageError::SafetyBlocked(format!(
                                    "安全护栏：撤销备份路径越界或为符号链接: {}",
                                    bak.display()
                                ))
                            })?;
                    let content = read_confined_text_capped(&safe_bak, 4 * 1024 * 1024)?
                        .ok_or_else(|| {
                            CageError::NotFound(format!("备份文件缺失: {}", bak.display()))
                        })?;
                    atomic_write_text(&target, &content)?;
                } else if target.exists() {
                    fs::remove_file(&target)?;
                }
                Ok(())
            })();
            if let Err(err) = step_res {
                for (prev_target, prev_body) in rollback_log.into_iter().rev() {
                    if let Some(body) = prev_body {
                        let _ = atomic_write_text(&prev_target, &body);
                    } else {
                        let _ = fs::remove_file(&prev_target);
                    }
                }
                cleanup_snapshot_files(&pre_snapshots);
                return Err(err);
            }
            rollback_log.push((target, prior_content));
            restored_files.push(rec.target_path.clone());
        }

        history[pos].undone = true;
        if !pre_snapshots.is_empty() {
            for snap in &mut pre_snapshots {
                let target = PathBuf::from(&snap.target_path);
                snap.post_sha256 = Some(
                    match read_confined_text_capped(&target, 4 * 1024 * 1024) {
                        Ok(Some(after_raw)) => sha256_text(&after_raw),
                        _ => ABSENT_FILE_SHA256.to_string(),
                    },
                );
            }
            let stamp = Utc::now().timestamp_nanos_opt().unwrap_or(0);
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let snap_id = format!(
                "undo-{:016x}",
                fnv1a(&format!("{}:pre_undo_snapshot:{stamp}:{seq}", entry.project_path))
            );
            history.push(MemoryUndoEntry {
                id: snap_id,
                project_path: entry.project_path.clone(),
                timestamp: Utc::now().to_rfc3339(),
                action_kind: "pre_undo_snapshot".into(),
                summary: format!("强制撤销「{}」前自动快照", entry.summary),
                files: pre_snapshots.clone(),
                undone: false,
                candidate_id: None,
            });
        }
        if let Err(err) = save_all_history_in(bak_dir, &history) {
            for (prev_target, prev_body) in rollback_log.into_iter().rev() {
                if let Some(body) = prev_body {
                    let _ = atomic_write_text(&prev_target, &body);
                } else {
                    let _ = fs::remove_file(&prev_target);
                }
            }
            cleanup_snapshot_files(&pre_snapshots);
            return Err(err);
        }
        Ok((entry, restored_files, pre_snapshots))
    })?;

    if let Some(ref cid) = entry.candidate_id {
        if let Some(sp) = state_path {
            let _ = crate::memory_distill::revert_candidate_approval_in(sp, cid);
        } else if is_default_backup_dir(bak_dir) {
            let _ = crate::memory_distill::revert_candidate_approval(cid);
        }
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

pub(crate) fn remove_memory_line_checked_in(
    bak_dir: &Path,
    project_path: Option<&str>,
    source_path: &str,
    line_number: usize,
    expected_old_line: Option<&str>,
    expected_file_sha256: Option<&str>,
    dry_run: bool,
) -> Result<crate::memory::MemoryLineEditResult> {
    let raw_path = PathBuf::from(source_path);
    if raw_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：拒绝包含路径穿越的目标路径: {source_path}"
        )));
    }
    let resolved_path = if raw_path.is_relative() {
        std::env::current_dir()?.join(&raw_path)
    } else {
        raw_path
    };
    let meta = fs::symlink_metadata(&resolved_path).map_err(|_| {
        CageError::NotFound(format!("文件不存在: {source_path}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：拒绝修改符号链接或非普通文件: {source_path}"
        )));
    }
    let path = fs::canonicalize(&resolved_path)?;
    validate_writable_doc(&path)?;
    let proj_root = project_path
        .map(|s| {
            let pb = PathBuf::from(s);
            fs::canonicalize(&pb).unwrap_or(pb).display().to_string()
        })
        .unwrap_or_else(|| {
            let mut cur_opt = path.parent();
            let mut found_git_root: Option<PathBuf> = None;
            for _ in 0..8 {
                let Some(d) = cur_opt else { break };
                if d.join(".git").exists() {
                    found_git_root = Some(d.to_path_buf());
                    break;
                }
                cur_opt = d.parent();
            }
            found_git_root
                .map(|p| fs::canonicalize(&p).unwrap_or(p).display().to_string())
                .unwrap_or_else(|| crate::memory::GLOBAL_PROJECT_PATH.into())
        });
    ensure_writable_memory_path_confined(&proj_root, &path)?;

    let hist_path = history_file_in(bak_dir);
    let edit_res = with_state_file_lock(&hist_path, || {
        validate_writable_doc(&path)?;
        ensure_writable_memory_path_confined(&proj_root, &path)?;
        let raw = read_confined_text_capped(&path, 4 * 1024 * 1024)?
            .ok_or_else(|| CageError::NotFound(format!("文件不存在: {source_path}")))?;
        let eol = detect_line_ending(&raw);
        let current_sha = sha256_text(&raw);
        let redacted_doc = crate::guard::redact_secrets_preserving_lines(&raw);
        let redacted_lines: Vec<&str> = redacted_doc.lines().collect();
        if let Some(exp_sha) = expected_file_sha256.filter(|s| !s.trim().is_empty()) {
            if exp_sha != current_sha {
                let actual_line = redacted_lines
                    .get(line_number.saturating_sub(1))
                    .copied()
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
        let safe_target_line = redacted_lines
            .get(line_number - 1)
            .copied()
            .unwrap_or(target_line.as_str())
            .to_string();
        if let Some(exp_line) = expected_old_line {
            if target_line != exp_line && safe_target_line != exp_line {
                return Err(CageError::Conflict {
                    path: source_path.to_string(),
                    line_number,
                    expected: exp_line.to_string(),
                    actual: safe_target_line,
                    current_sha256: current_sha,
                });
            }
        }

        if dry_run {
            let preview_snip: String = safe_target_line.trim().chars().take(52).collect();
            return Ok(crate::memory::MemoryLineEditResult {
                path: source_path.into(),
                line_number,
                dry_run: true,
                removed_line: safe_target_line,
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
        let mut bak_rec = create_file_backup_from_content(bak_dir, &path, 0, Some(&raw))?;

        lines.remove(line_number - 1);
        let mut next_content = lines.join(eol);
        if raw.ends_with('\n') && !lines.is_empty() {
            next_content.push_str(eol);
        }
        if let Err(err) = atomic_write_text(&path, &next_content) {
            rollback_staged_writes_and_cleanup(&[], Some(&bak_rec));
            return Err(err);
        }
        bak_rec.post_sha256 = Some(sha256_text(&next_content));
        let backup_path_str = bak_rec.backup_path.clone();

        let undo_id = match record_undo_entry_unlocked_in(
            bak_dir,
            &proj_root,
            "delete",
            format!("删除 {orig_fname} 第 {line_number} 行"),
            vec![bak_rec.clone()],
            None,
        ) {
            Ok(id) => id,
            Err(err) => {
                rollback_staged_writes_and_cleanup(&[bak_rec], None);
                return Err(err);
            }
        };
        Ok(crate::memory::MemoryLineEditResult {
            path: source_path.into(),
            line_number,
            dry_run: false,
            removed_line: safe_target_line,
            backup_path: Some(backup_path_str),
            undo_id: Some(undo_id),
            message: format!("已删除第 {line_number} 行"),
        })
    })?;

    if !edit_res.dry_run {
        invalidate_memory_cache();
    }
    Ok(edit_res)
}

