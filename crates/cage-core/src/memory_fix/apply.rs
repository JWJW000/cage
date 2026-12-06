use super::*;
use super::llm_promote::load_fact_original_line;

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
        BatchFixItem {
            source_path: source_path.to_string(),
            line_number,
            new_line: new_line.to_string(),
            expected_old_line: None,
            expected_file_sha256: None,
        },
        sync_items,
        dry_run,
    )
}

pub fn replace_memory_line_checked(
    project_path: &str,
    primary: BatchFixItem,
    sync_items: &[CrossFileSyncItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    replace_memory_line_checked_in(&bak_dir, project_path, primary, sync_items, dry_run)
}

#[cfg(test)]
pub(super) fn replace_memory_line_in(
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
        BatchFixItem {
            source_path: source_path.to_string(),
            line_number,
            new_line: new_line.to_string(),
            expected_old_line: None,
            expected_file_sha256: None,
        },
        sync_items,
        dry_run,
    )
}

pub(super) fn replace_memory_line_checked_in(
    bak_dir: &Path,
    project_path: &str,
    primary: BatchFixItem,
    sync_items: &[CrossFileSyncItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let summary = if sync_items.is_empty() {
        format!(
            "改写 {} 第 {} 行",
            short_label(project_path, &primary.source_path),
            primary.line_number
        )
    } else {
        format!(
            "改写 {} 并同步 {} 处引用",
            short_label(project_path, &primary.source_path),
            sync_items.len()
        )
    };
    let mut batch = vec![primary];
    for s in sync_items {
        batch.push(BatchFixItem {
            source_path: s.path.clone(),
            line_number: s.line_number,
            new_line: s.new_line.clone(),
            expected_old_line: s.expected_old_line.clone(),
            expected_file_sha256: s.expected_file_sha256.clone(),
        });
    }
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

pub(super) fn apply_line_replacements_in(
    bak_dir: &Path,
    project_path: &str,
    action_kind: &str,
    summary: &str,
    items: &[BatchFixItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    if project_path != crate::memory::GLOBAL_PROJECT_PATH {
        validate_writable_project_root(project_path)?;
    }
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
        if crate::guard::redact_secrets_in_text(&it.new_line) != it.new_line {
            return Err(CageError::SafetyBlocked(
                "安全护栏：替换内容包含疑似敏感密钥，已阻止写入项目记忆文档".into(),
            ));
        }
        let canon_key = fs::canonicalize(&p)
            .unwrap_or_else(|_| p.clone())
            .display()
            .to_string();
        if !seen_line_targets.insert((canon_key.clone(), it.line_number)) {
            return Err(CageError::Command(format!(
                "同一行存在重复冲突的修改项：{}:L{}",
                short_label(project_path, &it.source_path),
                it.line_number
            )));
        }
        grouped
            .entry(canon_key)
            .or_default()
            .push(it);
    }

    let hist_path = undo::history_file_in(bak_dir);
    let res = with_state_file_lock(&hist_path, || {
        let mut diffs = Vec::new();
        let mut staged_writes: Vec<(PathBuf, String, String)> = Vec::new();

        for (path_str, edits) in &grouped {
            let path = PathBuf::from(path_str);
            let raw = read_confined_text_capped(&path, 4 * 1024 * 1024)?
                .ok_or_else(|| CageError::NotFound(format!("文件不存在: {path_str}")))?;
            let eol = detect_line_ending(&raw);
            let current_sha = sha256_text(&raw);
            let mut lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
            let label = short_label(project_path, path_str);
            let mut file_changed = false;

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
                    file_changed = true;
                }
            }

            if file_changed {
                let mut next_content = lines.join(eol);
                if raw.ends_with('\n') {
                    next_content.push_str(eol);
                }
                staged_writes.push((path, raw, next_content));
            }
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
            let preview_files: Vec<String> = staged_writes
                .iter()
                .map(|(p, _, _)| p.display().to_string())
                .collect();
            return Ok(MemoryMutationResult {
                ok: true,
                dry_run: true,
                undo_id: None,
                changed_files: preview_files.clone(),
                diffs: diffs.clone(),
                message: format!(
                    "预览：将更新 {} 个文件共 {} 行",
                    preview_files.len(),
                    diffs.len()
                ),
            });
        }

        let mut undo_files: Vec<MemoryUndoFileRecord> = Vec::new();
        let mut changed_files = Vec::new();
        for (idx, (path, pre_raw, next_content)) in staged_writes.iter().enumerate() {
            let mut bak_rec = match undo::create_file_backup_from_content(
                bak_dir,
                path,
                idx,
                Some(pre_raw),
            ) {
                Ok(b) => b,
                Err(err) => {
                    undo::rollback_staged_writes_and_cleanup(&undo_files, None);
                    return Err(err);
                }
            };
            if let Err(err) = atomic_write_text(path, next_content) {
                undo::rollback_staged_writes_and_cleanup(&undo_files, Some(&bak_rec));
                return Err(err);
            }
            bak_rec.post_sha256 = Some(sha256_text(next_content));
            undo_files.push(bak_rec);
            changed_files.push(path.display().to_string());
        }

        let undo_id = match undo::record_undo_entry_unlocked_in(
            bak_dir,
            project_path,
            action_kind,
            summary.into(),
            undo_files.clone(),
            None,
        ) {
            Ok(id) => id,
            Err(err) => {
                undo::rollback_staged_writes_and_cleanup(&undo_files, None);
                return Err(err);
            }
        };
        Ok(MemoryMutationResult {
            ok: true,
            dry_run: false,
            undo_id: Some(undo_id),
            changed_files: changed_files.clone(),
            diffs: diffs.clone(),
            message: format!("已更新 {} 个文件共 {} 处记忆", changed_files.len(), diffs.len()),
        })
    })?;

    if !res.dry_run && !res.changed_files.is_empty() {
        invalidate_memory_cache();
    }
    Ok(res)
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

pub(super) fn resolve_memory_conflict_in(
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
    let loser_raw = read_confined_text_capped(&loser_path, 4 * 1024 * 1024)?
        .ok_or_else(|| CageError::NotFound(format!("文件不存在: {}", loser.source_path)))?;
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

pub(super) fn synthesize_conflict_replacement(loser_old_line: &str, winner_full_line: &str) -> String {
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

