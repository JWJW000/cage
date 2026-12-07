use super::git::{
    acquire_repo_lock, build_working_tree_sha, count_dirty_files, git_branch_and_head,
    parse_diff_tree_raw_non_gitlink_paths, parse_ls_tree_non_gitlink_paths,
    prune_empty_parent_dirs, resolve_git_root, run_git_restore_worktree, safe_git_cmd,
    validate_checkpoint_id, validate_relative_file_path, OversizePolicy,
};
use super::{
    CheckpointCreateResult, CheckpointDiffResult, CheckpointItem, CheckpointMeta,
    CheckpointPruneResult, CheckpointRestoreResult, CHECKPOINT_SEQ, MAX_DIFF_BYTES, REF_PREFIX,
};
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;

/// Capture the entire working tree (tracked + non-ignored untracked files) into a hidden Git ref
/// `refs/cage/checkpoints/<id>` using an isolated temporary `GIT_INDEX_FILE`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DedupPolicy {
    ReuseUnchanged,
    AlwaysCreate,
}

/// Leaves the user's real Git index, stash, and commit history 100% untouched.
pub fn create_checkpoint(
    repo_path: &str,
    label: Option<&str>,
    agent: Option<&str>,
    dedup_if_unchanged: bool,
) -> Result<CheckpointCreateResult> {
    let root = resolve_git_root(repo_path)?;
    #[cfg(unix)]
    let _repo_lock = acquire_repo_lock(&root)?;
    let policy = if dedup_if_unchanged {
        DedupPolicy::ReuseUnchanged
    } else {
        DedupPolicy::AlwaysCreate
    };
    create_checkpoint_locked(&root, label, agent, policy, OversizePolicy::Reject)
}

pub(crate) fn create_safety_checkpoint_skip_oversize(
    repo_path: &str,
    label: Option<&str>,
    agent: Option<&str>,
) -> Result<CheckpointCreateResult> {
    let root = resolve_git_root(repo_path)?;
    #[cfg(unix)]
    let _repo_lock = acquire_repo_lock(&root)?;
    create_checkpoint_locked(
        &root,
        label,
        agent,
        DedupPolicy::ReuseUnchanged,
        OversizePolicy::SkipAndTrack,
    )
}

fn create_checkpoint_locked(
    root: &Path,
    label: Option<&str>,
    agent: Option<&str>,
    dedup: DedupPolicy,
    oversize_policy: OversizePolicy,
) -> Result<CheckpointCreateResult> {
    let root_str = root.display().to_string();

    let seq = CHECKPOINT_SEQ.fetch_add(1, Ordering::Relaxed);
    let now = Utc::now();

    let has_head = safe_git_cmd(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let (tree_sha, _) = build_working_tree_sha(root, "cage_ckpt_idx", has_head, oversize_policy)?;

    if dedup == DedupPolicy::ReuseUnchanged {
        if let Ok(existing) = list_checkpoints(&root_str) {
            if let Some(latest) = existing.first() {
                if latest.tree_sha == tree_sha {
                    return Ok(CheckpointCreateResult {
                        created: false,
                        deduplicated: true,
                        repo_path: root_str,
                        checkpoint: latest.clone(),
                        message: format!("工作区与最新快照 {} 内容一致，已复用", latest.id),
                    });
                }
            }
        }
    }

    let (branch, head_sha) = git_branch_and_head(root);
    let changed_files = count_dirty_files(root);
    let clean_label = crate::guard::redact_secrets_in_text(
        label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("manual"),
    );
    let clean_agent = agent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("user")
        .to_string();
    let entropy = (now.timestamp_nanos_opt().unwrap_or(0) as u64)
        ^ ((std::process::id() as u64) << 32)
        ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let id = format!(
        "{}-{:08x}",
        now.format("%Y%m%d-%H%M%S"),
        (entropy ^ (entropy >> 32)) as u32
    );
    let ref_name = format!("{REF_PREFIX}{id}");

    let meta = CheckpointMeta {
        id: id.clone(),
        label: clean_label.clone(),
        agent: clean_agent.clone(),
        branch: branch.clone(),
        head_sha: head_sha.clone(),
        changed_files,
        created_at: now,
        worktree_root: Some(root_str.clone()),
    };
    let commit_msg = serde_json::to_string(&meta)?;

    let mut commit_cmd = safe_git_cmd(root);
    commit_cmd
        .env("GIT_AUTHOR_NAME", "Cage Checkpoint")
        .env("GIT_AUTHOR_EMAIL", "checkpoint@cage.local")
        .env("GIT_COMMITTER_NAME", "Cage Checkpoint")
        .env("GIT_COMMITTER_EMAIL", "checkpoint@cage.local")
        .args(["-c", "commit.gpgsign=false", "commit-tree", "--no-gpg-sign"])
        .arg(&tree_sha);
    if has_head {
        commit_cmd.arg("-p").arg("HEAD");
    }
    commit_cmd.arg("-m").arg(&commit_msg);
    let commit_out = commit_cmd.output()?;
    if !commit_out.status.success() {
        return Err(CageError::Command(format!(
            "创建影子快照提交失败：{}",
            String::from_utf8_lossy(&commit_out.stderr).trim()
        )));
    }
    let commit_sha = String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_string();

    let zero_oid = "0".repeat(commit_sha.len().max(40));
    let upd_out = safe_git_cmd(root)
        .args(["update-ref", &ref_name, &commit_sha, &zero_oid])
        .output()?;
    if !upd_out.status.success() {
        return Err(CageError::Command(format!(
            "写入影子快照引用失败：{}",
            String::from_utf8_lossy(&upd_out.stderr).trim()
        )));
    }

    let item = CheckpointItem {
        id: id.clone(),
        ref_name,
        commit_sha,
        tree_sha,
        label: clean_label,
        agent: clean_agent,
        branch,
        head_sha,
        changed_files,
        created_at: now,
    };
    Ok(CheckpointCreateResult {
        created: true,
        deduplicated: false,
        repo_path: root_str,
        message: format!("已创建影子快照 {} · {} 处变更", item.id, item.changed_files),
        checkpoint: item,
    })
}

/// List all hidden Cage shadow checkpoints in `repo_path`, newest first.
pub fn list_checkpoints(repo_path: &str) -> Result<Vec<CheckpointItem>> {
    let root = resolve_git_root(repo_path)?;
    let root_str = root.display().to_string();
    let out = safe_git_cmd(&root)
        .args([
            "for-each-ref",
            "--sort=-creatordate",
            "--format=%(refname)\x1f%(objectname)\x1f%(tree)\x1f%(contents:subject)\x1f%(creatordate:iso-strict)",
            REF_PREFIX,
        ])
        .output()?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\x1f').collect();
        if parts.len() < 5 {
            continue;
        }
        let ref_name = parts[0].trim().to_string();
        let id = ref_name
            .strip_prefix(REF_PREFIX)
            .unwrap_or(&ref_name)
            .to_string();
        let commit_sha = parts[1].trim().to_string();
        let tree_sha = parts[2].trim().to_string();
        let subject = parts[3].trim();
        let fallback_ts = DateTime::parse_from_rfc3339(parts[4].trim())
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());

        if let Ok(meta) = serde_json::from_str::<CheckpointMeta>(subject) {
            if let Some(ref wt) = meta.worktree_root {
                if wt != &root_str {
                    continue;
                }
            }
            items.push(CheckpointItem {
                id: meta.id,
                ref_name,
                commit_sha,
                tree_sha,
                label: meta.label,
                agent: meta.agent,
                branch: meta.branch,
                head_sha: meta.head_sha,
                changed_files: meta.changed_files,
                created_at: meta.created_at,
            });
        } else {
            items.push(CheckpointItem {
                id,
                ref_name,
                commit_sha,
                tree_sha,
                label: subject.to_string(),
                agent: "unknown".into(),
                branch: "HEAD".into(),
                head_sha: String::new(),
                changed_files: 0,
                created_at: fallback_ts,
            });
        }
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    Ok(items)
}

/// Compare a shadow checkpoint against the current working tree (including untracked non-ignored files).
pub fn diff_checkpoint(repo_path: &str, checkpoint_id: &str) -> Result<CheckpointDiffResult> {
    let root = resolve_git_root(repo_path)?;
    diff_checkpoint_in(&root, checkpoint_id)
}

fn changed_files_against_tree(
    root: &Path,
    tree_sha: &str,
) -> Result<(String, Vec<String>, Vec<String>)> {
    let has_head = safe_git_cmd(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let (cur_tree_sha, skipped_oversize) =
        build_working_tree_sha(root, "cage_ckpt_diff", has_head, OversizePolicy::SkipAndTrack)?;

    let name_out = safe_git_cmd(root)
        .args([
            "diff-tree",
            "-r",
            "--raw",
            "--no-renames",
            "-z",
            tree_sha,
            &cur_tree_sha,
        ])
        .output()?;
    if !name_out.status.success() {
        return Err(CageError::Command(format!(
            "比较快照文件差异失败：{}",
            String::from_utf8_lossy(&name_out.stderr).trim()
        )));
    }
    let mut changed_files = parse_diff_tree_raw_non_gitlink_paths(&name_out.stdout);
    if !skipped_oversize.is_empty() {
        let mut seen: HashSet<String> = changed_files.iter().cloned().collect();
        for p in &skipped_oversize {
            if seen.insert(p.clone()) {
                changed_files.push(p.clone());
            }
        }
        changed_files.sort();
    }
    Ok((cur_tree_sha, changed_files, skipped_oversize))
}

fn diff_checkpoint_in(root: &Path, checkpoint_id: &str) -> Result<CheckpointDiffResult> {
    let root_str = root.display().to_string();
    let clean_id = validate_checkpoint_id(checkpoint_id)?;
    let ckpt = list_checkpoints(&root_str)?
        .into_iter()
        .find(|c| c.id == clean_id)
        .ok_or_else(|| CageError::NotFound(format!("未找到影子快照：`{clean_id}`")))?;

    let (cur_tree_sha, changed_files, _) = changed_files_against_tree(root, &ckpt.tree_sha)?;

    let stream_cap = MAX_DIFF_BYTES.saturating_mul(2);
    let mut cmd = safe_git_cmd(root);
    cmd.args([
        "-c",
        "core.quotePath=false",
        "diff-tree",
        "-p",
        "-r",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--no-color",
        "--unified=3",
        &ckpt.tree_sha,
        &cur_tree_sha,
    ]);
    let (patch_bytes, stream_truncated) =
        crate::system::run_cmd_stdout_capped(&mut cmd, stream_cap, "生成快照补丁失败：")?;

    let raw_patch = crate::guard::redact_secrets_in_text(&String::from_utf8_lossy(&patch_bytes));
    let mut additions = 0usize;
    let mut deletions = 0usize;
    for line in raw_patch.lines() {
        if line.starts_with('+') && !line.starts_with("+++") {
            additions += 1;
        } else if line.starts_with('-') && !line.starts_with("---") {
            deletions += 1;
        }
    }

    let truncated = stream_truncated || raw_patch.len() > MAX_DIFF_BYTES;
    let patch = if truncated {
        let mut end = MAX_DIFF_BYTES.min(raw_patch.len());
        while end > 0 && !raw_patch.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}\n... [diff truncated]", &raw_patch[..end])
    } else {
        raw_patch
    };

    Ok(CheckpointDiffResult {
        repo_path: root_str,
        checkpoint_id: ckpt.id,
        label: ckpt.label,
        changed_files,
        additions,
        deletions,
        truncated,
        patch,
    })
}


/// Restore the entire working tree or specific files from a shadow checkpoint.
/// Always creates an automatic `pre-restore` safety checkpoint before modifying files (when `dry_run == false`)
/// and NEVER deletes `.gitignored` files such as `.env`, `node_modules/`, or `target/`.
pub fn restore_checkpoint(
    repo_path: &str,
    checkpoint_id: &str,
    files: &[String],
    dry_run: bool,
) -> Result<CheckpointRestoreResult> {
    let root = resolve_git_root(repo_path)?;
    let root_str = root.display().to_string();
    let clean_id = validate_checkpoint_id(checkpoint_id)?;
    #[cfg(unix)]
    let _repo_lock = if !dry_run {
        Some(acquire_repo_lock(&root)?)
    } else {
        None
    };

    let ckpt = list_checkpoints(&root_str)?
        .into_iter()
        .find(|c| c.id == clean_id)
        .ok_or_else(|| CageError::NotFound(format!("未找到影子快照：`{clean_id}`")))?;

    let tree_files_out = safe_git_cmd(&root)
        .args(["ls-tree", "-r", "-z", &ckpt.tree_sha])
        .output()?;
    if !tree_files_out.status.success() {
        return Err(CageError::Command(format!(
            "读取快照文件清单失败：{}",
            String::from_utf8_lossy(&tree_files_out.stderr).trim()
        )));
    }
    let tree_set = parse_ls_tree_non_gitlink_paths(&tree_files_out.stdout);

    let (_, changed_files, skipped_oversize) = changed_files_against_tree(&root, &ckpt.tree_sha)?;
    let changed_set: HashSet<&str> = changed_files.iter().map(String::as_str).collect();
    let skipped_oversize_set: HashSet<&str> = skipped_oversize.iter().map(String::as_str).collect();
    let mut restored_files = Vec::new();
    let mut removed_files = Vec::new();

    if !files.is_empty() {
        for raw in files {
            // Reject symlink ancestors while allowing leaf symlinks (git restore unlinks leaves safely).
            let probe_clean = validate_relative_file_path(&root, raw, true)?;
            if skipped_oversize_set.contains(probe_clean.as_str()) {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝覆盖或删除超过 25 MiB 且未纳入安全快照的文件：`{probe_clean}`"
                )));
            }
            if tree_set.contains(&probe_clean) {
                if !restored_files.contains(&probe_clean) {
                    restored_files.push(probe_clean);
                }
            } else if changed_set.contains(probe_clean.as_str()) {
                // Only remove files that were genuinely created AFTER this checkpoint (never `.gitignore`d `.env`!)
                if !removed_files.contains(&probe_clean) {
                    removed_files.push(probe_clean);
                }
            } else {
                let is_ignored = safe_git_cmd(&root)
                    .args(["check-ignore", "-q", "--", &probe_clean])
                    .status()
                    .map(|s| s.code() != Some(1))
                    .unwrap_or(true);
                if is_ignored {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝删除被 .gitignore 忽略的本地文件：`{probe_clean}`"
                    )));
                }
            }
        }
    } else {
        for f in &changed_files {
            if skipped_oversize_set.contains(f.as_str()) {
                continue;
            }
            let safe = validate_relative_file_path(&root, f, true)?;
            if tree_set.contains(f) {
                restored_files.push(safe);
            } else {
                removed_files.push(safe);
            }
        }
    }

    if dry_run {
        return Ok(CheckpointRestoreResult {
            ok: true,
            dry_run: true,
            repo_path: root_str,
            checkpoint_id: clean_id,
            safety_checkpoint_id: None,
            message: format!(
                "预览 · 将从快照恢复 {} 个文件 · 移除 {} 个快照后新增文件",
                restored_files.len(),
                removed_files.len()
            ),
            restored_files,
            removed_files,
        });
    }

    let safety_ckpt = create_checkpoint_locked(
        &root,
        Some(&format!("pre-restore:{clean_id}")),
        Some("cage"),
        DedupPolicy::AlwaysCreate,
        OversizePolicy::SkipAndTrack,
    )
    .map_err(|e| CageError::Command(format!("创建回滚前安全快照失败，已中止回滚：{e}")))?;
    let safety_id = Some(safety_ckpt.checkpoint.id);
    let attach_safety_id = |err: CageError| -> CageError {
        let Some(sid) = safety_id.as_deref() else {
            return err;
        };
        match err {
            CageError::Command(m) => {
                CageError::Command(format!("{m}（已保留回滚前安全快照：{sid}）"))
            }
            CageError::SafetyBlocked(m) => {
                CageError::SafetyBlocked(format!("{m}（已保留回滚前安全快照：{sid}）"))
            }
            other => CageError::Command(format!("{other}（已保留回滚前安全快照：{sid}）")),
        }
    };

    // Phase 1: Restore `.gitignore` files first so post-restore `check-ignore` reflects checkpoint ignore rules.
    let (gitignore_restores, remaining_restores): (Vec<String>, Vec<String>) = restored_files
        .iter()
        .cloned()
        .partition(|p| {
            Path::new(p)
                .file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(".gitignore"))
        });

    let path_is_ancestor_of = |ancestor: &str, descendant_parent: &Path| -> bool {
        let a_parts: Vec<String> = Path::new(ancestor)
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let d_parts: Vec<String> = descendant_parent
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if a_parts.is_empty() || a_parts.len() > d_parts.len() {
            return false;
        }
        a_parts.iter().zip(d_parts.iter()).all(|(a, d)| {
            if cfg!(target_os = "macos") {
                a.eq_ignore_ascii_case(d)
            } else {
                a == d
            }
        })
    };

    let mut actually_removed = Vec::new();
    let mut pre_removed_ancestors: HashSet<String> = HashSet::new();
    for rel in &removed_files {
        let is_blocking_ancestor = gitignore_restores.iter().any(|g| {
            Path::new(g)
                .parent()
                .is_some_and(|gp| path_is_ancestor_of(rel, gp))
        });
        if !is_blocking_ancestor {
            continue;
        }
        let safe_rel = validate_relative_file_path(&root, rel, true).map_err(&attach_safety_id)?;
        let full = root.join(&safe_rel);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.file_type().is_symlink() || meta.is_file() {
                match fs::remove_file(&full) {
                    Ok(()) => {
                        prune_empty_parent_dirs(&root, &full);
                        actually_removed.push(safe_rel.clone());
                        pre_removed_ancestors.insert(rel.clone());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(attach_safety_id(CageError::Command(format!(
                            "移除阻挡 .gitignore 恢复的新增文件 `{safe_rel}` 失败：{e}"
                        ))));
                    }
                }
            }
        }
    }

    run_git_restore_worktree(&root, &ckpt.commit_sha, &gitignore_restores)
        .map_err(&attach_safety_id)?;

    // Phase 2: Remove post-checkpoint additions and prune empty dirs BEFORE restoring remaining files.
    // This prevents case-only rename data loss on macOS case-insensitive APFS (e.g. App.tsx -> app.tsx)
    // and resolves file <-> directory replacements cleanly without partial restore failure.
    for rel in &removed_files {
        if pre_removed_ancestors.contains(rel)
            || gitignore_restores
                .iter()
                .any(|g| g.eq_ignore_ascii_case(rel))
        {
            continue;
        }
        let safe_rel = validate_relative_file_path(&root, rel, true).map_err(&attach_safety_id)?;
        let ignored_after_restore = safe_git_cmd(&root)
            .args(["check-ignore", "-q", "--", &safe_rel])
            .status()
            .map(|s| s.code() != Some(1))
            .unwrap_or(true);
        if ignored_after_restore {
            continue;
        }
        let full = root.join(&safe_rel);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.file_type().is_symlink() || meta.is_file() {
                match fs::remove_file(&full) {
                    Ok(()) => {
                        prune_empty_parent_dirs(&root, &full);
                        actually_removed.push(safe_rel);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(attach_safety_id(CageError::Command(format!(
                            "移除快照后新增文件 `{safe_rel}` 失败：{e}"
                        ))));
                    }
                }
            }
        }
    }
    removed_files = actually_removed;

    run_git_restore_worktree(&root, &ckpt.commit_sha, &remaining_restores)
        .map_err(&attach_safety_id)?;

    Ok(CheckpointRestoreResult {
        ok: true,
        dry_run: false,
        repo_path: root_str,
        checkpoint_id: clean_id.clone(),
        safety_checkpoint_id: safety_id.clone(),
        message: format!(
            "已回滚至快照 {clean_id} · 恢复 {} 文件 · 清理 {} 新增文件{}",
            restored_files.len(),
            removed_files.len(),
            safety_id
                .as_deref()
                .map(|s| format!(" · 已保留回滚前快照 {s}"))
                .unwrap_or_default()
        ),
        restored_files,
        removed_files,
    })
}

/// Prune old shadow checkpoints, retaining the newest `keep` entries.
pub fn prune_checkpoints(
    repo_path: &str,
    keep: usize,
    dry_run: bool,
) -> Result<CheckpointPruneResult> {
    let root = resolve_git_root(repo_path)?;
    let root_str = root.display().to_string();
    #[cfg(unix)]
    let _repo_lock = acquire_repo_lock(&root)?;

    let all = list_checkpoints(&root_str)?;
    if all.len() <= keep {
        return Ok(CheckpointPruneResult {
            ok: true,
            dry_run,
            repo_path: root_str,
            kept_count: all.len(),
            removed_ids: Vec::new(),
            message: format!("当前共有 {} 个快照，未超过保留上限 {keep}", all.len()),
        });
    }
    let to_remove = &all[keep..];
    let mut removed_ids: Vec<String> = Vec::new();
    if dry_run {
        removed_ids = to_remove.iter().map(|c| c.id.clone()).collect();
    } else {
        for c in to_remove {
            let out = safe_git_cmd(&root)
                .args(["update-ref", "-d", &c.ref_name])
                .output()?;
            if !out.status.success() {
                return Err(CageError::Command(format!(
                    "删除旧快照引用 `{}` 失败：{}",
                    c.id,
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            removed_ids.push(c.id.clone());
        }
    }
    Ok(CheckpointPruneResult {
        ok: true,
        dry_run,
        repo_path: root_str,
        kept_count: keep,
        message: if dry_run {
            format!("[预览] 将清理 {} 个旧快照，保留最新 {keep} 个", removed_ids.len())
        } else {
            format!("已清理 {} 个旧快照，保留最新 {keep} 个", removed_ids.len())
        },
        removed_ids,
    })
}

/// Fast fail-open auto-checkpoint with per-repo cooldown & selective pruning of ONLY `auto:*`
/// checkpoints (never touches manual, `pre-restore:*`, or `pre-discard:*` checkpoints).
pub fn maybe_auto_checkpoint(
    repo_path: &str,
    trigger_tag: &str,
    agent: &str,
    keep_auto: usize,
    cooldown_secs: u64,
) -> Option<CheckpointCreateResult> {
    let root = resolve_git_root(repo_path).ok()?;
    let root_str = root.display().to_string();
    if count_dirty_files(&root) == 0 {
        return None;
    }
    if cooldown_secs > 0 {
        if let Ok(existing) = list_checkpoints(&root_str) {
            if let Some(last_auto) = existing.iter().find(|c| c.label.starts_with("auto:")) {
                let elapsed = (Utc::now() - last_auto.created_at).num_seconds();
                if elapsed >= 0 && (elapsed as u64) < cooldown_secs {
                    return None;
                }
            }
        }
    }
    let label = format!("auto:{}", trigger_tag.trim());
    let created = create_checkpoint(&root_str, Some(&label), Some(agent), true).ok()?;
    if created.created {
        let cap = keep_auto.clamp(5, 200);
        #[cfg(unix)]
        let _repo_lock = acquire_repo_lock(&root).ok()?;
        if let Ok(all) = list_checkpoints(&root_str) {
            let auto_only: Vec<&CheckpointItem> = all
                .iter()
                .filter(|c| c.label.starts_with("auto:"))
                .collect();
            if auto_only.len() > cap {
                for old in &auto_only[cap..] {
                    let _ = safe_git_cmd(&root)
                        .args(["update-ref", "-d", &old.ref_name])
                        .output();
                }
            }
        }
    }
    Some(created)
}

