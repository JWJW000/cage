use super::*;
use super::diff::{current_worktree_branch, ensure_valid_git_worktree, sanitize_diff_text};

pub fn commit_worktree(
    worktree_path: &str,
    message: &str,
    stage_all: bool,
    bypass_gate: bool,
) -> Result<WorktreeCommitResult> {
    let wt_canon = ensure_valid_git_worktree(worktree_path)?;
    let wt_str = wt_canon.display().to_string();
    let branch = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&current_worktree_branch(
        &wt_canon,
    )));

    let msg = message.trim();
    if msg.is_empty() || msg.contains('\0') {
        return Err(CageError::SafetyBlocked(
            "提交说明不能为空或包含空字符".into(),
        ));
    }

    if stage_all {
        let add_out = git_safe_worktree_cmd(&wt_canon)?.args(["add", "-A"]).output()?;
        if !add_out.status.success() {
            return Err(CageError::Command(format!(
                "暂存工作区变更失败：{}",
                String::from_utf8_lossy(&add_out.stderr).trim()
            )));
        }
    }

    let gate_report = if !bypass_gate {
        let report = crate::git_gate::run_pre_commit_gate(&wt_str, false)?;
        if !report.passed {
            if stage_all {
                // Restore index cleanly so blocked commits don't leave everything staged behind
                // (including unborn-HEAD repos where `git reset` fails without HEAD).
                let has_head = git_safe_cmd(&wt_canon)
                    .args(["rev-parse", "--verify", "HEAD"])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if has_head {
                    let _ = git_safe_cmd(&wt_canon).args(["reset", "--quiet"]).output();
                } else {
                    let _ = git_safe_cmd(&wt_canon)
                        .args(["rm", "-r", "--cached", "--quiet", "--", "."])
                        .output();
                }
            }
            let reason = if report.blocked_reasons.is_empty() {
                "预检未通过，已拦截提交".into()
            } else {
                report.blocked_reasons.join("；")
            };
            return Ok(WorktreeCommitResult {
                ok: false,
                worktree_path: wt_str,
                branch,
                commit_sha: None,
                gate_report: report,
                message: reason,
            });
        }
        report
    } else {
        let secrets = crate::git_gate::scan_git_diff_secrets(&wt_str, true, None).unwrap_or(
            crate::git_gate::StagedSecretsReport {
                repo_path: wt_str.clone(),
                mode: "staged".into(),
                scanned_files: 0,
                skipped_ignored_files: 0,
                findings: vec![],
            },
        );
        crate::git_gate::PreCommitGateReport {
            repo_path: wt_str.clone(),
            passed: true,
            blocked_reasons: vec![],
            warnings: vec!["已显式跳过预检拦截 (--bypass-gate)".into()],
            secret_findings: secrets.findings,
            critical_trust_findings: vec![],
            broken_memory_refs: vec![],
            latency_ms: 0,
        }
    };

    let has_staged = git_safe_cmd(&wt_canon)
        .args(["diff", "--cached", "--quiet"])
        .status()
        .map(|s| !s.success())
        .unwrap_or(true);
    if !has_staged {
        return Ok(WorktreeCommitResult {
            ok: false,
            worktree_path: wt_str,
            branch,
            commit_sha: None,
            gate_report,
            message: "暂存区没有可提交的变更".into(),
        });
    }

    let commit_out = Command::new("git")
        .current_dir(&wt_canon)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .args(["-c", "core.fsmonitor=false", "commit", "-m", msg])
        .output()?;
    if !commit_out.status.success() {
        return Err(CageError::Command(format!(
            "Git 提交失败：{}",
            String::from_utf8_lossy(&commit_out.stderr).trim()
        )));
    }

    let sha_out = git_safe_cmd(&wt_canon)
        .args(["rev-parse", "--short", "HEAD"])
        .output()?;
    let commit_sha = if sha_out.status.success() {
        let s = String::from_utf8_lossy(&sha_out.stdout).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    };

    Ok(WorktreeCommitResult {
        ok: true,
        worktree_path: wt_str,
        branch: branch.clone(),
        commit_sha: commit_sha.clone(),
        gate_report,
        message: format!(
            "已提交到 `{branch}`{}",
            commit_sha
                .as_ref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default()
        ),
    })
}

pub(super) fn path_enters_git_metadata(wt_canon: &Path, resolved: &Path) -> bool {
    let Ok(rel) = resolved.strip_prefix(wt_canon) else {
        return false;
    };
    rel.components().any(|c| {
        matches!(
            c,
            Component::Normal(seg) if seg.to_string_lossy().eq_ignore_ascii_case(".git")
        )
    })
}

pub(super) fn validate_worktree_relative_path(wt_canon: &Path, raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.starts_with(':')
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(CageError::SafetyBlocked(
            "文件路径不能为空、不能以 Git 路径魔数 `:` 开头或包含非法控制字符".into(),
        ));
    }
    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝使用绝对路径：`{trimmed}`"
        )));
    }
    let mut comps: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝路径越界跳转：`{trimmed}`"
                )));
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy().into_owned();
                if s.eq_ignore_ascii_case(".git") {
                    return Err(CageError::SafetyBlocked(format!(
                        "禁止丢弃或修改 `.git` 元数据目录：`{trimmed}`"
                    )));
                }
                comps.push(s);
            }
            Component::CurDir => {}
        }
    }
    if comps.is_empty() {
        return Err(CageError::SafetyBlocked("无效的目标路径".into()));
    }
    let normalized = comps.join("/");

    let mut cur = wt_canon.to_path_buf();
    for (idx, seg) in comps.iter().enumerate() {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                if idx + 1 < comps.len() {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝穿过符号链接父目录操作文件：`{normalized}`"
                    )));
                }
                let resolved = fs::canonicalize(&cur).map_err(|_| {
                    CageError::SafetyBlocked(format!(
                        "拒绝通过悬空符号链接丢弃文件：`{normalized}`"
                    ))
                })?;
                if !resolved.starts_with(wt_canon) {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝通过越界符号链接操作：`{normalized}`"
                    )));
                }
            }
        }
    }

    let full = wt_canon.join(&normalized);
    if let Some(parent) = full.parent() {
        if parent.exists() {
            let parent_canon = fs::canonicalize(parent)?;
            if !parent_canon.starts_with(wt_canon) {
                return Err(CageError::SafetyBlocked(format!(
                    "目标父目录越界：`{normalized}`"
                )));
            }
            if path_enters_git_metadata(wt_canon, &parent_canon) {
                return Err(CageError::SafetyBlocked(format!(
                    "禁止通过符号链接操作 `.git` 元数据目录：`{normalized}`"
                )));
            }
        }
    }

    Ok(normalized)
}

fn path_traverses_nested_git_repo(wt_canon: &Path, rel: &str) -> bool {
    let mut cur = wt_canon.to_path_buf();
    let comps: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    for seg in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(seg);
        if fs::symlink_metadata(cur.join(".git")).is_ok() {
            return true;
        }
    }
    false
}

pub fn discard_worktree_changes(
    worktree_path: &str,
    files: &[String],
    dry_run: bool,
) -> Result<WorktreeDiscardResult> {
    let wt_canon = ensure_valid_git_worktree(worktree_path)?;
    let wt_str = wt_canon.display().to_string();

    let raw_targets = if files.is_empty() {
        collect_discard_targets(&wt_canon)
    } else {
        files.to_vec()
    };

    let mut validated: Vec<String> = Vec::new();
    for f in &raw_targets {
        let clean = validate_worktree_relative_path(&wt_canon, f)?;
        if clean == ".worktrees"
            || clean.starts_with(".worktrees/")
            || path_traverses_nested_git_repo(&wt_canon, &clean)
        {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝丢弃 `.worktrees` 或嵌套 Git 仓库内的路径：`{clean}`"
            )));
        }
        if !validated.contains(&clean) {
            validated.push(clean);
        }
    }

    if validated.is_empty() {
        return Ok(WorktreeDiscardResult {
            ok: true,
            worktree_path: wt_str,
            dry_run,
            discarded_files: vec![],
            safety_checkpoint_id: None,
            message: "当前工作区没有需要丢弃的变更".into(),
        });
    }

    if dry_run {
        return Ok(WorktreeDiscardResult {
            ok: true,
            worktree_path: wt_str,
            dry_run: true,
            discarded_files: validated.clone(),
            safety_checkpoint_id: None,
            message: format!("[预览] 将丢弃 {} 个文件的变更", validated.len()),
        });
    }

    let safety_checkpoint_id = Some(
        crate::checkpoint::create_safety_checkpoint_skip_oversize(
            &wt_str,
            Some("pre-discard"),
            Some("cage"),
        )
        .map_err(|e| CageError::Command(format!("创建丢弃前安全快照失败，已中止丢弃：{e}")))?
        .checkpoint
        .id,
    );

    let has_head = git_safe_cmd(&wt_canon)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let mut actually_discarded: Vec<String> = Vec::new();
    for rel in &validated {
        let in_head = has_head
            && git_safe_cmd(&wt_canon)
                .args(["cat-file", "-e", &format!("HEAD:{rel}")])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);

        if in_head {
            let st = git_safe_worktree_cmd(&wt_canon)?
                .args(["restore", "--source=HEAD", "--staged", "--worktree", "--", rel])
                .status()?;
            if !st.success() {
                let _ = git_safe_cmd(&wt_canon)
                    .args(["reset", "-q", "HEAD", "--", rel])
                    .status();
                let out = git_safe_worktree_cmd(&wt_canon)?
                    .args(["checkout", "HEAD", "--", rel])
                    .output()?;
                if !out.status.success() {
                    return Err(CageError::Command(format!(
                        "恢复文件 `{rel}` 失败：{}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
            }
            actually_discarded.push(rel.clone());
        } else {
            let in_index = git_safe_cmd(&wt_canon)
                .args(["ls-files", "--error-unmatch", "--", rel])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if in_index {
                if has_head {
                    let _ = git_safe_cmd(&wt_canon)
                        .args(["reset", "-q", "HEAD", "--", rel])
                        .output();
                } else {
                    let _ = git_safe_cmd(&wt_canon)
                        .args(["rm", "-f", "--cached", "--", rel])
                        .output();
                }
            }
            let is_ignored = git_safe_cmd(&wt_canon)
                .env_remove("GIT_LITERAL_PATHSPECS")
                .args(["check-ignore", "-q", "--", rel])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if is_ignored {
                if in_index {
                    actually_discarded.push(rel.clone());
                    continue;
                }
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝永久删除被 .gitignore 忽略的本地文件：`{rel}`"
                )));
            }
            if files.is_empty() && crate::git_gate::is_forbidden_credential_file(rel).is_some() {
                if in_index {
                    actually_discarded.push(rel.clone());
                }
                continue;
            }
            let full = wt_canon.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.file_type().is_symlink() {
                    fs::remove_file(&full)?;
                } else if meta.is_dir() {
                    if rel == ".worktrees"
                        || rel.starts_with(".worktrees/")
                        || contains_nested_git_metadata(&full)
                    {
                        return Err(CageError::SafetyBlocked(format!(
                            "拒绝整目录丢弃含嵌套 Git 仓库或工作区的目录：`{rel}`"
                        )));
                    }
                    let clean_out = git_safe_cmd(&wt_canon)
                        .args(["clean", "-fd", "--", rel])
                        .output()?;
                    if !clean_out.status.success() {
                        return Err(CageError::Command(format!(
                            "清理未跟踪目录 `{rel}` 失败：{}",
                            String::from_utf8_lossy(&clean_out.stderr).trim()
                        )));
                    }
                } else {
                    fs::remove_file(&full)?;
                }
            }
            actually_discarded.push(rel.clone());
        }
    }

    Ok(WorktreeDiscardResult {
        ok: true,
        worktree_path: wt_str,
        dry_run: false,
        message: format!(
            "已丢弃 {} 个文件的变更{}",
            actually_discarded.len(),
            safety_checkpoint_id
                .as_deref()
                .map(|id| format!(" · 已保留安全快照 {id}"))
                .unwrap_or_default()
        ),
        discarded_files: actually_discarded,
        safety_checkpoint_id,
    })
}

