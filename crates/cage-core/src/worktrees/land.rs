use super::diff::{current_worktree_branch, ensure_valid_git_worktree, sanitize_diff_text, validate_git_ref};
use super::ops::commit_worktree;
use super::*;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WorktreeLandOptions {
    pub worktree_path: String,
    pub target_branch: Option<String>,
    /// "squash" | "merge" | "ff-only"
    pub strategy: String,
    pub commit_message: Option<String>,
    pub auto_commit_dirty: bool,
    pub cleanup_worktree: bool,
    pub delete_branch: bool,
    pub bypass_gate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeCommitSummary {
    pub short_sha: String,
    pub subject: String,
    pub relative_time: String,
    pub author: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeLandPreview {
    pub worktree_path: String,
    pub main_worktree_path: String,
    pub source_branch: String,
    pub target_branch: String,
    pub strategy: String,
    pub commits_ahead: usize,
    pub commits_behind: usize,
    pub dirty_count: usize,
    pub target_worktree_clean: bool,
    pub has_conflicts: bool,
    pub conflicting_files: Vec<String>,
    pub secret_findings: Vec<crate::git_gate::StagedSecretFinding>,
    #[serde(default)]
    pub commits: Vec<WorktreeCommitSummary>,
    pub can_land: bool,
    pub block_reasons: Vec<String>,
    pub suggested_commit_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeSyncResult {
    pub ok: bool,
    pub worktree_path: String,
    pub branch: String,
    pub base_branch: String,
    pub mode: String,
    pub synced_commits: usize,
    pub pre_sync_checkpoint_id: Option<String>,
    pub conflicting_files: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeLandResult {
    pub ok: bool,
    pub worktree_path: String,
    pub main_worktree_path: String,
    pub source_branch: String,
    pub target_branch: String,
    pub strategy: String,
    pub landed_commit_sha: Option<String>,
    pub pre_land_checkpoint_id: Option<String>,
    pub cleaned_up: bool,
    pub branch_deleted: bool,
    pub conflicting_files: Vec<String>,
    pub secret_findings: Vec<crate::git_gate::StagedSecretFinding>,
    pub message: String,
}

fn normalize_land_strategy(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "squash" => Ok("squash"),
        "merge" => Ok("merge"),
        "ff-only" | "ff" => Ok("ff-only"),
        other => Err(CageError::SafetyBlocked(format!(
            "不支持的合入策略 `{other}`（可选：squash | merge | ff-only）"
        ))),
    }
}

fn resolve_land_context(
    worktree_path: &str,
    target_branch_opt: Option<&str>,
) -> Result<(PathBuf, PathBuf, PathBuf, String, String)> {
    let wt_canon = ensure_valid_git_worktree(worktree_path)?;
    let common_dir = git_common_dir(&wt_canon).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "无法验证 Git 公共元数据目录：{}",
            wt_canon.display()
        ))
    })?;
    let porcelain = list_porcelain_worktrees(&wt_canon);
    let main_wt = porcelain
        .first()
        .ok_or_else(|| CageError::NotFound("未找到 Git 主工作区".into()))?;
    let main_canon = canonical_path_buf(&main_wt.path);
    if wt_canon == main_canon {
        return Err(CageError::SafetyBlocked(
            "主工作区无需向自身合入，请选择派生的并行工作区".into(),
        ));
    }

    let source_branch = current_worktree_branch(&wt_canon);
    if source_branch.is_empty() || source_branch == "HEAD" || source_branch == "detached" {
        return Err(CageError::SafetyBlocked(
            "当前工作区处于 detached HEAD 状态，请先切换到具名分支后再合入".into(),
        ));
    }

    let target_branch = match target_branch_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => validate_git_ref(explicit)?,
        None => detect_default_branch_fast(&common_dir, &main_canon)
            .unwrap_or_else(|| current_worktree_branch(&main_canon)),
    };

    if source_branch == target_branch {
        return Err(CageError::SafetyBlocked(format!(
            "源分支与目标分支相同（`{source_branch}`）"
        )));
    }

    let target_exists = git_safe_cmd(&main_canon)
        .args([
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("refs/heads/{target_branch}"),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !target_exists {
        return Err(CageError::NotFound(format!(
            "未找到目标分支 `{target_branch}`"
        )));
    }

    Ok((wt_canon, main_canon, common_dir, source_branch, target_branch))
}

pub(super) fn count_ahead_behind(dir: &Path, base_ref: &str, head_ref: &str) -> (usize, usize) {
    let range = format!("{base_ref}...{head_ref}");
    let out = git_safe_cmd(dir)
        .args(["rev-list", "--left-right", "--count", &range])
        .output();
    let Ok(o) = out else {
        return (0, 0);
    };
    if !o.status.success() {
        return (0, 0);
    }
    let text = String::from_utf8_lossy(&o.stdout);
    let mut parts = text.split_whitespace();
    let behind = parts
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let ahead = parts
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    (ahead, behind)
}

fn check_merge_conflicts_dry_run(
    main_canon: &Path,
    target_branch: &str,
    source_branch: &str,
) -> (bool, Vec<String>) {
    let out = git_safe_cmd(main_canon)
        .args([
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            target_branch,
            source_branch,
        ])
        .output();
    let Ok(o) = out else {
        return (false, Vec::new());
    };
    if o.status.success() {
        return (false, Vec::new());
    }
    let stderr = String::from_utf8_lossy(&o.stderr);
    // Older git (<2.38) lacks `--write-tree`; fail open only for flag unsupported, not conflict exit 1.
    if o.status.code() != Some(1)
        && (stderr.contains("unknown option") || stderr.contains("usage:"))
    {
        return (false, Vec::new());
    }
    let stdout = String::from_utf8_lossy(&o.stdout);
    let mut files: Vec<String> = Vec::new();
    for line in stdout.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let clean = crate::guard::redact_secrets_in_text(&sanitize_diff_text(trimmed));
        if !files.contains(&clean) {
            files.push(clean);
        }
    }
    (true, files)
}

fn collect_branch_commits(
    wt_canon: &Path,
    target_branch: &str,
    limit: usize,
) -> Vec<WorktreeCommitSummary> {
    let lim_str = limit.clamp(1, 50).to_string();
    let out = git_safe_cmd(wt_canon)
        .args([
            "log",
            "--format=%h%x1f%s%x1f%cr%x1f%an",
            "-n",
            &lim_str,
            &format!("{target_branch}..HEAD"),
        ])
        .output();
    let Ok(o) = out else {
        return Vec::new();
    };
    if !o.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&o.stdout);
    let mut commits = Vec::new();
    for line in text.lines() {
        let mut parts = line.split('\x1f');
        let Some(sha) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let subject = parts
            .next()
            .map(|s| crate::guard::redact_secrets_in_text(&sanitize_diff_text(s.trim())))
            .unwrap_or_default();
        let relative_time = parts.next().map(str::trim).unwrap_or("").to_string();
        let author = parts
            .next()
            .map(|s| sanitize_diff_text(s.trim()))
            .unwrap_or_default();
        commits.push(WorktreeCommitSummary {
            short_sha: sha.to_string(),
            subject,
            relative_time,
            author,
        });
    }
    commits
}

fn suggest_land_commit_message(wt_canon: &Path, source_branch: &str, target_branch: &str) -> String {
    let log_out = git_safe_cmd(wt_canon)
        .args([
            "log",
            "--format=%s",
            "-n",
            "1",
            &format!("{target_branch}..HEAD"),
        ])
        .output();
    if let Ok(o) = log_out {
        if o.status.success() {
            let subj = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !subj.is_empty() {
                return crate::guard::redact_secrets_in_text(&sanitize_diff_text(&subj));
            }
        }
    }
    let clean_branch = source_branch
        .trim_start_matches("agent/")
        .trim_start_matches("feat/")
        .trim_start_matches("fix/")
        .replace(['-', '_'], " ");
    format!("feat: {clean_branch}")
}

pub fn preview_land_worktree(
    worktree_path: &str,
    target_branch: Option<&str>,
    strategy: &str,
) -> Result<WorktreeLandPreview> {
    let strat = normalize_land_strategy(strategy)?;
    let (wt_canon, main_canon, _, source_branch, target_branch) =
        resolve_land_context(worktree_path, target_branch)?;

    let (commits_ahead, commits_behind) =
        count_ahead_behind(&wt_canon, &target_branch, "HEAD");
    let dirty_files = collect_dirty_files(&wt_canon);
    let dirty_count = dirty_files.len();
    let main_dirty = collect_dirty_files(&main_canon);
    let target_worktree_clean = main_dirty.is_empty();

    let (has_conflicts, conflicting_files) = if commits_ahead > 0 {
        check_merge_conflicts_dry_run(&main_canon, &target_branch, &source_branch)
    } else {
        (false, Vec::new())
    };

    let wt_str = wt_canon.display().to_string();
    let mut secret_findings = Vec::new();
    if commits_ahead > 0 {
        if let Ok(rep) = crate::git_gate::scan_git_diff_secrets(&wt_str, false, Some(&target_branch))
        {
            secret_findings.extend(rep.findings);
        }
    }
    if dirty_count > 0 {
        if let Ok(diff_rep) = super::diff::inspect_worktree_diff(&wt_str, None, true) {
            for f in diff_rep.secret_scan.findings {
                if !secret_findings
                    .iter()
                    .any(|e| e.file == f.file && e.line == f.line && e.rule_id == f.rule_id)
                {
                    secret_findings.push(f);
                }
            }
        }
    }

    let main_branch = current_worktree_branch(&main_canon);
    let mut block_reasons: Vec<String> = Vec::new();
    if commits_ahead == 0 && dirty_count == 0 {
        block_reasons.push(format!("`{source_branch}` 相对 `{target_branch}` 没有新改动"));
    }
    if !target_worktree_clean {
        block_reasons.push(format!(
            "主工作区 `{target_branch}` 有 {} 项未提交改动，请先提交或暂存",
            main_dirty.len()
        ));
    }
    if main_branch != target_branch {
        block_reasons.push(format!(
            "主工作区当前在 `{main_branch}` 而非目标分支 `{target_branch}`"
        ));
    }
    if strat == "ff-only" && commits_behind > 0 {
        block_reasons.push(format!(
            "`{source_branch}` 落后 `{target_branch}` {commits_behind} 个提交，无法 fast-forward"
        ));
    }
    if has_conflicts {
        block_reasons.push(format!(
            "合入 `{target_branch}` 将在 {} 个文件产生冲突",
            conflicting_files.len().max(1)
        ));
    }
    if !secret_findings.is_empty() {
        block_reasons.push(format!(
            "检测到 {} 项敏感密钥或禁止提交文件",
            secret_findings.len()
        ));
    }

    let suggested_commit_message =
        suggest_land_commit_message(&wt_canon, &source_branch, &target_branch);
    let commits = if commits_ahead > 0 {
        collect_branch_commits(&wt_canon, &target_branch, 25)
    } else {
        Vec::new()
    };

    Ok(WorktreeLandPreview {
        worktree_path: wt_str,
        main_worktree_path: main_canon.display().to_string(),
        source_branch,
        target_branch,
        strategy: strat.to_string(),
        commits_ahead,
        commits_behind,
        dirty_count,
        target_worktree_clean,
        has_conflicts,
        conflicting_files,
        secret_findings,
        commits,
        can_land: block_reasons.is_empty(),
        block_reasons,
        suggested_commit_message,
    })
}

pub fn land_worktree(opts: &WorktreeLandOptions) -> Result<WorktreeLandResult> {
    let strat = normalize_land_strategy(&opts.strategy)?;
    let (wt_canon, main_canon, _, source_branch, target_branch) =
        resolve_land_context(&opts.worktree_path, opts.target_branch.as_deref())?;
    let wt_str = wt_canon.display().to_string();
    let main_str = main_canon.display().to_string();

    let commit_msg = opts
        .commit_message
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| suggest_land_commit_message(&wt_canon, &source_branch, &target_branch));
    if commit_msg.contains('\0') {
        return Err(CageError::SafetyBlocked("提交说明不能包含空字符".into()));
    }

    // Step 1: Auto-commit dirty changes inside the linked worktree if requested.
    let dirty = collect_dirty_files(&wt_canon);
    if !dirty.is_empty() {
        if !opts.auto_commit_dirty {
            return Err(CageError::SafetyBlocked(format!(
                "工作区 `{source_branch}` 还有 {} 项未提交改动，请先提交或勾选自动提交",
                dirty.len()
            )));
        }
        let commit_res = commit_worktree(&wt_str, &commit_msg, true, opts.bypass_gate)?;
        if !commit_res.ok {
            return Ok(WorktreeLandResult {
                ok: false,
                worktree_path: wt_str,
                main_worktree_path: main_str,
                source_branch,
                target_branch,
                strategy: strat.to_string(),
                landed_commit_sha: None,
                pre_land_checkpoint_id: None,
                cleaned_up: false,
                branch_deleted: false,
                conflicting_files: Vec::new(),
                secret_findings: commit_res.gate_report.secret_findings,
                message: format!("提交工作区改动被拦截：{}", commit_res.message),
            });
        }
    }

    // Step 2: Re-verify commits ahead, main worktree state, conflicts, and secrets.
    let (commits_ahead, commits_behind) = count_ahead_behind(&wt_canon, &target_branch, "HEAD");
    if commits_ahead == 0 {
        return Err(CageError::Command(format!(
            "`{source_branch}` 相对 `{target_branch}` 没有需要合入的提交"
        )));
    }
    let main_branch = current_worktree_branch(&main_canon);
    if main_branch != target_branch {
        return Err(CageError::SafetyBlocked(format!(
            "主工作区当前在 `{main_branch}` 而非目标分支 `{target_branch}`，已中止合入"
        )));
    }
    let main_dirty = collect_dirty_files(&main_canon);
    if !main_dirty.is_empty() {
        return Err(CageError::SafetyBlocked(format!(
            "主工作区 `{target_branch}` 有 {} 项未提交改动，拒绝覆盖",
            main_dirty.len()
        )));
    }
    if strat == "ff-only" && commits_behind > 0 {
        return Err(CageError::SafetyBlocked(format!(
            "`{source_branch}` 落后 `{target_branch}` {commits_behind} 个提交，无法使用 ff-only 合入"
        )));
    }

    if !opts.bypass_gate {
        let sec_rep = crate::git_gate::scan_git_diff_secrets(&wt_str, false, Some(&target_branch))?;
        if !sec_rep.findings.is_empty() {
            return Ok(WorktreeLandResult {
                ok: false,
                worktree_path: wt_str,
                main_worktree_path: main_str,
                source_branch,
                target_branch,
                strategy: strat.to_string(),
                landed_commit_sha: None,
                pre_land_checkpoint_id: None,
                cleaned_up: false,
                branch_deleted: false,
                conflicting_files: Vec::new(),
                secret_findings: sec_rep.findings,
                message: "合入前密钥门禁检测到敏感凭据，已拦截合入".into(),
            });
        }
    }

    let (has_conflicts, conflicting_files) =
        check_merge_conflicts_dry_run(&main_canon, &target_branch, &source_branch);
    if has_conflicts {
        return Ok(WorktreeLandResult {
            ok: false,
            worktree_path: wt_str,
            main_worktree_path: main_str,
            source_branch,
            target_branch: target_branch.clone(),
            strategy: strat.to_string(),
            landed_commit_sha: None,
            pre_land_checkpoint_id: None,
            cleaned_up: false,
            branch_deleted: false,
            conflicting_files,
            secret_findings: Vec::new(),
            message: format!("合入 `{target_branch}` 存在冲突，已取消以保持主分支干净"),
        });
    }

    // Step 3: Capture an automatic pre-land shadow checkpoint on main worktree.
    let pre_land_checkpoint_id = crate::checkpoint::create_checkpoint(
        &main_str,
        Some(&format!("pre-land:{source_branch}")),
        Some("auto"),
        false,
    )
    .ok()
    .map(|r| r.checkpoint.id);

    // Step 4: Execute merge/squash/ff-only on main worktree.
    let merge_res: Result<()> = match strat {
        "squash" => {
            let out = git_safe_worktree_cmd(&main_canon)?
                .args(["merge", "--squash", "--", &source_branch])
                .output()?;
            if !out.status.success() {
                let _ = git_safe_cmd(&main_canon).args(["reset", "--merge"]).output();
                return Err(CageError::Command(format!(
                    "Squash 合并失败：{}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            let mut c_cmd = crate::system::safe_git_cmd_preserving_hooks_path(&main_canon);
            c_cmd.env_remove("GIT_INDEX_FILE");
            if opts.bypass_gate {
                c_cmd.env("CAGE_SKIP_HOOK", "1");
            }
            let c_out = c_cmd.args(["commit", "-m", &commit_msg]).output()?;
            if !c_out.status.success() {
                let _ = git_safe_cmd(&main_canon).args(["reset", "--merge"]).output();
                return Err(CageError::Command(format!(
                    "Squash 提交失败：{}",
                    String::from_utf8_lossy(&c_out.stderr).trim()
                )));
            }
            Ok(())
        }
        "merge" => {
            let mut m_cmd = crate::system::safe_git_cmd_preserving_hooks_path(&main_canon);
            m_cmd.env_remove("GIT_INDEX_FILE");
            if opts.bypass_gate {
                m_cmd.env("CAGE_SKIP_HOOK", "1");
            }
            let out = m_cmd
                .args(["merge", "--no-ff", "-m", &commit_msg, "--", &source_branch])
                .output()?;
            if !out.status.success() {
                let _ = git_safe_cmd(&main_canon).args(["merge", "--abort"]).output();
                return Err(CageError::Command(format!(
                    "Merge 合入失败：{}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            Ok(())
        }
        "ff-only" => {
            let out = git_safe_worktree_cmd(&main_canon)?
                .args(["merge", "--ff-only", "--", &source_branch])
                .output()?;
            if !out.status.success() {
                return Err(CageError::Command(format!(
                    "Fast-forward 合入失败：{}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            Ok(())
        }
        _ => unreachable!(),
    };
    merge_res?;

    let landed_commit_sha = git_safe_cmd(&main_canon)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    // Step 5: Optional post-land worktree cleanup + branch deletion.
    let mut cleaned_up = false;
    let mut branch_deleted = false;
    if opts.cleanup_worktree {
        let rm_out = git_safe_cmd(&main_canon)
            .args(["worktree", "remove", "--", &wt_str])
            .output();
        if rm_out.is_ok_and(|o| o.status.success()) {
            let _ = git_safe_cmd(&main_canon).args(["worktree", "prune"]).output();
            cleaned_up = true;
            if opts.delete_branch {
                let del_flag = if strat == "squash" { "-D" } else { "-d" };
                let del_out = git_safe_cmd(&main_canon)
                    .args(["branch", del_flag, "--", &source_branch])
                    .output();
                if del_out.is_ok_and(|o| o.status.success()) {
                    branch_deleted = true;
                }
            }
        }
    }

    let sha_suffix = landed_commit_sha
        .as_ref()
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();
    let cleanup_suffix = if cleaned_up && branch_deleted {
        " · 已清理工作区和分支"
    } else if cleaned_up {
        " · 已清理工作区"
    } else {
        ""
    };

    Ok(WorktreeLandResult {
        ok: true,
        worktree_path: wt_str,
        main_worktree_path: main_str,
        source_branch: source_branch.clone(),
        target_branch: target_branch.clone(),
        strategy: strat.to_string(),
        landed_commit_sha,
        pre_land_checkpoint_id,
        cleaned_up,
        branch_deleted,
        conflicting_files: Vec::new(),
        secret_findings: Vec::new(),
        message: format!(
            "已通过 {strat} 将 `{source_branch}` 合入 `{target_branch}`{sha_suffix}{cleanup_suffix}"
        ),
    })
}

/// Safely sync a linked worktree branch with latest commits from its base branch (`merge` or `rebase`),
/// running non-destructive `git merge-tree` conflict preflight and capturing an automatic shadow checkpoint first.
pub fn sync_worktree_from_base(
    worktree_path: &str,
    base_branch_opt: Option<&str>,
    mode_raw: &str,
) -> Result<WorktreeSyncResult> {
    let mode = match mode_raw.trim().to_ascii_lowercase().as_str() {
        "" | "merge" => "merge",
        "rebase" => "rebase",
        other => {
            return Err(CageError::SafetyBlocked(format!(
                "不支持的同步方式 `{other}`（可选：merge | rebase）"
            )));
        }
    };

    let (wt_canon, main_canon, _, source_branch, base_branch) =
        resolve_land_context(worktree_path, base_branch_opt)?;
    let wt_str = wt_canon.display().to_string();

    let dirty = collect_dirty_files(&wt_canon);
    if !dirty.is_empty() {
        return Err(CageError::SafetyBlocked(format!(
            "工作区 `{source_branch}` 存在 {} 项未提交改动，请先提交或创建快照后再同步",
            dirty.len()
        )));
    }

    let (_ahead, behind) = count_ahead_behind(&wt_canon, &base_branch, "HEAD");
    if behind == 0 {
        return Ok(WorktreeSyncResult {
            ok: true,
            worktree_path: wt_str,
            branch: source_branch,
            base_branch: base_branch.clone(),
            mode: mode.to_string(),
            synced_commits: 0,
            pre_sync_checkpoint_id: None,
            conflicting_files: Vec::new(),
            message: format!("已是最新，无需从 `{base_branch}` 同步"),
        });
    }

    let (has_conflicts, conflicting_files) =
        check_merge_conflicts_dry_run(&main_canon, &source_branch, &base_branch);
    if has_conflicts {
        return Ok(WorktreeSyncResult {
            ok: false,
            worktree_path: wt_str,
            branch: source_branch,
            base_branch: base_branch.clone(),
            mode: mode.to_string(),
            synced_commits: 0,
            pre_sync_checkpoint_id: None,
            conflicting_files,
            message: format!("从 `{base_branch}` 同步存在文件冲突，已取消以保持工作区干净"),
        });
    }

    let pre_sync_checkpoint_id = crate::checkpoint::create_checkpoint(
        &wt_str,
        Some(&format!("pre-sync:{base_branch}")),
        Some("auto"),
        false,
    )
    .ok()
    .map(|r| r.checkpoint.id);

    if mode == "rebase" {
        let mut cmd = git_safe_worktree_cmd(&wt_canon)?;
        cmd.env_remove("GIT_INDEX_FILE");
        let out = cmd.args(["rebase", "--", &base_branch]).output()?;
        if !out.status.success() {
            let _ = git_safe_cmd(&wt_canon).args(["rebase", "--abort"]).output();
            return Err(CageError::Command(format!(
                "Rebase 同步失败：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    } else {
        let mut cmd = git_safe_worktree_cmd(&wt_canon)?;
        cmd.env_remove("GIT_INDEX_FILE");
        let out = cmd
            .args([
                "merge",
                "--no-edit",
                "-m",
                &format!("Merge branch '{base_branch}' into {source_branch}"),
                "--",
                &base_branch,
            ])
            .output()?;
        if !out.status.success() {
            let _ = git_safe_cmd(&wt_canon).args(["merge", "--abort"]).output();
            return Err(CageError::Command(format!(
                "Merge 同步失败：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }

    Ok(WorktreeSyncResult {
        ok: true,
        worktree_path: wt_str,
        branch: source_branch,
        base_branch: base_branch.clone(),
        mode: mode.to_string(),
        synced_commits: behind,
        pre_sync_checkpoint_id,
        conflicting_files: Vec::new(),
        message: format!("已从 `{base_branch}` 同步 {behind} 个新提交"),
    })
}
