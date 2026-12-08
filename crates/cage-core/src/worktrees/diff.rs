use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeDiffFile {
    pub path: String,
    pub status: String,
    pub additions: usize,
    pub deletions: usize,
    pub is_binary: bool,
    pub truncated: bool,
    pub patch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeDiffReport {
    pub worktree_path: String,
    pub branch: String,
    pub base_ref: String,
    pub total_files: usize,
    pub total_additions: usize,
    pub total_deletions: usize,
    pub truncated_total: bool,
    pub files: Vec<WorktreeDiffFile>,
    pub secret_scan: crate::git_gate::StagedSecretsReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeCommitResult {
    pub ok: bool,
    pub worktree_path: String,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub gate_report: crate::git_gate::PreCommitGateReport,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeDiscardResult {
    pub ok: bool,
    pub worktree_path: String,
    pub dry_run: bool,
    pub discarded_files: Vec<String>,
    #[serde(default)]
    pub safety_checkpoint_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeFileCompareReport {
    pub rel_path: String,
    pub worktree_a: String,
    pub branch_a: String,
    pub patch_a: String,
    pub worktree_b: String,
    pub branch_b: String,
    pub patch_b: String,
    pub cross_diff: String,
}

const MAX_DIFF_FILE_BYTES: usize = 64 * 1024;
const MAX_DIFF_TOTAL_BYTES: usize = 256 * 1024;
const MAX_DIFF_FILES: usize = 200;

pub(super) fn validate_git_ref(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CageError::SafetyBlocked("Git 引用不能为空".into()));
    }
    if trimmed.starts_with('-')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CageError::SafetyBlocked(format!(
            "非法的 Git 引用名称：`{trimmed}`"
        )));
    }
    Ok(trimmed.to_string())
}

pub(super) fn sanitize_diff_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if c.is_control() && c != '\n' && c != '\t' {
            continue;
        }
        out.push(c);
    }
    out
}

pub(super) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

pub(super) fn ensure_valid_git_worktree(worktree_path: &str) -> Result<PathBuf> {
    let raw = Path::new(worktree_path);
    if !raw.is_dir() {
        return Err(CageError::NotFound(format!(
            "工作区目录不存在：{}",
            raw.display()
        )));
    }
    let canon = fs::canonicalize(raw)?;
    let out = git_safe_cmd(&canon)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()?;
    if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != "true" {
        return Err(CageError::NotFound(format!(
            "目录不是有效的 Git 工作区：{}",
            canon.display()
        )));
    }
    let top_out = git_safe_cmd(&canon)
        .args(["rev-parse", "--show-toplevel"])
        .output()?;
    let toplevel = String::from_utf8_lossy(&top_out.stdout).trim().to_string();
    if !top_out.status.success() || toplevel.is_empty() {
        return Err(CageError::NotFound(format!(
            "无法解析 Git 工作区根目录：{}",
            canon.display()
        )));
    }
    let top_canon = fs::canonicalize(PathBuf::from(toplevel))?;
    if !(canon == top_canon || canon.starts_with(&top_canon)) {
        return Err(CageError::SafetyBlocked(format!(
            "Git 工作区根目录越界：{} 不属于 {}",
            canon.display(),
            top_canon.display()
        )));
    }
    if git_common_dir(&top_canon).is_none() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝操作包含非法或伪造 `.git` 指针的工作区：{}",
            top_canon.display()
        )));
    }
    Ok(top_canon)
}

pub(super) fn current_worktree_branch(wt_canon: &Path) -> String {
    let out = git_safe_cmd(wt_canon)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let b = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if b.is_empty() {
                "(detached)".into()
            } else {
                b
            }
        }
        _ => "(unborn)".into(),
    }
}

fn count_patch_add_del(patch: &str) -> (usize, usize) {
    let mut add = 0usize;
    let mut del = 0usize;
    for line in patch.lines() {
        if line.starts_with("+++ ") || line.starts_with("--- ") {
            continue;
        }
        if line.starts_with('+') {
            add += 1;
        } else if line.starts_with('-') {
            del += 1;
        }
    }
    (add, del)
}

fn split_batched_git_diff(raw_diff: &str) -> (HashMap<String, String>, Option<String>) {
    let mut sections: HashMap<String, String> = HashMap::new();
    let mut cur_buf = String::new();
    let mut cur_path: Option<String> = None;
    let mut last_path: Option<String> = None;
    let mut in_hunk = false;

    let flush = |sections: &mut HashMap<String, String>,
                 cur_buf: &mut String,
                 cur_path: &mut Option<String>,
                 last_path: &mut Option<String>| {
        if let Some(p) = cur_path.take() {
            let chunk = std::mem::take(cur_buf);
            *last_path = Some(p.clone());
            sections.entry(p).or_default().push_str(&chunk);
        } else {
            cur_buf.clear();
        }
    };

    for line in raw_diff.split_inclusive('\n') {
        if line.starts_with("diff --git ") {
            flush(&mut sections, &mut cur_buf, &mut cur_path, &mut last_path);
            in_hunk = false;
            cur_buf.push_str(line);
            continue;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if !in_hunk {
            if trimmed.starts_with("@@ ") {
                in_hunk = true;
            } else if let Some(rest) = trimmed.strip_prefix("+++ b/") {
                cur_path = Some(rest.to_string());
            } else if let Some(rest) = trimmed.strip_prefix("rename to ") {
                cur_path = Some(rest.to_string());
            } else if let Some(rest) = trimmed.strip_prefix("--- a/") {
                if cur_path.is_none() {
                    cur_path = Some(rest.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("Binary files ") {
                if let Some(body) = rest.strip_suffix(" differ") {
                    if let Some((left, right)) = body.split_once(" and ") {
                        if let Some(p) = right.strip_prefix("b/") {
                            cur_path = Some(p.to_string());
                        } else if let Some(p) = left.strip_prefix("a/") {
                            cur_path = Some(p.to_string());
                        }
                    }
                }
            }
        }
        cur_buf.push_str(line);
    }
    flush(&mut sections, &mut cur_buf, &mut cur_path, &mut last_path);
    (sections, last_path)
}

pub fn inspect_worktree_diff(
    worktree_path: &str,
    base_ref: Option<&str>,
    include_untracked: bool,
) -> Result<WorktreeDiffReport> {
    let wt_canon = ensure_valid_git_worktree(worktree_path)?;
    let wt_str = wt_canon.display().to_string();
    let branch = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&current_worktree_branch(
        &wt_canon,
    )));

    let validated_base = match base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => Some(validate_git_ref(r)?),
        None => None,
    };

    let has_head = git_safe_cmd(&wt_canon)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let eff_base = if let Some(ref b) = validated_base {
        b.clone()
    } else if has_head {
        "HEAD".to_string()
    } else {
        "(unborn)".to_string()
    };

    let mut tracked_entries: Vec<(String, String, Option<String>)> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    fn parse_diff_name_status_z(
        stdout: &[u8],
        tracked_entries: &mut Vec<(String, String, Option<String>)>,
        seen_paths: &mut HashSet<String>,
    ) {
        let mut iter = stdout.split(|&b| b == 0);
        while let Some(st_bytes) = iter.next() {
            if st_bytes.is_empty() {
                continue;
            }
            let st_str = String::from_utf8_lossy(st_bytes);
            let st_char = st_str.chars().next().unwrap_or('M');
            let status = match st_char {
                'A' => "A",
                'D' => "D",
                'R' => "R",
                _ => "M",
            }
            .to_string();
            let (old_path, path) = if st_char == 'R' || st_char == 'C' {
                let Some(old_bytes) = iter.next() else {
                    break;
                };
                let Some(new_bytes) = iter.next() else {
                    break;
                };
                let old_s = String::from_utf8_lossy(old_bytes).into_owned();
                (
                    (!old_s.is_empty()).then_some(old_s),
                    String::from_utf8_lossy(new_bytes).into_owned(),
                )
            } else {
                let Some(p_bytes) = iter.next() else {
                    break;
                };
                (None, String::from_utf8_lossy(p_bytes).into_owned())
            };
            if !path.is_empty() && seen_paths.insert(path.clone()) {
                tracked_entries.push((status, path, old_path));
            }
        }
    }

    if validated_base.is_some() || has_head {
        let ns_out = git_safe_worktree_cmd(&wt_canon)?
            .args([
                "diff",
                "--name-status",
                "-M",
                "-z",
                &eff_base,
                "--",
            ])
            .output()?;
        if !ns_out.status.success() {
            return Err(CageError::Command(format!(
                "读取工作区 diff 列表失败：{}",
                String::from_utf8_lossy(&ns_out.stderr).trim()
            )));
        }
        parse_diff_name_status_z(&ns_out.stdout, &mut tracked_entries, &mut seen_paths);
    } else {
        for extra_flag in [Some("--cached"), None] {
            let mut args = vec!["diff"];
            if let Some(f) = extra_flag {
                args.push(f);
            }
            args.extend(["--name-status", "-M", "-z", "--"]);
            let ns_out = git_safe_worktree_cmd(&wt_canon)?.args(&args).output()?;
            if ns_out.status.success() {
                parse_diff_name_status_z(&ns_out.stdout, &mut tracked_entries, &mut seen_paths);
            }
        }
    }

    let mut untracked_files: Vec<String> = Vec::new();
    if include_untracked {
        let u_out = git_safe_cmd(&wt_canon)
            .args([
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ])
            .output()?;
        if u_out.status.success() {
            for p_bytes in u_out.stdout.split(|&b| b == 0) {
                if p_bytes.is_empty() {
                    continue;
                }
                let p = String::from_utf8_lossy(p_bytes).into_owned();
                if !p.is_empty() && seen_paths.insert(p.clone()) {
                    untracked_files.push(p);
                }
            }
        }
    }

    let changed_paths: Vec<String> = tracked_entries
        .iter()
        .filter(|(st, _, _)| st != "D")
        .map(|(_, p, _)| p.clone())
        .collect();
    let total_files = tracked_entries.len() + untracked_files.len();

    let mut files: Vec<WorktreeDiffFile> = Vec::new();
    let mut total_additions = 0usize;
    let mut total_deletions = 0usize;
    let mut total_bytes = 0usize;
    let mut truncated_total = false;

    const MAX_PER_FILE_DIFF_STDOUT: usize = MAX_DIFF_FILE_BYTES * 4;
    const MAX_BATCH_DIFF_STDOUT: usize = MAX_DIFF_TOTAL_BYTES * 4;
    let run_file_diff = |extra_args: &[&str],
                         rel_path: &str,
                         old_path: Option<&str>,
                         label: &str|
     -> Result<(String, bool)> {
        let mut cmd = git_safe_worktree_cmd(&wt_canon)?;
        cmd.args([
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "diff.noprefix=false",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "-M",
        ]);
        cmd.args(extra_args);
        cmd.arg("--");
        if let Some(old_p) = old_path {
            cmd.arg(old_p);
        }
        cmd.arg(rel_path);
        let (bytes, capped) =
            crate::system::run_cmd_stdout_capped(&mut cmd, MAX_PER_FILE_DIFF_STDOUT, label)?;
        Ok((String::from_utf8_lossy(&bytes).into_owned(), capped))
    };

    let target_tracked: Vec<(String, String, Option<String>)> =
        tracked_entries.into_iter().take(MAX_DIFF_FILES).collect();

    let (mut batched_patches, batch_truncated, batch_last_path) =
        if (validated_base.is_some() || has_head) && target_tracked.len() > 1 {
            let mut cmd = git_safe_worktree_cmd(&wt_canon)?;
            cmd.args([
                "-c",
                "diff.mnemonicPrefix=false",
                "-c",
                "diff.noprefix=false",
                "diff",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "-M",
                eff_base.as_str(),
                "--",
            ]);
            let mut batch_spec_seen: HashSet<&str> = HashSet::new();
            for (_, rp, old_p) in &target_tracked {
                if let Some(op) = old_p.as_deref() {
                    if batch_spec_seen.insert(op) {
                        cmd.arg(op);
                    }
                }
                if batch_spec_seen.insert(rp.as_str()) {
                    cmd.arg(rp);
                }
            }
            match crate::system::run_cmd_stdout_capped(&mut cmd, MAX_BATCH_DIFF_STDOUT, "git diff") {
                Ok((bytes, capped)) => {
                    let (map, last_p) = split_batched_git_diff(&String::from_utf8_lossy(&bytes));
                    (map, capped, last_p)
                }
                Err(_) => (HashMap::new(), true, None),
            }
        } else {
            (HashMap::new(), false, None)
        };

    for (status, rel_path, old_path) in target_tracked {
        if total_bytes >= MAX_DIFF_TOTAL_BYTES {
            truncated_total = true;
            break;
        }
        let is_truncated_tail =
            batch_truncated && batch_last_path.as_deref() == Some(rel_path.as_str());
        let (raw_patch, stdout_capped) = if let Some(chunk) =
            (!is_truncated_tail).then(|| batched_patches.remove(&rel_path)).flatten()
        {
            (chunk, false)
        } else if validated_base.is_some() || has_head {
            run_file_diff(&[eff_base.as_str()], &rel_path, old_path.as_deref(), "git diff")?
        } else {
            let (mut combined, c1) =
                run_file_diff(&["--cached"], &rel_path, old_path.as_deref(), "git diff --cached")?;
            let (wt_patch, c2) = run_file_diff(&[], &rel_path, old_path.as_deref(), "git diff")?;
            combined.push_str(&wt_patch);
            (combined, c1 || c2)
        };

        let is_binary = raw_patch.contains("\nBinary files ")
            || raw_patch.starts_with("Binary files ")
            || raw_patch.contains("\nGIT binary patch")
            || raw_patch.as_bytes()[..raw_patch.len().min(8192)].contains(&0);

        let display_path = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&rel_path));
        if is_binary {
            files.push(WorktreeDiffFile {
                path: display_path,
                status,
                additions: 0,
                deletions: 0,
                is_binary: true,
                truncated: false,
                patch: String::new(),
            });
            continue;
        }

        let clean = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&raw_patch));
        let (add, del) = count_patch_add_del(&clean);
        total_additions += add;
        total_deletions += del;

        let remaining = MAX_DIFF_TOTAL_BYTES.saturating_sub(total_bytes);
        let cap = MAX_DIFF_FILE_BYTES.min(remaining);
        let (patch, mut truncated) = truncate_utf8_bytes(&clean, cap);
        if stdout_capped {
            truncated = true;
        }
        if clean.len() > remaining {
            truncated_total = true;
            truncated = true;
        }
        total_bytes = total_bytes.saturating_add(patch.len());

        files.push(WorktreeDiffFile {
            path: display_path,
            status,
            additions: add,
            deletions: del,
            is_binary: false,
            truncated,
            patch,
        });
    }

    let remaining_slots = MAX_DIFF_FILES.saturating_sub(files.len());
    for rel_path in untracked_files.iter().take(remaining_slots) {
        if total_bytes >= MAX_DIFF_TOTAL_BYTES {
            truncated_total = true;
            break;
        }
        let full = wt_canon.join(rel_path);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let display_path = crate::guard::redact_secrets_in_text(&sanitize_diff_text(rel_path));
        const MAX_UNTRACKED_READ: u64 = 256 * 1024;
        let file_exceeded_cap = meta.len() > MAX_UNTRACKED_READ;
        let mut bytes = Vec::with_capacity(meta.len().min(MAX_UNTRACKED_READ) as usize);
        if let Some(f) = crate::system::open_regular_nofollow(&full) {
            use std::io::Read;
            let _ = f.take(MAX_UNTRACKED_READ).read_to_end(&mut bytes);
        } else {
            continue;
        }
        let is_binary = bytes[..bytes.len().min(8192)].contains(&0);
        if is_binary {
            files.push(WorktreeDiffFile {
                path: display_path,
                status: "U".into(),
                additions: 0,
                deletions: 0,
                is_binary: true,
                truncated: false,
                patch: String::new(),
            });
            continue;
        }
        let text =
            crate::guard::redact_secrets_in_text(&sanitize_diff_text(&String::from_utf8_lossy(&bytes)));
        let lines: Vec<&str> = text.lines().collect();
        let line_count = lines.len().max(1);
        total_additions += lines.len();

        let header_path = crate::guard::redact_secrets_in_text(&display_path);
        let mut synth = format!(
            "--- /dev/null\n+++ b/{header_path}\n@@ -0,0 +1,{line_count} @@\n"
        );
        for l in &lines {
            synth.push('+');
            synth.push_str(l);
            synth.push('\n');
        }
        let remaining = MAX_DIFF_TOTAL_BYTES.saturating_sub(total_bytes);
        let cap = MAX_DIFF_FILE_BYTES.min(remaining);
        let (patch, mut truncated) = truncate_utf8_bytes(&synth, cap);
        if file_exceeded_cap || synth.len() > remaining {
            truncated_total = true;
            truncated = true;
        }
        total_bytes = total_bytes.saturating_add(patch.len());

        files.push(WorktreeDiffFile {
            path: display_path,
            status: "U".into(),
            additions: lines.len(),
            deletions: 0,
            is_binary: false,
            truncated,
            patch,
        });
    }

    if total_files > MAX_DIFF_FILES {
        truncated_total = true;
    }

    let mut secret_scan = crate::git_gate::scan_working_tree_secrets(
        &wt_canon,
        validated_base.as_deref(),
        &changed_paths,
        &untracked_files,
    )?;
    secret_scan.repo_path = crate::guard::redact_secrets_in_text(&secret_scan.repo_path);
    secret_scan.mode = crate::guard::redact_secrets_in_text(&secret_scan.mode);
    for finding in &mut secret_scan.findings {
        finding.file = crate::guard::redact_secrets_in_text(&finding.file);
        finding.masked_preview = crate::guard::redact_secrets_in_text(&finding.masked_preview);
    }

    let eff_base = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&eff_base));
    let safe_wt_str = crate::guard::redact_secrets_in_text(&wt_str);
    let safe_branch = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&branch));

    Ok(WorktreeDiffReport {
        worktree_path: safe_wt_str,
        branch: safe_branch,
        base_ref: eff_base,
        total_files,
        total_additions,
        total_deletions,
        truncated_total,
        files,
        secret_scan,
    })
}

/// Compare the exact same colliding file across two parallel worktrees of the same repo:
/// returns each worktree's patch vs HEAD plus a redacted `git diff --no-index` between both copies.
pub fn compare_worktree_file(
    worktree_a: &str,
    worktree_b: &str,
    rel_path: &str,
) -> Result<WorktreeFileCompareReport> {
    let wt_a = ensure_valid_git_worktree(worktree_a)?;
    let wt_b = ensure_valid_git_worktree(worktree_b)?;
    let clean_rel = super::ops::validate_worktree_relative_path(&wt_a, rel_path)?;
    let _ = super::ops::validate_worktree_relative_path(&wt_b, &clean_rel)?;

    let branch_a = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&current_worktree_branch(&wt_a)));
    let branch_b = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&current_worktree_branch(&wt_b)));

    let default_branch_opt = git_common_dir(&wt_a)
        .and_then(|common| {
            let porcelain = list_porcelain_worktrees(&wt_a);
            let main_p = porcelain.first().map(|w| w.path.as_path()).unwrap_or(wt_a.as_path());
            detect_default_branch_fast(&common, main_p)
        });

    let single_patch = |wt: &Path, branch_name: &str| -> String {
        let diff_base = default_branch_opt
            .as_deref()
            .filter(|def| *def != branch_name)
            .and_then(|def| {
                git_safe_cmd(wt)
                    .args(["merge-base", def, "HEAD"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "HEAD".to_string());

        let out = git_safe_worktree_cmd(wt)
            .ok()
            .and_then(|mut c| {
                c.args([
                    "diff",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    &diff_base,
                    "--",
                    &clean_rel,
                ])
                .output()
                .ok()
            });
        let raw = out
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let (trunc, _) = truncate_utf8_bytes(&raw, MAX_DIFF_FILE_BYTES);
        crate::guard::redact_secrets_in_text(&sanitize_diff_text(&trunc))
    };

    let patch_a = single_patch(&wt_a, &branch_a);
    let patch_b = single_patch(&wt_b, &branch_b);

    let file_a = wt_a.join(&clean_rel);
    let file_b = wt_b.join(&clean_rel);
    let cross_raw = if file_a.is_file() && file_b.is_file() {
        git_safe_cmd(&wt_a)
            .args([
                "diff",
                "--no-index",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--",
                &file_a.display().to_string(),
                &file_b.display().to_string(),
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let (cross_trunc, _) = truncate_utf8_bytes(&cross_raw, MAX_DIFF_FILE_BYTES);
    let cross_diff = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&cross_trunc));

    Ok(WorktreeFileCompareReport {
        rel_path: clean_rel,
        worktree_a: wt_a.display().to_string(),
        branch_a,
        patch_a,
        worktree_b: wt_b.display().to_string(),
        branch_b,
        patch_b,
        cross_diff,
    })
}

