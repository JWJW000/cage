use super::helpers::{
    is_pem_body_or_header_line, parse_hunk_header, parse_name_status_z,
    pem_begin_closes_on_same_line, scan_blob_bytes_for_secrets, unquote_git_diff_path,
    validate_git_base_ref,
};
use super::ignore::{
    is_forbidden_credential_file, is_known_media_asset, is_lockfile,
    load_cageignore_patterns_for_mode, matches_cageignore, read_confined_repo_file_bytes_capped,
    read_git_blob_capped, run_git_diff_capped,
};
use super::{
    resolve_gate_repo_root, safe_git_cmd, StagedSecretFinding, StagedSecretsReport,
    MAX_GIT_DIFF_BYTES, MAX_UNTRACKED_SCAN_BYTES,
};
use crate::audit::Severity;
use crate::guard::scan_secret_dlp_hits;
use crate::{CageError, Result};
use std::collections::HashSet;
use std::path::Path;

fn push_oversize_finding_if_needed(
    rel: &str,
    seen_file_line: &mut HashSet<(String, usize, String)>,
    findings: &mut Vec<StagedSecretFinding>,
) {
    if is_known_media_asset(rel) {
        return;
    }
    if seen_file_line.insert((rel.to_string(), 1, "CAGE-GATE-OVERSIZE".into())) {
        findings.push(StagedSecretFinding {
            file: rel.to_string(),
            line: 1,
            rule_id: "CAGE-GATE-OVERSIZE".into(),
            label: "超出 512 KB 密钥扫描上限".into(),
            severity: Severity::High,
            masked_preview: "[OVERSIZED_SCAN_TRUNCATED]".into(),
            kind: "oversized_file".into(),
        });
    }
}

fn scan_capped_blob_for_secrets(
    rel: &str,
    bytes: &[u8],
    truncated: bool,
    seen_file_line: &mut HashSet<(String, usize, String)>,
    findings: &mut Vec<StagedSecretFinding>,
) {
    scan_blob_bytes_for_secrets(rel, bytes, seen_file_line, findings);
    if truncated {
        push_oversize_finding_if_needed(rel, seen_file_line, findings);
    }
}

pub(super) type NameStatusEntry = (char, String, Option<String>);

/// Scan staged index diff (or `base_ref...HEAD`) for leaked API keys, tokens, DB URIs,
/// multi-line PEM private keys, and forbidden credential files.
/// Respects inline `cage-allow-secret` opt-out comments and `.cageignore` patterns.
pub fn scan_git_diff_secrets(
    repo_path: &str,
    staged_only: bool,
    base_ref: Option<&str>,
) -> Result<StagedSecretsReport> {
    let root = resolve_gate_repo_root(Path::new(repo_path))?;
    let (report, _) = scan_git_diff_secrets_resolved(&root, staged_only, base_ref)?;
    Ok(report)
}

pub(super) fn scan_git_diff_secrets_resolved(
    root: &Path,
    staged_only: bool,
    base_ref: Option<&str>,
) -> Result<(StagedSecretsReport, Vec<NameStatusEntry>)> {
    let clean_base = base_ref.map(str::trim).filter(|s| !s.is_empty());
    if let Some(base) = clean_base {
        validate_git_base_ref(base)?;
    }
    let ignore_patterns = load_cageignore_patterns_for_mode(root, staged_only, clean_base);

    let (mode, name_status_cmds, diff_cmds): (String, Vec<Vec<String>>, Vec<Vec<String>>) =
        if let Some(base) = clean_base {
            let range = format!("{base}...HEAD");
            (
                base.to_string(),
                vec![vec![
                    "-c".into(),
                    "core.quotePath=false".into(),
                    "diff".into(),
                    "--name-status".into(),
                    "-M".into(),
                    "-z".into(),
                    range.clone(),
                    "--".into(),
                ]],
                vec![vec![
                    "-c".into(),
                    "core.quotePath=false".into(),
                    "-c".into(),
                    "diff.mnemonicPrefix=false".into(),
                    "-c".into(),
                    "diff.noprefix=false".into(),
                    "diff".into(),
                    "--unified=0".into(),
                    "--no-color".into(),
                    "--no-ext-diff".into(),
                    "--no-textconv".into(),
                    "-M".into(),
                    range,
                    "--".into(),
                ]],
            )
        } else if staged_only {
            (
                "staged".to_string(),
                vec![vec![
                    "-c".into(),
                    "core.quotePath=false".into(),
                    "diff".into(),
                    "--cached".into(),
                    "--name-status".into(),
                    "-M".into(),
                    "-z".into(),
                ]],
                vec![vec![
                    "-c".into(),
                    "core.quotePath=false".into(),
                    "-c".into(),
                    "diff.mnemonicPrefix=false".into(),
                    "-c".into(),
                    "diff.noprefix=false".into(),
                    "diff".into(),
                    "--cached".into(),
                    "--unified=0".into(),
                    "--no-color".into(),
                    "--no-ext-diff".into(),
                    "--no-textconv".into(),
                    "-M".into(),
                ]],
            )
        } else {
            let has_head = safe_git_cmd(root)
                .args(["rev-parse", "--verify", "HEAD"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if has_head {
                (
                    "worktree".to_string(),
                    vec![vec![
                        "-c".into(),
                        "core.quotePath=false".into(),
                        "diff".into(),
                        "HEAD".into(),
                        "--name-status".into(),
                        "-M".into(),
                        "-z".into(),
                    ]],
                    vec![vec![
                        "-c".into(),
                        "core.quotePath=false".into(),
                        "-c".into(),
                        "diff.mnemonicPrefix=false".into(),
                        "-c".into(),
                        "diff.noprefix=false".into(),
                        "diff".into(),
                        "HEAD".into(),
                        "--unified=0".into(),
                        "--no-color".into(),
                        "--no-ext-diff".into(),
                        "--no-textconv".into(),
                        "-M".into(),
                    ]],
                )
            } else {
                // Unborn repo without HEAD: scan BOTH staged (`--cached`) and unstaged worktree edits.
                (
                    "worktree".to_string(),
                    vec![
                        vec![
                            "-c".into(),
                            "core.quotePath=false".into(),
                            "diff".into(),
                            "--cached".into(),
                            "--name-status".into(),
                            "-M".into(),
                            "-z".into(),
                        ],
                        vec![
                            "-c".into(),
                            "core.quotePath=false".into(),
                            "diff".into(),
                            "--name-status".into(),
                            "-M".into(),
                            "-z".into(),
                        ],
                    ],
                    vec![
                        vec![
                            "-c".into(),
                            "core.quotePath=false".into(),
                            "-c".into(),
                            "diff.mnemonicPrefix=false".into(),
                            "-c".into(),
                            "diff.noprefix=false".into(),
                            "diff".into(),
                            "--cached".into(),
                            "--unified=0".into(),
                            "--no-color".into(),
                            "--no-ext-diff".into(),
                            "--no-textconv".into(),
                            "-M".into(),
                        ],
                        vec![
                            "-c".into(),
                            "core.quotePath=false".into(),
                            "-c".into(),
                            "diff.mnemonicPrefix=false".into(),
                            "-c".into(),
                            "diff.noprefix=false".into(),
                            "diff".into(),
                            "--unified=0".into(),
                            "--no-color".into(),
                            "--no-ext-diff".into(),
                            "--no-textconv".into(),
                            "-M".into(),
                        ],
                    ],
                )
            }
        };

    let mut findings: Vec<StagedSecretFinding> = Vec::new();
    let mut scanned_files = 0usize;
    let mut skipped_ignored_files = 0usize;
    let mut active_files: HashSet<String> = HashSet::new();
    let mut forbidden_reported: HashSet<String> = HashSet::new();
    let mut diff_candidate_files: Vec<String> = Vec::new();
    let mut force_blob_scan: HashSet<String> = HashSet::new();
    let mut raw_name_status_entries: Vec<NameStatusEntry> = Vec::new();

    let uses_worktree = !staged_only && clean_base.is_none();
    for ns_args in &name_status_cmds {
        let mut cmd = if uses_worktree {
            crate::system::safe_git_worktree_cmd(root)?
        } else {
            safe_git_cmd(root)
        };
        let ns_out = cmd.args(ns_args).output()?;
        if !ns_out.status.success() {
            return Err(CageError::Command(format!(
                "读取 Git 改动列表失败：{}",
                String::from_utf8_lossy(&ns_out.stderr).trim()
            )));
        }
        for (st, path, old_path) in parse_name_status_z(&ns_out.stdout) {
            raw_name_status_entries.push((st, path.clone(), old_path.clone()));
            if st == 'D' || path.is_empty() {
                continue;
            }
            // Forbidden credential files (`.env`, private keys) can NEVER be suppressed by `.cageignore`
            if let Some(label) = is_forbidden_credential_file(&path) {
                if active_files.insert(path.clone()) {
                    scanned_files += 1;
                }
                if forbidden_reported.insert(path.clone()) {
                    findings.push(StagedSecretFinding {
                        file: path,
                        line: 1,
                        rule_id: "CAGE-GATE-FILE".into(),
                        label: label.into(),
                        severity: Severity::Critical,
                        masked_preview: "[FORBIDDEN_FILE]".into(),
                        kind: "forbidden_file".into(),
                    });
                }
                continue;
            }
            if is_lockfile(&path) || matches_cageignore(&path, &ignore_patterns) {
                skipped_ignored_files += 1;
                continue;
            }
            if matches!(st, 'R' | 'C') {
                if let Some(ref old_p) = old_path {
                    if is_lockfile(old_p) || matches_cageignore(old_p, &ignore_patterns) {
                        force_blob_scan.insert(path.clone());
                    }
                }
            }
            if active_files.insert(path.clone()) {
                scanned_files += 1;
                diff_candidate_files.push(path);
            }
        }
    }

    let mut untracked_secret_files: Vec<String> = Vec::new();
    if uses_worktree {
        if let Ok(st_out) = crate::system::safe_git_worktree_cmd(root)?
            .args([
                "-c",
                "core.quotePath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ])
            .output()
        {
            if st_out.status.success() {
                for raw in st_out.stdout.split(|b| *b == 0) {
                    if raw.is_empty() {
                        continue;
                    }
                    let path = String::from_utf8_lossy(raw).to_string();
                    if let Some(label) = is_forbidden_credential_file(&path) {
                        if active_files.insert(path.clone()) {
                            scanned_files += 1;
                        }
                        if forbidden_reported.insert(path.clone()) {
                            findings.push(StagedSecretFinding {
                                file: path,
                                line: 1,
                                rule_id: "CAGE-GATE-FILE".into(),
                                label: label.into(),
                                severity: Severity::Critical,
                                masked_preview: "[FORBIDDEN_FILE]".into(),
                                kind: "forbidden_file".into(),
                            });
                        }
                        continue;
                    }
                    if is_lockfile(&path) || matches_cageignore(&path, &ignore_patterns) {
                        skipped_ignored_files += 1;
                        continue;
                    }
                    if active_files.insert(path.clone()) {
                        scanned_files += 1;
                    }
                    untracked_secret_files.push(path);
                }
            }
        }
    }

    let mut seen_file_line: HashSet<(String, usize, String)> = HashSet::new();
    let mut scanned_by_text_diff: HashSet<String> = HashSet::new();
    let mut diff_truncated = false;
    if !diff_candidate_files.is_empty() {
        for diff_args in &diff_cmds {
            let (diff_bytes, truncated) =
                run_git_diff_capped(root, diff_args, MAX_GIT_DIFF_BYTES, uses_worktree)?;
            if truncated {
                diff_truncated = true;
            }
            scan_diff_text_secrets_tracking(
                &String::from_utf8_lossy(&diff_bytes),
                &ignore_patterns,
                &mut seen_file_line,
                &mut findings,
                Some(&mut scanned_by_text_diff),
            );
        }
    }

    for rel in &diff_candidate_files {
        if !diff_truncated && !force_blob_scan.contains(rel) && scanned_by_text_diff.contains(rel) {
            continue;
        }
        let blob_opt = if clean_base.is_some() {
            read_git_blob_capped(root, &format!("HEAD:{rel}"), MAX_UNTRACKED_SCAN_BYTES)
        } else if staged_only {
            read_git_blob_capped(root, &format!(":0:{rel}"), MAX_UNTRACKED_SCAN_BYTES)
        } else {
            read_confined_repo_file_bytes_capped(root, rel, MAX_UNTRACKED_SCAN_BYTES)
        };
        if let Some((bytes, truncated)) = blob_opt {
            scan_capped_blob_for_secrets(rel, &bytes, truncated, &mut seen_file_line, &mut findings);
        }
    }

    for rel in untracked_secret_files {
        let Some((bytes, truncated)) =
            read_confined_repo_file_bytes_capped(root, &rel, MAX_UNTRACKED_SCAN_BYTES)
        else {
            continue;
        };
        scan_capped_blob_for_secrets(&rel, &bytes, truncated, &mut seen_file_line, &mut findings);
    }

    Ok((
        StagedSecretsReport {
            repo_path: root.display().to_string(),
            mode,
            scanned_files,
            skipped_ignored_files,
            findings,
        },
        raw_name_status_entries,
    ))
}

#[cfg(test)]
pub(super) fn scan_diff_text_secrets(
    diff_text: &str,
    ignore_patterns: &[String],
    seen_file_line: &mut HashSet<(String, usize, String)>,
    findings: &mut Vec<StagedSecretFinding>,
) {
    scan_diff_text_secrets_tracking(diff_text, ignore_patterns, seen_file_line, findings, None);
}

fn scan_diff_text_secrets_tracking(
    diff_text: &str,
    ignore_patterns: &[String],
    seen_file_line: &mut HashSet<(String, usize, String)>,
    findings: &mut Vec<StagedSecretFinding>,
    mut scanned_by_text_diff: Option<&mut HashSet<String>>,
) {
    let mut cur_file = String::new();
    let mut skip_cur_file = false;
    let mut cur_line = 0usize;
    let mut hunk_old_rem = 0usize;
    let mut hunk_new_rem = 0usize;
    let mut in_pem_block = false;
    let mut renamed_from_ignored = false;

    for raw_line in diff_text.lines() {
        let in_hunk = hunk_old_rem > 0 || hunk_new_rem > 0;
        if !in_hunk {
            if raw_line.starts_with("diff --git ") {
                renamed_from_ignored = false;
                continue;
            }
            if let Some(old_raw) = raw_line
                .strip_prefix("rename from ")
                .or_else(|| raw_line.strip_prefix("copy from "))
            {
                let old_p = unquote_git_diff_path(old_raw);
                if is_lockfile(&old_p) || matches_cageignore(&old_p, ignore_patterns) {
                    renamed_from_ignored = true;
                }
                continue;
            }
            if let Some(rest) = raw_line.strip_prefix("+++ ") {
                in_pem_block = false;
                if rest == "/dev/null" {
                    cur_file.clear();
                    skip_cur_file = true;
                } else {
                    let p = unquote_git_diff_path(rest);
                    skip_cur_file = is_lockfile(&p)
                        || (is_forbidden_credential_file(&p).is_none()
                            && matches_cageignore(&p, ignore_patterns));
                    if !skip_cur_file && !renamed_from_ignored {
                        if let Some(ref mut set) = scanned_by_text_diff {
                            set.insert(p.clone());
                        }
                    }
                    cur_file = p;
                }
                renamed_from_ignored = false;
                continue;
            }
            if raw_line.starts_with("Binary files ") {
                skip_cur_file = true;
                in_pem_block = false;
                continue;
            }
            if raw_line.starts_with("@@ ") {
                let (oc, ns, nc) = parse_hunk_header(raw_line);
                hunk_old_rem = oc;
                cur_line = ns;
                hunk_new_rem = nc;
                in_pem_block = false;
                continue;
            }
            continue;
        }
        if raw_line.starts_with('\\') {
            continue;
        }
        if let Some(added) = raw_line.strip_prefix('+') {
            hunk_new_rem = hunk_new_rem.saturating_sub(1);
            if skip_cur_file || cur_file.is_empty() {
                continue;
            }
            let line_no = cur_line;
            cur_line = cur_line.saturating_add(1);

            if in_pem_block && added.contains("-----END ") && added.contains("PRIVATE KEY-----") {
                in_pem_block = false;
                continue;
            }
            if added.contains("cage-allow-secret") || added.contains("cage-ignore") {
                continue;
            }

            if added.contains("-----BEGIN ") && added.contains(concat!("PRIVATE ", "KEY-----")) {
                let same_line_close = pem_begin_closes_on_same_line(added);
                if !same_line_close {
                    in_pem_block = true;
                }
                if seen_file_line.insert((cur_file.clone(), line_no, "CAGE-011".into())) {
                    findings.push(StagedSecretFinding {
                        file: cur_file.clone(),
                        line: line_no,
                        rule_id: "CAGE-011".into(),
                        label: "PEM Private Key".into(),
                        severity: Severity::Critical,
                        masked_preview: "[REDACTED:PEM_PRIVATE_KEY]".into(),
                        kind: "pem_block".into(),
                    });
                }
                if !same_line_close {
                    continue;
                }
            } else if in_pem_block {
                if is_pem_body_or_header_line(added) {
                    continue;
                }
                in_pem_block = false;
            }

            for hit in scan_secret_dlp_hits(added) {
                if seen_file_line.insert((cur_file.clone(), line_no, hit.rule_id.clone())) {
                    let sev = if hit.rule_id == "CAGE-010" || hit.rule_id == "CAGE-011" {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    findings.push(StagedSecretFinding {
                        file: cur_file.clone(),
                        line: line_no,
                        rule_id: hit.rule_id,
                        label: hit.label,
                        severity: sev,
                        masked_preview: hit.masked_preview,
                        kind: "secret_diff".into(),
                    });
                }
            }
        } else if raw_line.starts_with('-') {
            hunk_old_rem = hunk_old_rem.saturating_sub(1);
        } else if raw_line.starts_with(' ') {
            hunk_old_rem = hunk_old_rem.saturating_sub(1);
            hunk_new_rem = hunk_new_rem.saturating_sub(1);
            cur_line = cur_line.saturating_add(1);
        }
    }
}

pub(crate) fn scan_working_tree_secrets(
    repo_root: &Path,
    base_ref: Option<&str>,
    changed_paths: &[String],
    untracked_files: &[String],
) -> Result<StagedSecretsReport> {
    let root = resolve_gate_repo_root(repo_root)?;
    let ignore_patterns = load_cageignore_patterns_for_mode(
        &root,
        true,
        base_ref.map(str::trim).filter(|s| !s.is_empty()),
    );

    let has_head = safe_git_cmd(&root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let mode = base_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if has_head { "HEAD" } else { "working-tree" })
        .to_string();

    const DIFF_BASE_ARGS: &[&str] = &[
        "-c",
        "core.quotePath=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "diff.noprefix=false",
        "diff",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "-M",
    ];
    let mut diff_texts: Vec<String> = Vec::new();
    let mut diff_truncated = false;
    if let Some(base) = base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        validate_git_base_ref(base)?;
        let mut args = DIFF_BASE_ARGS.to_vec();
        args.extend([base, "--"]);
        let (bytes, trunc) = run_git_diff_capped(&root, &args, MAX_GIT_DIFF_BYTES, true)?;
        diff_truncated |= trunc;
        diff_texts.push(String::from_utf8_lossy(&bytes).into_owned());
    } else if has_head {
        let mut args = DIFF_BASE_ARGS.to_vec();
        args.extend(["HEAD", "--"]);
        let (bytes, trunc) = run_git_diff_capped(&root, &args, MAX_GIT_DIFF_BYTES, true)?;
        diff_truncated |= trunc;
        diff_texts.push(String::from_utf8_lossy(&bytes).into_owned());
    } else {
        let mut cached_args = DIFF_BASE_ARGS.to_vec();
        cached_args.push("--cached");
        for sub in [cached_args.as_slice(), DIFF_BASE_ARGS] {
            let (bytes, trunc) = run_git_diff_capped(&root, sub, MAX_GIT_DIFF_BYTES, true)?;
            diff_truncated |= trunc;
            diff_texts.push(String::from_utf8_lossy(&bytes).into_owned());
        }
    }

    let mut findings: Vec<StagedSecretFinding> = Vec::new();
    let mut scanned_files = 0usize;
    let mut skipped_ignored_files = 0usize;
    let mut active_files: HashSet<String> = HashSet::new();
    let mut seen_file_line: HashSet<(String, usize, String)> = HashSet::new();

    for path in changed_paths.iter().chain(untracked_files.iter()) {
        if path.is_empty() {
            continue;
        }
        if let Some(label) = is_forbidden_credential_file(path) {
            if active_files.insert(path.clone()) {
                scanned_files += 1;
            }
            if seen_file_line.insert((path.clone(), 1, "CAGE-GATE-FILE".into())) {
                findings.push(StagedSecretFinding {
                    file: path.clone(),
                    line: 1,
                    rule_id: "CAGE-GATE-FILE".into(),
                    label: label.into(),
                    severity: Severity::Critical,
                    masked_preview: "[FORBIDDEN_FILE]".into(),
                    kind: "forbidden_file".into(),
                });
            }
            continue;
        }
        if is_lockfile(path) || matches_cageignore(path, &ignore_patterns) {
            skipped_ignored_files += 1;
            continue;
        }
        if active_files.insert(path.clone()) {
            scanned_files += 1;
        }
    }

    let mut scanned_by_text_diff: HashSet<String> = HashSet::new();
    for dt in &diff_texts {
        scan_diff_text_secrets_tracking(
            dt,
            &ignore_patterns,
            &mut seen_file_line,
            &mut findings,
            Some(&mut scanned_by_text_diff),
        );
    }

    for rel in changed_paths {
        if rel.is_empty()
            || (!diff_truncated && scanned_by_text_diff.contains(rel))
            || is_lockfile(rel)
            || (is_forbidden_credential_file(rel).is_none()
                && matches_cageignore(rel, &ignore_patterns))
        {
            continue;
        }
        if let Some((bytes, truncated)) =
            read_confined_repo_file_bytes_capped(&root, rel, MAX_UNTRACKED_SCAN_BYTES)
        {
            scan_capped_blob_for_secrets(rel, &bytes, truncated, &mut seen_file_line, &mut findings);
        }
    }

    for rel in untracked_files {
        if rel.is_empty()
            || is_lockfile(rel)
            || (is_forbidden_credential_file(rel).is_none()
                && matches_cageignore(rel, &ignore_patterns))
        {
            continue;
        }
        let Some((bytes, truncated)) =
            read_confined_repo_file_bytes_capped(&root, rel, MAX_UNTRACKED_SCAN_BYTES)
        else {
            continue;
        };
        scan_capped_blob_for_secrets(rel, &bytes, truncated, &mut seen_file_line, &mut findings);
    }

    Ok(StagedSecretsReport {
        repo_path: root.display().to_string(),
        mode,
        scanned_files,
        skipped_ignored_files,
        findings,
    })
}

