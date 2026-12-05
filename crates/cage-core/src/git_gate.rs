use crate::audit::Severity;
use crate::guard::{append_guard_event, scan_secret_dlp_hits, GuardDecision, GuardEvent};
use crate::skills_guard::{audit_repo_trust, RepoTrustFinding};
use crate::{CageError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedSecretFinding {
    pub file: String,
    pub line: usize,
    pub rule_id: String,
    pub label: String,
    pub severity: Severity,
    pub masked_preview: String,
    pub kind: String, // "secret_diff" | "forbidden_file" | "pem_block"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedSecretsReport {
    pub repo_path: String,
    pub mode: String, // "staged" | "<base_ref>"
    pub scanned_files: usize,
    pub skipped_ignored_files: usize,
    pub findings: Vec<StagedSecretFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokenMemoryRef {
    pub doc_path: String,
    pub broken_target: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreCommitGateReport {
    pub repo_path: String,
    pub passed: bool,
    pub blocked_reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub secret_findings: Vec<StagedSecretFinding>,
    pub critical_trust_findings: Vec<RepoTrustFinding>,
    pub broken_memory_refs: Vec<BrokenMemoryRef>,
    pub latency_ms: u64,
}

fn is_lockfile(path: &str) -> bool {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    matches!(
        fname,
        "Cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "poetry.lock"
            | "Pipfile.lock"
            | "Gemfile.lock"
            | "composer.lock"
            | "go.sum"
            | "bun.lockb"
            | "bun.lock"
    )
}

pub(crate) fn is_forbidden_credential_file(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    let fname = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&lower);
    if (fname == ".env" || fname.starts_with(".env."))
        && !fname.contains("example")
        && !fname.contains("sample")
        && !fname.contains("template")
        && !fname.contains("schema")
    {
        return Some("真实 .env 环境变量文件");
    }
    if lower.ends_with(".claude/settings.local.json") || fname == "settings.local.json" {
        return Some(".claude/settings.local.json 本地权限配置");
    }
    if matches!(fname, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | ".netrc") {
        return Some("私钥或明文认证文件");
    }
    if (fname.ends_with(".pem")
        || fname.ends_with(".key")
        || fname.ends_with(".p12")
        || fname.ends_with(".pfx"))
        && !lower.contains("test")
        && !lower.contains("fixture")
        && !lower.contains("example")
    {
        return Some("私钥或证书文件");
    }
    None
}

fn load_cageignore_patterns(root: &Path) -> Vec<String> {
    use std::io::Read;
    const MAX_CAGEIGNORE_BYTES: u64 = 64 * 1024;
    let p = root.join(".cageignore");
    let Ok(meta) = fs::symlink_metadata(&p) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CAGEIGNORE_BYTES {
        return Vec::new();
    }
    let Ok(f) = fs::File::open(&p) else {
        return Vec::new();
    };
    let mut raw = String::new();
    if f.take(MAX_CAGEIGNORE_BYTES + 1)
        .read_to_string(&mut raw)
        .is_err()
        || raw.len() as u64 > MAX_CAGEIGNORE_BYTES
    {
        return Vec::new();
    }
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.trim_start_matches("./").to_string())
        // Never allow catch-all wildcard patterns (`*`, `**`, `**/*`, `/*`) to disable secret scanning
        .filter(|l| {
            let stripped = l.trim_matches(|c| matches!(c, '*' | '/' | '.'));
            !stripped.is_empty()
        })
        .collect()
}

fn matches_cageignore(path: &str, patterns: &[String]) -> bool {
    let clean = path.trim_start_matches("./");
    for pat in patterns {
        if let Some(dir) = pat.strip_suffix('/') {
            if clean == dir || clean.starts_with(&format!("{dir}/")) {
                return true;
            }
        } else if let Some(ext) = pat.strip_prefix('*') {
            if clean.ends_with(ext) {
                return true;
            }
        } else if pat.contains('*') {
            let parts: Vec<&str> = pat.split('*').collect();
            let mut rest = clean;
            let mut ok = true;
            for (idx, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    continue;
                }
                if idx == 0 {
                    if let Some(r) = rest.strip_prefix(part) {
                        rest = r;
                    } else {
                        ok = false;
                        break;
                    }
                } else if let Some(pos) = rest.find(part) {
                    rest = &rest[pos + part.len()..];
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
        } else if clean == pat || clean.starts_with(&format!("{pat}/")) {
            return true;
        }
    }
    false
}

fn parse_hunk_header(header: &str) -> (usize, usize, usize) {
    // Format: `@@ -old_start[,old_count] +new_start[,new_count] @@`
    let mut old_count = 1usize;
    let mut new_start = 1usize;
    let mut new_count = 1usize;
    if let Some(rest) = header.strip_prefix("@@ ") {
        let mut parts = rest.split_whitespace();
        if let Some(old_part) = parts.next().and_then(|s| s.strip_prefix('-')) {
            if let Some((_, cnt)) = old_part.split_once(',') {
                if let Ok(n) = cnt.parse::<usize>() {
                    old_count = n;
                }
            }
        }
        if let Some(new_part) = parts.next().and_then(|s| s.strip_prefix('+')) {
            if let Some((st, cnt)) = new_part.split_once(',') {
                if let Ok(n) = st.parse::<usize>() {
                    new_start = n;
                }
                if let Ok(n) = cnt.parse::<usize>() {
                    new_count = n;
                }
            } else if let Ok(n) = new_part.parse::<usize>() {
                new_start = n;
            }
        }
    }
    (old_count, new_start, new_count)
}

fn is_repo_trust_sensitive_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == ".mcp.json"
        || lower == "agents.md"
        || lower == "claude.md"
        || lower == "gemini.md"
        || lower == ".cursorrules"
        || lower == ".windsurfrules"
        || lower == ".github/copilot-instructions.md"
        || lower.starts_with(".claude/settings")
        || lower.starts_with(".claude/commands/")
        || lower.starts_with(".claude/rules/")
        || lower.starts_with(".claude/skills/")
        || lower.starts_with(".agents/skills/")
        || lower.starts_with(".codex/skills/")
        || lower.starts_with(".cursor/rules/")
        || lower.starts_with(".git/hooks/")
}

/// Scan staged index diff (or `base_ref...HEAD`) for leaked API keys, tokens, DB URIs,
/// multi-line PEM private keys, and forbidden credential files.
/// Respects inline `cage-allow-secret` opt-out comments and `.cageignore` patterns.
pub fn scan_git_diff_secrets(
    repo_path: &str,
    staged_only: bool,
    base_ref: Option<&str>,
) -> Result<StagedSecretsReport> {
    let root = fs::canonicalize(repo_path).unwrap_or_else(|_| PathBuf::from(repo_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            root.display()
        )));
    }
    let ignore_patterns = load_cageignore_patterns(&root);

    let (mode, name_status_args, diff_args): (String, Vec<String>, Vec<String>) =
        if let Some(base) = base_ref.map(str::trim).filter(|s| !s.is_empty()) {
            if base.starts_with('-') || base.contains('\n') || base.contains('\r') {
                return Err(CageError::SafetyBlocked("非法的 Git 基准分支名称".into()));
            }
            let range = format!("{base}...HEAD");
            (
                base.to_string(),
                vec![
                    "-c".into(),
                    "core.quotePath=false".into(),
                    "diff".into(),
                    "--name-status".into(),
                    "-M".into(),
                    range.clone(),
                    "--".into(),
                ],
                vec![
                    "-c".into(),
                    "core.quotePath=false".into(),
                    "diff".into(),
                    "--unified=0".into(),
                    "--no-color".into(),
                    "--no-ext-diff".into(),
                    "-M".into(),
                    range,
                    "--".into(),
                ],
            )
        } else if staged_only {
            (
                "staged".to_string(),
                vec![
                    "-c".into(),
                    "core.quotePath=false".into(),
                    "diff".into(),
                    "--cached".into(),
                    "--name-status".into(),
                    "-M".into(),
                ],
                vec![
                    "-c".into(),
                    "core.quotePath=false".into(),
                    "diff".into(),
                    "--cached".into(),
                    "--unified=0".into(),
                    "--no-color".into(),
                    "--no-ext-diff".into(),
                    "--no-textconv".into(),
                    "-M".into(),
                ],
            )
        } else {
            let has_head = Command::new("git")
                .current_dir(&root)
                .args(["rev-parse", "--verify", "HEAD"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if has_head {
                (
                    "worktree".to_string(),
                    vec![
                        "-c".into(),
                        "core.quotePath=false".into(),
                        "diff".into(),
                        "HEAD".into(),
                        "--name-status".into(),
                        "-M".into(),
                    ],
                    vec![
                        "-c".into(),
                        "core.quotePath=false".into(),
                        "diff".into(),
                        "HEAD".into(),
                        "--unified=0".into(),
                        "--no-color".into(),
                        "--no-ext-diff".into(),
                        "--no-textconv".into(),
                        "-M".into(),
                    ],
                )
            } else {
                (
                    "staged".to_string(),
                    vec![
                        "-c".into(),
                        "core.quotePath=false".into(),
                        "diff".into(),
                        "--cached".into(),
                        "--name-status".into(),
                        "-M".into(),
                    ],
                    vec![
                        "-c".into(),
                        "core.quotePath=false".into(),
                        "diff".into(),
                        "--cached".into(),
                        "--unified=0".into(),
                        "--no-color".into(),
                        "--no-ext-diff".into(),
                        "--no-textconv".into(),
                        "-M".into(),
                    ],
                )
            }
        };

    let ns_out = Command::new("git")
        .current_dir(&root)
        .args(&name_status_args)
        .output()?;
    if !ns_out.status.success() {
        return Err(CageError::Command(format!(
            "读取 Git 改动列表失败：{}",
            String::from_utf8_lossy(&ns_out.stderr).trim()
        )));
    }

    let mut findings: Vec<StagedSecretFinding> = Vec::new();
    let mut scanned_files = 0usize;
    let mut skipped_ignored_files = 0usize;
    let mut active_files: HashSet<String> = HashSet::new();

    for line in String::from_utf8_lossy(&ns_out.stdout).lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 2 {
            continue;
        }
        let st = parts[0].chars().next().unwrap_or('M');
        if st == 'D' {
            continue;
        }
        let path = parts.last().copied().unwrap_or("").trim().to_string();
        if path.is_empty() {
            continue;
        }
        // Forbidden credential files (`.env`, private keys) can NEVER be suppressed by `.cageignore`
        if let Some(label) = is_forbidden_credential_file(&path) {
            if active_files.insert(path.clone()) {
                scanned_files += 1;
            }
            findings.push(StagedSecretFinding {
                file: path,
                line: 1,
                rule_id: "CAGE-GATE-FILE".into(),
                label: label.into(),
                severity: Severity::Critical,
                masked_preview: "[FORBIDDEN_FILE]".into(),
                kind: "forbidden_file".into(),
            });
            continue;
        }
        if is_lockfile(&path) || matches_cageignore(&path, &ignore_patterns) {
            skipped_ignored_files += 1;
            continue;
        }
        if active_files.insert(path.clone()) {
            scanned_files += 1;
        }
    }

    // In working-tree mode (`!staged_only && base_ref.is_none()`), also inspect untracked non-ignored files
    // for forbidden credential files (`.env`, private keys) and leaked secrets.
    let mut untracked_secret_files: Vec<String> = Vec::new();
    if !staged_only && base_ref.is_none() {
        if let Ok(st_out) = Command::new("git")
            .current_dir(&root)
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
                        findings.push(StagedSecretFinding {
                            file: path,
                            line: 1,
                            rule_id: "CAGE-GATE-FILE".into(),
                            label: label.into(),
                            severity: Severity::Critical,
                            masked_preview: "[FORBIDDEN_FILE]".into(),
                            kind: "forbidden_file".into(),
                        });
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

    let diff_out = Command::new("git")
        .current_dir(&root)
        .args(&diff_args)
        .output()?;
    if !diff_out.status.success() {
        return Err(CageError::Command(format!(
            "读取 Git Diff 失败：{}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        )));
    }

    let mut seen_file_line: HashSet<(String, usize, String)> = HashSet::new();
    scan_diff_text_secrets(
        &String::from_utf8_lossy(&diff_out.stdout),
        &ignore_patterns,
        &mut seen_file_line,
        &mut findings,
    );

    // Scan newly created untracked text files when scanning working tree (`!staged_only && base_ref.is_none()`)
    for rel in untracked_secret_files {
        let full = root.join(&rel);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 512 * 1024 {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&full) else {
            continue;
        };
        let mut pem_open = false;
        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            if line.contains("cage-allow-secret") || line.contains("cage-ignore") {
                continue;
            }
            if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") { // cage-allow-secret
                pem_open = true;
                if seen_file_line.insert((rel.clone(), line_no, "CAGE-011".into())) {
                    findings.push(StagedSecretFinding {
                        file: rel.clone(),
                        line: line_no,
                        rule_id: "CAGE-011".into(),
                        label: "PEM Private Key".into(),
                        severity: Severity::Critical,
                        masked_preview: "[REDACTED:PEM_PRIVATE_KEY]".into(),
                        kind: "pem_block".into(),
                    });
                }
                continue;
            }
            if pem_open {
                if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                    pem_open = false;
                }
                continue;
            }
            for hit in scan_secret_dlp_hits(line) {
                if seen_file_line.insert((rel.clone(), line_no, hit.rule_id.clone())) {
                    let sev = if hit.rule_id == "CAGE-010" || hit.rule_id == "CAGE-011" {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    findings.push(StagedSecretFinding {
                        file: rel.clone(),
                        line: line_no,
                        rule_id: hit.rule_id,
                        label: hit.label,
                        severity: sev,
                        masked_preview: hit.masked_preview,
                        kind: "secret_diff".into(),
                    });
                }
            }
        }
    }

    Ok(StagedSecretsReport {
        repo_path: root.display().to_string(),
        mode,
        scanned_files,
        skipped_ignored_files,
        findings,
    })
}

pub(crate) fn scan_diff_text_secrets(
    diff_text: &str,
    ignore_patterns: &[String],
    seen_file_line: &mut HashSet<(String, usize, String)>,
    findings: &mut Vec<StagedSecretFinding>,
) {
    let mut cur_file = String::new();
    let mut skip_cur_file = false;
    let mut cur_line = 0usize;
    let mut hunk_old_rem = 0usize;
    let mut hunk_new_rem = 0usize;
    let mut in_pem_block = false;

    for raw_line in diff_text.lines() {
        let in_hunk = hunk_old_rem > 0 || hunk_new_rem > 0;
        if !in_hunk {
            if let Some(rest) = raw_line.strip_prefix("+++ ") {
                in_pem_block = false;
                if rest == "/dev/null" {
                    cur_file.clear();
                    skip_cur_file = true;
                } else {
                    let p = rest
                        .strip_prefix("b/")
                        .unwrap_or(rest)
                        .trim_matches('"')
                        .to_string();
                    skip_cur_file = is_lockfile(&p)
                        || (is_forbidden_credential_file(&p).is_none()
                            && matches_cageignore(&p, ignore_patterns));
                    cur_file = p;
                }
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

            if added.contains("cage-allow-secret") || added.contains("cage-ignore") {
                continue;
            }

            if added.contains("-----BEGIN ") && added.contains("PRIVATE KEY-----") {
                in_pem_block = true;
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
                continue;
            }
            if in_pem_block {
                if added.contains("-----END ") && added.contains("PRIVATE KEY-----") {
                    in_pem_block = false;
                }
                continue;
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
    let root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let ignore_patterns = load_cageignore_patterns(&root);

    let has_head = Command::new("git")
        .current_dir(&root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let mode = base_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if has_head { "HEAD" } else { "working-tree" })
        .to_string();

    let mut diff_texts: Vec<String> = Vec::new();
    if let Some(base) = base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        let out = Command::new("git")
            .current_dir(&root)
            .args([
                "-c",
                "core.quotePath=false",
                "diff",
                "--unified=0",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "-M",
                base,
                "--",
            ])
            .output()?;
        if out.status.success() {
            diff_texts.push(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    } else if has_head {
        let out = Command::new("git")
            .current_dir(&root)
            .args([
                "-c",
                "core.quotePath=false",
                "diff",
                "--unified=0",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "-M",
                "HEAD",
                "--",
            ])
            .output()?;
        if out.status.success() {
            diff_texts.push(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    } else {
        for sub in [
            vec!["-c", "core.quotePath=false", "diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "-M"],
            vec!["-c", "core.quotePath=false", "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "-M"],
        ] {
            let out = Command::new("git").current_dir(&root).args(&sub).output()?;
            if out.status.success() {
                diff_texts.push(String::from_utf8_lossy(&out.stdout).into_owned());
            }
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
        if is_lockfile(path) || matches_cageignore(path, &ignore_patterns) {
            skipped_ignored_files += 1;
            continue;
        }
        if active_files.insert(path.clone()) {
            scanned_files += 1;
        }
        if let Some(label) = is_forbidden_credential_file(path) {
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
        }
    }

    for dt in &diff_texts {
        scan_diff_text_secrets(dt, &ignore_patterns, &mut seen_file_line, &mut findings);
    }

    // Scan untracked text files
    for rel in untracked_files {
        if rel.is_empty() || is_lockfile(rel) || matches_cageignore(rel, &ignore_patterns) {
            continue;
        }
        let full = root.join(rel);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&full) else {
            continue;
        };
        let slice = &bytes[..bytes.len().min(512 * 1024)];
        if slice[..slice.len().min(8192)].contains(&0) {
            continue;
        }
        let text = String::from_utf8_lossy(slice);
        let mut in_pem_block = false;
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            if line.contains("cage-allow-secret") || line.contains("cage-ignore") {
                continue;
            }
            if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") { // cage-allow-secret
                in_pem_block = true;
                if seen_file_line.insert((rel.clone(), line_no, "CAGE-011".into())) {
                    findings.push(StagedSecretFinding {
                        file: rel.clone(),
                        line: line_no,
                        rule_id: "CAGE-011".into(),
                        label: "PEM Private Key".into(),
                        severity: Severity::Critical,
                        masked_preview: "[REDACTED:PEM_PRIVATE_KEY]".into(),
                        kind: "pem_block".into(),
                    });
                }
                continue;
            }
            if in_pem_block {
                if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                    in_pem_block = false;
                }
                continue;
            }
            for hit in scan_secret_dlp_hits(line) {
                if seen_file_line.insert((rel.clone(), line_no, hit.rule_id.clone())) {
                    let sev = if hit.rule_id == "CAGE-010" || hit.rule_id == "CAGE-011" {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    findings.push(StagedSecretFinding {
                        file: rel.clone(),
                        line: line_no,
                        rule_id: hit.rule_id,
                        label: hit.label,
                        severity: sev,
                        masked_preview: hit.masked_preview,
                        kind: "secret_diff".into(),
                    });
                }
            }
        }
    }

    Ok(StagedSecretsReport {
        repo_path: root.display().to_string(),
        mode,
        scanned_files,
        skipped_ignored_files,
        findings,
    })
}

fn scan_fast_broken_memory_refs(root: &Path, deleted_or_renamed: &[String]) -> Vec<BrokenMemoryRef> {
    if deleted_or_renamed.is_empty() {
        return Vec::new();
    }
    let targets: Vec<String> = deleted_or_renamed
        .iter()
        .map(|s| s.trim_start_matches("./").to_ascii_lowercase())
        .filter(|s| s.len() >= 4)
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }

    let mut doc_paths: Vec<(String, PathBuf)> = Vec::new();
    for single in [
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "PROJECT_MEMORY.md",
        "MEMORY.md",
        "LESSONS.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".github/copilot-instructions.md",
    ] {
        let p = root.join(single);
        if p.is_file() {
            doc_paths.push((single.into(), p));
        }
    }
    for rules_sub in [".cursor/rules", ".agent/rules"] {
        let rules_dir = root.join(rules_sub);
        if let Ok(rd) = fs::read_dir(&rules_dir) {
            for ent in rd.flatten().take(30) {
                let p = ent.path();
                if p.is_file() {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap_or(&p)
                        .display()
                        .to_string();
                    doc_paths.push((rel, p));
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for (rel, p) in doc_paths {
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let mut in_code_fence = false;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("```") {
                in_code_fence = !in_code_fence;
                continue;
            }
            if in_code_fence || trimmed.is_empty() {
                continue;
            }
            // Align with memory.rs: skip lines explicitly documenting removal/migration of a path (FM-7).
            if crate::memory::describes_expected_absent_path_pub(trimmed) {
                continue;
            }
            let lower_line = trimmed.to_ascii_lowercase();
            for tgt in &targets {
                if lower_line.contains(tgt) && seen.insert((rel.clone(), tgt.clone())) {
                    out.push(BrokenMemoryRef {
                        doc_path: rel.clone(),
                        broken_target: tgt.clone(),
                        reason: format!("{rel} 仍引用了已删除或重命名的 `{tgt}`"),
                    });
                }
            }
        }
    }
    out
}

/// Fast pre-commit guardrail gate (<200ms budget):
/// - Always hard-blocks staged secrets, multi-line PEMs, forbidden credential files, and Critical repo-trust poisoning.
/// - Checks staged deleted/renamed files for broken memory-doc references (warns by default, hard-blocks when `fail_on_broken_memory == true`).
pub fn run_pre_commit_gate(
    repo_path: &str,
    fail_on_broken_memory: bool,
) -> Result<PreCommitGateReport> {
    let t0 = std::time::Instant::now();
    let root = fs::canonicalize(repo_path).unwrap_or_else(|_| PathBuf::from(repo_path));
    let secrets = scan_git_diff_secrets(&root.display().to_string(), true, None)?;

    // Inspect staged file statuses for repo-trust targets & deleted/renamed paths
    let ns_out = Command::new("git")
        .current_dir(&root)
        .args(["-c", "core.quotePath=false", "diff", "--cached", "--name-status", "-M"])
        .output()?;
    let mut touches_trust_file = false;
    let mut deleted_or_renamed: Vec<String> = Vec::new();
    if ns_out.status.success() {
        for line in String::from_utf8_lossy(&ns_out.stdout).lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 2 {
                continue;
            }
            let st = parts[0].chars().next().unwrap_or('M');
            let new_p = parts.last().copied().unwrap_or("").trim();
            if st != 'D' && is_repo_trust_sensitive_path(new_p) {
                touches_trust_file = true;
            }
            if st == 'D' || (st == 'R' && parts.len() >= 3) {
                deleted_or_renamed.push(parts[1].trim().to_string());
            }
        }
    }

    let critical_trust_findings: Vec<RepoTrustFinding> = if touches_trust_file {
        audit_repo_trust(&root.display().to_string())
            .map(|r| {
                r.findings
                    .into_iter()
                    .filter(|f| f.severity == Severity::Critical)
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let broken_memory_refs = scan_fast_broken_memory_refs(&root, &deleted_or_renamed);

    let mut blocked_reasons: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if !secrets.findings.is_empty() {
        blocked_reasons.push(format!(
            "暂存区检测到 {} 项敏感密钥或禁止提交文件",
            secrets.findings.len()
        ));
    }
    if !critical_trust_findings.is_empty() {
        blocked_reasons.push(format!(
            "暂存区触及仓库信任配置并命中 {} 项严重风险",
            critical_trust_findings.len()
        ));
    }
    if !broken_memory_refs.is_empty() {
        let msg = format!(
            "发现 {} 处记忆文档断链引用（删除/重命名文件后未同步更新）",
            broken_memory_refs.len()
        );
        if fail_on_broken_memory {
            blocked_reasons.push(msg);
        } else {
            warnings.push(msg);
        }
    }

    let passed = blocked_reasons.is_empty();
    if !passed {
        let excerpt = secrets
            .findings
            .first()
            .map(|f| format!("{}:{} ({})", f.file, f.line, f.label))
            .or_else(|| critical_trust_findings.first().map(|f| f.title.clone()))
            .unwrap_or_else(|| root.display().to_string());
        let _ = append_guard_event(&GuardEvent {
            timestamp: Utc::now(),
            tool_name: "Git:pre-commit".into(),
            decision: GuardDecision::Block,
            rule_id: Some("CAGE-GATE".into()),
            reason: blocked_reasons.join("；"),
            excerpt,
        });
    }

    Ok(PreCommitGateReport {
        repo_path: root.display().to_string(),
        passed,
        blocked_reasons,
        warnings,
        secret_findings: secrets.findings,
        critical_trust_findings,
        broken_memory_refs,
        latency_ms: t0.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_sync::{
        get_pre_commit_git_hook_status, install_pre_commit_git_hook, uninstall_pre_commit_git_hook,
    };

    #[test]
    fn scans_staged_secrets_pem_forbidden_files_allow_optout_and_broken_refs() {
        let root = std::env::temp_dir().join(format!("cage_git_gate_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();

        let git = |args: &[&str]| {
            let st = Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);

        fs::write(root.join("AGENTS.md"), "# Rules\n- Keep `src/old.rs` clean.\n").unwrap();
        fs::write(root.join("src/old.rs"), "pub fn old() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        // 1. Stage secret + PEM + .env + allowed fixture + rename old.rs -> new.rs
        let fake_sk = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWx123456");
        let fake_ok = format!("{}{}", "sk-proj-", "FixtureAllowedToken1234567890abcd");
        fs::write(
            root.join("src/leak.rs"),
            format!(
                "const A: &str = \"{fake_sk}\";\nconst B: &str = \"{fake_ok}\"; // cage-allow-secret\nconst P: &str = \"-----BEGIN RSA PRIVATE KEY-----\\nMIIEFAKEBODY\\n-----END RSA PRIVATE KEY-----\";\n"
            ),
        )
        .unwrap();
        fs::write(root.join(".env"), "SECRET_KEY=topsecret1234567890\n").unwrap();
        fs::write(root.join(".cageignore"), "ignored_dir/\n").unwrap();
        fs::create_dir_all(root.join("ignored_dir")).unwrap();
        fs::write(root.join("ignored_dir/fixture.txt"), format!("KEY={fake_sk}\n")).unwrap();
        git(&["mv", "src/old.rs", "src/new.rs"]);
        git(&["add", "src/leak.rs", ".env", ".cageignore", "ignored_dir/fixture.txt"]);

        let rep = scan_git_diff_secrets(&root.display().to_string(), true, None).unwrap();
        assert!(
            rep.findings.iter().any(|f| f.file == "src/leak.rs" && f.rule_id == "CAGE-010"),
            "expected staged API key hit: {:?}",
            rep.findings
        );
        assert!(
            rep.findings.iter().any(|f| f.file == "src/leak.rs" && f.rule_id == "CAGE-011"),
            "expected staged PEM hit: {:?}",
            rep.findings
        );
        assert!(
            rep.findings.iter().any(|f| f.file == ".env" && f.kind == "forbidden_file"),
            "expected .env forbidden file hit: {:?}",
            rep.findings
        );
        assert!(
            !rep.findings.iter().any(|f| f.file == "src/leak.rs" && f.line == 2),
            "cage-allow-secret line must be exempted"
        );
        assert!(
            !rep.findings.iter().any(|f| f.file.starts_with("ignored_dir/")),
            ".cageignore dir must be skipped"
        );

        let gate = run_pre_commit_gate(&root.display().to_string(), false).unwrap();
        assert!(!gate.passed);
        assert!(
            gate.broken_memory_refs
                .iter()
                .any(|b| b.broken_target == "src/old.rs"),
            "expected broken memory ref for renamed src/old.rs: {:?}",
            gate.broken_memory_refs
        );

        // 2. Pre-commit hook install & uninstall preserves existing user hook
        let hook_dir = root.join(".git/hooks");
        fs::create_dir_all(&hook_dir).unwrap();
        fs::write(hook_dir.join("pre-commit"), "#!/bin/sh\necho user-hook\n").unwrap();
        let inst = install_pre_commit_git_hook(&root.display().to_string(), false, false).unwrap();
        assert!(inst.installed);
        let st = get_pre_commit_git_hook_status(&root.display().to_string()).unwrap();
        assert!(st.installed && st.has_other_hooks);
        let uninst = uninstall_pre_commit_git_hook(&root.display().to_string()).unwrap();
        assert!(!uninst.installed);
        let rem = fs::read_to_string(hook_dir.join("pre-commit")).unwrap();
        assert!(rem.contains("echo user-hook"));

        let _ = fs::remove_dir_all(&root);
    }
}
