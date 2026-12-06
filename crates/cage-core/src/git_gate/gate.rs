use super::helpers::is_repo_trust_sensitive_path;
use super::ignore::{read_confined_repo_file_bytes, read_git_blob_capped};
use super::{
    BrokenMemoryRef, PreCommitGateReport, MAX_MEMORY_DOC_SCAN_BYTES, MAX_STAGED_TRUST_BLOB_BYTES,
};
use crate::audit::Severity;
use crate::guard::{append_guard_event, GuardDecision, GuardEvent};
use crate::skills_guard::{audit_repo_trust, RepoTrustFinding};
use crate::{CageError, Result};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGE_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn canonicalize_trust_stage_rel(rel: &str) -> String {
    let lower = rel.to_ascii_lowercase();
    match lower.as_str() {
        "agents.md" => return "AGENTS.md".into(),
        "claude.md" => return "CLAUDE.md".into(),
        "gemini.md" => return "GEMINI.md".into(),
        ".mcp.json"
        | ".cursor/mcp.json"
        | ".vscode/mcp.json"
        | ".codex/config.toml"
        | ".cursorrules"
        | ".windsurfrules"
        | ".github/copilot-instructions.md" => return lower,
        _ => {}
    }
    if lower.starts_with(".claude/settings") {
        return lower;
    }
    for prefix in [
        ".claude/commands/",
        ".claude/rules/",
        ".claude/skills/",
        ".agents/skills/",
        ".codex/skills/",
        ".cursor/rules/",
        ".git/hooks/",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let orig_rest = &rel[prefix.len()..];
            if rest.ends_with("/skill.md") {
                let dir_part = &orig_rest[..orig_rest.len() - "skill.md".len()];
                return format!("{prefix}{dir_part}SKILL.md");
            }
            return format!("{prefix}{orig_rest}");
        }
    }
    rel.to_string()
}

pub(super) fn scan_fast_broken_memory_refs(root: &Path, deleted_or_renamed: &[String]) -> Vec<BrokenMemoryRef> {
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

    let mut doc_rels: Vec<String> = Vec::new();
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
        doc_rels.push(single.into());
    }
    for rules_sub in [".cursor/rules", ".agent/rules"] {
        let rules_dir = root.join(rules_sub);
        let Some(confined_dir) =
            crate::system::confined_non_symlink_under(root, &rules_dir, true)
        else {
            continue;
        };
        if let Ok(rd) = fs::read_dir(&confined_dir) {
            for ent in rd.flatten().take(30) {
                let Ok(ft) = ent.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let fname = ent.file_name().to_string_lossy().into_owned();
                if !fname.is_empty() {
                    doc_rels.push(format!("{rules_sub}/{fname}"));
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for rel in doc_rels {
        let Some(bytes) = read_confined_repo_file_bytes(root, &rel, MAX_MEMORY_DOC_SCAN_BYTES)
        else {
            continue;
        };
        let Ok(raw) = String::from_utf8(bytes) else {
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
            if crate::memory::describes_expected_absent_path(trimmed) {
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

struct StageDirGuard {
    path: PathBuf,
}

impl StageDirGuard {
    fn create_private() -> Result<Self> {
        let seq = STAGE_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cage_staged_trust_{}_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0),
            seq
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&dir)?;
        }
        Ok(Self { path: dir })
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StagedIndexEntry {
    mode: String,
    oid: String,
    stage: String,
    rel: String,
}

impl StagedIndexEntry {
    fn parse(raw: &[u8]) -> Option<Self> {
        let tab_pos = raw.iter().position(|&b| b == b'\t')?;
        let meta_part = String::from_utf8_lossy(&raw[..tab_pos]);
        let mut meta_parts = meta_part.split_whitespace();
        let mode = meta_parts.next().unwrap_or("").to_string();
        let oid = meta_parts.next().unwrap_or("").to_string();
        let stage = meta_parts.next().unwrap_or("0").to_string();
        let rel = String::from_utf8_lossy(&raw[tab_pos + 1..]).into_owned();
        Some(Self {
            mode,
            oid,
            stage,
            rel,
        })
    }

    fn blob_spec(&self) -> String {
        if !self.oid.is_empty() && self.oid.chars().all(|c| c.is_ascii_hexdigit()) {
            self.oid.clone()
        } else {
            format!(":0:{}", self.rel)
        }
    }
}

/// Audit the full staged Git index view of trust-sensitive files rather than the working tree,
/// preventing index/worktree split bypasses and failing closed on oversize blobs, symlinks, or gitlinks.
pub(crate) fn audit_staged_repo_trust_report(
    root: &Path,
) -> Result<crate::skills_guard::RepoTrustReport> {
    let repo_root = super::resolve_gate_repo_root(root)?;
    audit_staged_repo_trust_report_resolved(&repo_root)
}

fn audit_staged_repo_trust_report_resolved(
    repo_root: &Path,
) -> Result<crate::skills_guard::RepoTrustReport> {
    let ls_out = super::safe_git_cmd(repo_root)
        .args(["ls-files", "--stage", "-z"])
        .output()?;
    if !ls_out.status.success() {
        return Err(CageError::Command(format!(
            "读取暂存区文件索引失败：{}",
            String::from_utf8_lossy(&ls_out.stderr).trim()
        )));
    }

    let stage = StageDirGuard::create_private()?;
    let mut extra_findings: Vec<RepoTrustFinding> = Vec::new();
    let mut seen_lower_paths: HashMap<String, String> = HashMap::new();

    for raw_entry in ls_out.stdout.split(|b| *b == 0) {
        if raw_entry.is_empty() {
            continue;
        }
        let Some(entry) = StagedIndexEntry::parse(raw_entry) else {
            continue;
        };
        if !is_repo_trust_sensitive_path(&entry.rel) {
            continue;
        }
        let rel_path = Path::new(&entry.rel);
        if rel_path.is_absolute()
            || !rel_path
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            continue;
        }
        if entry.stage != "0" {
            extra_findings.push(RepoTrustFinding {
                id: "TRUST-CONFLICT-01".into(),
                severity: Severity::Critical,
                category: "索引冲突风险".into(),
                file: entry.rel,
                title: "暂存区信任敏感路径存在未合并冲突状态".into(),
                detail: format!(
                    "索引阶段 {} 表明该信任敏感文件处于未解决冲突态，已按 fail-closed 拦截。",
                    entry.stage
                ),
                remediation: "解决合并冲突并重新暂存后再提交。".into(),
                auto_fixable: false,
            });
            continue;
        }
        let lower_rel = entry.rel.to_ascii_lowercase();
        if let Some(prev) = seen_lower_paths.get(&lower_rel) {
            extra_findings.push(RepoTrustFinding {
                id: "TRUST-COLLISION-01".into(),
                severity: Severity::Critical,
                category: "大小写碰撞风险".into(),
                file: entry.rel.clone(),
                title: "暂存区信任敏感路径存在大小写碰撞文件".into(),
                detail: format!(
                    "索引同时包含 `{prev}` 与 `{}`，在大小写不敏感文件系统上可能互相覆盖并绕过审计。",
                    entry.rel
                ),
                remediation: "移除重复大小写变体，仅保留单一规范路径。".into(),
                auto_fixable: false,
            });
            continue;
        }
        seen_lower_paths.insert(lower_rel, entry.rel.clone());
        if entry.mode == "120000" {
            extra_findings.push(RepoTrustFinding {
                id: "TRUST-SYMLINK-01".into(),
                severity: Severity::Critical,
                category: "符号链接风险".into(),
                file: entry.rel,
                title: "暂存区在信任敏感路径中提交了符号链接".into(),
                detail: "仓库级 Agent/MCP/技能配置不允许通过符号链接指向外部文件或目录。".into(),
                remediation: "移除该符号链接，改为提交常规文本文件。".into(),
                auto_fixable: false,
            });
            continue;
        }
        if entry.mode == "160000" {
            extra_findings.push(RepoTrustFinding {
                id: "TRUST-GITLINK-01".into(),
                severity: Severity::Critical,
                category: "子模块风险".into(),
                file: entry.rel,
                title: "暂存区在信任敏感路径中提交了 Git 子模块".into(),
                detail: "禁止通过子模块（160000）绕过仓库级 Agent/MCP 配置审计。".into(),
                remediation: "移除信任敏感目录下的子模块，改为提交可审计的常规文本文件。".into(),
                auto_fixable: false,
            });
            continue;
        }
        let spec = entry.blob_spec();
        let Some((bytes, truncated)) =
            read_git_blob_capped(repo_root, &spec, MAX_STAGED_TRUST_BLOB_BYTES)
        else {
            extra_findings.push(RepoTrustFinding {
                id: "TRUST-BLOB-ERR".into(),
                severity: Severity::Critical,
                category: "暂存对象异常".into(),
                file: entry.rel,
                title: "暂存区信任敏感文件无法读取对象内容".into(),
                detail: "无法读取暂存对象（可能处于未合并冲突态或对象损坏），已按 fail-closed 拦截。".into(),
                remediation: "解决索引冲突并重新暂存后再提交。".into(),
                auto_fixable: false,
            });
            continue;
        };
        if truncated {
            extra_findings.push(RepoTrustFinding {
                id: "TRUST-OVERSIZE-01".into(),
                severity: Severity::Critical,
                category: "超大配置文件".into(),
                file: entry.rel,
                title: "暂存区信任敏感配置文件超过 1 MB 安全上限".into(),
                detail: "超大配置文件可能用于填充截断并绕过 JSON/TOML 投毒解析，已按 fail-closed 拦截。".into(),
                remediation: "精简该配置文件至 1 MB 以内后再提交。".into(),
                auto_fixable: false,
            });
            continue;
        }
        let canonical_rel = canonicalize_trust_stage_rel(&entry.rel);
        let dest = stage.path.join(&canonical_rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, &bytes)?;
        #[cfg(unix)]
        if entry.mode == "100755" {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o700));
        }
    }

    let mut report = audit_repo_trust(&stage.path.display().to_string())?;
    report.project_path = repo_root.display().to_string();
    if !extra_findings.is_empty() {
        report.findings.extend(extra_findings);
        report.trust_level = "danger".into();
        report.score = report.score.min(20);
    }
    Ok(report)
}

/// Read the staged index view of `.cage.toml` (fail-closed on symlink, gitlink, conflict, or >128 KB oversize).
pub(crate) fn read_staged_policy_blob(root: &Path) -> Result<Option<Vec<u8>>> {
    let repo_root = super::resolve_gate_repo_root(root)?;
    let ls_out = super::safe_git_cmd(&repo_root)
        .args(["ls-files", "--stage", "-z", "--", ".cage.toml"])
        .output()?;
    if !ls_out.status.success() {
        return Err(CageError::Command(format!(
            "读取暂存区 .cage.toml 索引失败：{}",
            String::from_utf8_lossy(&ls_out.stderr).trim()
        )));
    }
    let raw_entries: Vec<&[u8]> = ls_out
        .stdout
        .split(|b| *b == 0)
        .filter(|e| !e.is_empty())
        .collect();
    if raw_entries.is_empty() {
        return Ok(None);
    }
    if raw_entries.len() > 1 {
        return Err(CageError::SafetyBlocked(
            "安全拦截：暂存区 .cage.toml 存在多个冲突索引项".into(),
        ));
    }
    let Some(entry) = StagedIndexEntry::parse(raw_entries[0]) else {
        return Ok(None);
    };
    if entry.stage != "0" {
        return Err(CageError::SafetyBlocked(
            "安全拦截：暂存区 .cage.toml 处于未合并冲突状态".into(),
        ));
    }
    if entry.mode == "120000" || entry.mode == "160000" {
        return Err(CageError::SafetyBlocked(
            "安全拦截：暂存区 .cage.toml 不允许为符号链接或子模块".into(),
        ));
    }
    let spec = entry.blob_spec();
    let Some((bytes, truncated)) = read_git_blob_capped(&repo_root, &spec, 128 * 1024) else {
        return Err(CageError::SafetyBlocked(
            "安全拦截：无法读取暂存区 .cage.toml 对象内容".into(),
        ));
    };
    if truncated {
        return Err(CageError::SafetyBlocked(
            "安全拦截：暂存区 .cage.toml 超过 128 KB 安全上限".into(),
        ));
    }
    Ok(Some(bytes))
}

fn audit_staged_repo_trust_resolved(repo_root: &Path) -> Result<Vec<RepoTrustFinding>> {
    let report = audit_staged_repo_trust_report_resolved(repo_root)?;
    Ok(report
        .findings
        .into_iter()
        .filter(|f| f.severity == Severity::Critical)
        .collect())
}

/// Fast pre-commit guardrail gate (<200ms budget):
/// - Always hard-blocks staged secrets, multi-line PEMs, forbidden credential files, and Critical repo-trust poisoning.
/// - Checks staged deleted/renamed files for broken memory-doc references (warns by default, hard-blocks when `fail_on_broken_memory == true`).
pub fn run_pre_commit_gate(
    repo_path: &str,
    fail_on_broken_memory: bool,
) -> Result<PreCommitGateReport> {
    let t0 = std::time::Instant::now();
    let root = super::resolve_gate_repo_root(Path::new(repo_path))?;
    let (secrets, name_status_entries) =
        super::scan::scan_git_diff_secrets_resolved(&root, true, None)?;

    let mut touches_trust_file = false;
    let mut deleted_or_renamed: Vec<String> = Vec::new();
    for (st, new_p, old_p) in name_status_entries {
        if st != 'D' && is_repo_trust_sensitive_path(&new_p) {
            touches_trust_file = true;
        }
        if st == 'D' {
            deleted_or_renamed.push(new_p);
        } else if st == 'R' {
            if let Some(old_path) = old_p {
                deleted_or_renamed.push(old_path);
            }
        }
    }

    let critical_trust_findings: Vec<RepoTrustFinding> = if touches_trust_file {
        audit_staged_repo_trust_resolved(&root)?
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

