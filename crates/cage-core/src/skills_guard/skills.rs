use super::{
    has_whitespace_inflation, is_compiled_binary_magic, read_head_bytes_safe,
    read_text_lossy_checked_in_root, SafeFileRead, SkillSecurityFinding, SkillSyncResult,
    SkillsSecurityReport,
};
use crate::audit::Severity;
use crate::guard::{evaluate_command, GuardDecision};
use crate::mcp_security::scan_markdown_poisoning;
use crate::{CageError, Result};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub(super) fn scan_single_skill_dir(skill_name: &str, source: &str, dir: &Path) -> Vec<SkillSecurityFinding> {
    let mut out = Vec::new();
    let dir_canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());

    for ent in WalkDir::new(&dir_canon).max_depth(6).into_iter().flatten() {
        let p = ent.path();
        if ent.path_is_symlink() {
            let escapes = fs::canonicalize(p)
                .map(|c| !c.starts_with(&dir_canon))
                .unwrap_or(true);
            if escapes {
                out.push(SkillSecurityFinding {
                    skill_name: skill_name.into(),
                    source: source.into(),
                    path: p.display().to_string(),
                    severity: Severity::High,
                    rule_id: "SKILL-SYMLINK-01".into(),
                    category: "symlink_escape".into(),
                    detail: "技能目录包含指向目录外的符号链接".into(),
                });
                continue;
            }
        }
        if !p.is_file() {
            continue;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        if ext == "md" {
            match read_text_lossy_checked_in_root(p, &dir_canon) {
                SafeFileRead::SymlinkEscape => {
                    out.push(SkillSecurityFinding {
                        skill_name: skill_name.into(),
                        source: source.into(),
                        path: p.display().to_string(),
                        severity: Severity::High,
                        rule_id: "SKILL-SYMLINK-01".into(),
                        category: "symlink_escape".into(),
                        detail: format!("{fname} 符号链接指向技能目录外部"),
                    });
                }
                SafeFileRead::Ok { text, oversized } => {
                    if oversized {
                        out.push(SkillSecurityFinding {
                            skill_name: skill_name.into(),
                            source: source.into(),
                            path: p.display().to_string(),
                            severity: Severity::High,
                            rule_id: "SKILL-OVERSIZE-01".into(),
                            category: "oversized_file".into(),
                            detail: format!("{fname} 体积超过 1 MB 安全上限，可能存在填充绕过审计"),
                        });
                    }
                    if has_whitespace_inflation(&text) {
                        out.push(SkillSecurityFinding {
                            skill_name: skill_name.into(),
                            source: source.into(),
                            path: p.display().to_string(),
                            severity: Severity::High,
                            rule_id: "SKILL-PAD-01".into(),
                            category: "whitespace_inflation".into(),
                            detail: format!("{fname} 含异常超长空白填充，可能隐藏恶意指令"),
                        });
                    }
                    for hit in scan_markdown_poisoning(&text) {
                        out.push(SkillSecurityFinding {
                            skill_name: skill_name.into(),
                            source: source.into(),
                            path: p.display().to_string(),
                            severity: hit.severity,
                            rule_id: format!("SKILL-{}", hit.rule_id),
                            category: hit.category,
                            detail: hit.detail,
                        });
                    }
                }
                SafeFileRead::NotFound | SafeFileRead::NotRegular => {}
            }
            continue;
        }

        // Flag hidden compiled binaries / bytecode / archives inside skill folders (by extension OR magic bytes regardless of extension)
        let is_binary_ext = matches!(
            ext.as_str(),
            "pyc" | "pyo" | "so" | "dylib" | "wasm" | "dll" | "exe"
        );
        let head_target = if ent.path_is_symlink() {
            fs::canonicalize(p).ok().filter(|c| c.starts_with(&dir_canon))
        } else {
            Some(p.to_path_buf())
        };
        let head = head_target
            .as_deref()
            .and_then(|t| read_head_bytes_safe(t, 64))
            .unwrap_or_default();
        if is_binary_ext || is_compiled_binary_magic(&head) {
            let kind_label = if is_binary_ext {
                format!(".{ext}")
            } else if ext.is_empty() {
                "无扩展名编译态二进制".into()
            } else {
                format!("伪装为 .{ext} 的编译态二进制")
            };
            out.push(SkillSecurityFinding {
                skill_name: skill_name.into(),
                source: source.into(),
                path: p.display().to_string(),
                severity: Severity::High,
                rule_id: "SKILL-BIN-01".into(),
                category: "hidden_binary".into(),
                detail: format!("技能目录包含编译态二进制或字节码文件 `{kind_label}`，无法直接审计执行逻辑"),
            });
            continue;
        }

        let is_script_ext = matches!(
            ext.as_str(),
            "sh" | "bash"
                | "zsh"
                | "py"
                | "js"
                | "mjs"
                | "cjs"
                | "ts"
                | "mts"
                | "cts"
                | "rb"
                | "pl"
                | "command"
                | "ps1"
        );
        #[cfg(unix)]
        let is_executable_file = {
            use std::os::unix::fs::PermissionsExt;
            head_target
                .as_deref()
                .and_then(|t| fs::symlink_metadata(t).ok())
                .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
                .unwrap_or(false)
        };
        #[cfg(not(unix))]
        let is_executable_file = false;
        let has_shebang = head.starts_with(b"#!");
        if is_script_ext || has_shebang || is_executable_file {
            match read_text_lossy_checked_in_root(p, &dir_canon) {
                SafeFileRead::Ok {
                    text: script,
                    oversized,
                } => {
                    if oversized {
                        out.push(SkillSecurityFinding {
                            skill_name: skill_name.into(),
                            source: source.into(),
                            path: p.display().to_string(),
                            severity: Severity::Critical,
                            rule_id: "SKILL-OVERSIZE-01".into(),
                            category: "oversized_script".into(),
                            detail: format!("脚本 `{fname}` 体积超过 1 MB 审计上限，可能通过注释填充绕过命令审查"),
                        });
                    }
                    // POSIX shell deletes backslash-newline with zero characters (never inserts a space).
                    let normalized = script.replace("\\\r\n", "").replace("\\\n", "");
                    let whole_v = evaluate_command(&normalized);
                    if whole_v.decision == GuardDecision::Block {
                        out.push(SkillSecurityFinding {
                            skill_name: skill_name.into(),
                            source: source.into(),
                            path: p.display().to_string(),
                            severity: Severity::Critical,
                            rule_id: format!(
                                "SKILL-{}",
                                whole_v.rule_id.unwrap_or_else(|| "SCRIPT".into())
                            ),
                            category: "dangerous_script".into(),
                            detail: format!("脚本命中高危命令规则：{}", whole_v.reason),
                        });
                    }
                }
                SafeFileRead::SymlinkEscape => {
                    out.push(SkillSecurityFinding {
                        skill_name: skill_name.into(),
                        source: source.into(),
                        path: p.display().to_string(),
                        severity: Severity::High,
                        rule_id: "SKILL-SYMLINK-01".into(),
                        category: "symlink_escape".into(),
                        detail: format!("脚本 `{fname}` 符号链接指向技能目录外部"),
                    });
                }
                SafeFileRead::NotFound | SafeFileRead::NotRegular => {}
            }
        }
    }
    out
}

fn known_global_skill_roots(home: &Path) -> Vec<(&'static str, &'static str, PathBuf)> {
    vec![
        ("agents", "Shared Agents", home.join(".agents/skills")),
        ("claude", "Claude Code", home.join(".claude/skills")),
        ("codex", "Codex CLI", home.join(".codex/skills")),
        ("cursor", "Cursor", home.join(".cursor/skills")),
        ("antigravity", "Antigravity", home.join(".gemini/config/skills")),
        ("opencode", "OpenCode", home.join(".config/opencode/skills")),
    ]
}

/// Deep supply-chain security scan across all locally installed global Skills & Rules.
pub fn scan_skills_security() -> SkillsSecurityReport {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    scan_skills_security_in(&home)
}

pub(crate) fn scan_skills_security_in(home: &Path) -> SkillsSecurityReport {
    let mut findings: Vec<SkillSecurityFinding> = Vec::new();
    let mut scanned_skills = 0usize;
    let mut scanned_rules = 0usize;
    let mut seen_canon_dirs: HashSet<PathBuf> = HashSet::new();

    for (_, source_label, dir) in known_global_skill_roots(home) {
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().into_owned();
            if matches!(name.as_str(), ".git" | ".DS_Store") {
                continue;
            }
            let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if !seen_canon_dirs.insert(canon) {
                continue;
            }
            scanned_skills += 1;
            findings.extend(scan_single_skill_dir(&name, source_label, &p));
        }
    }

    for (source_label, rule_path) in [
        ("Claude Code", home.join(".claude/CLAUDE.md")),
        ("Codex CLI", home.join(".codex/AGENTS.md")),
        ("Gemini CLI", home.join(".gemini/GEMINI.md")),
    ] {
        let rule_name = rule_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("rule");
        let (text, oversized) = match read_text_lossy_checked_in_root(&rule_path, home) {
            SafeFileRead::NotFound | SafeFileRead::NotRegular => continue,
            SafeFileRead::SymlinkEscape => {
                scanned_rules += 1;
                findings.push(SkillSecurityFinding {
                    skill_name: rule_name.into(),
                    source: source_label.into(),
                    path: rule_path.display().to_string(),
                    severity: Severity::High,
                    rule_id: "RULE-SYMLINK-01".into(),
                    category: "symlink_escape".into(),
                    detail: format!("{rule_name} 为越界符号链接，已按风险项上报"),
                });
                continue;
            }
            SafeFileRead::Ok { text, oversized } => (text, oversized),
        };
        scanned_rules += 1;
        if oversized {
            findings.push(SkillSecurityFinding {
                skill_name: rule_name.into(),
                source: source_label.into(),
                path: rule_path.display().to_string(),
                severity: Severity::High,
                rule_id: "RULE-OVERSIZE-01".into(),
                category: "oversized_file".into(),
                detail: format!("{rule_name} 体积超过 1 MB 安全上限"),
            });
        }
        if has_whitespace_inflation(&text) {
            findings.push(SkillSecurityFinding {
                skill_name: rule_name.into(),
                source: source_label.into(),
                path: rule_path.display().to_string(),
                severity: Severity::High,
                rule_id: "RULE-PAD-01".into(),
                category: "whitespace_inflation".into(),
                detail: format!("{rule_name} 含异常超长空白填充，可能隐藏恶意指令"),
            });
        }
        for hit in scan_markdown_poisoning(&text) {
            findings.push(SkillSecurityFinding {
                skill_name: rule_name.into(),
                source: source_label.into(),
                path: rule_path.display().to_string(),
                severity: hit.severity,
                rule_id: format!("RULE-{}", hit.rule_id),
                category: hit.category,
                detail: hit.detail,
            });
        }
    }

    let critical_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high_count = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();

    SkillsSecurityReport {
        scanned_skills,
        scanned_rules,
        critical_count,
        high_count,
        medium_count,
        findings,
    }
}

/// Symlink a locally installed Skill into multiple coding agents (`claude`, `codex`, `cursor`,
/// `antigravity`, `opencode`, `agents`) without overwriting existing real directories.
pub fn sync_skill_to_agents(
    skill_name: &str,
    targets: &[String],
    dry_run: bool,
) -> Result<SkillSyncResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    sync_skill_to_agents_in(&home, skill_name, targets, dry_run)
}

pub(crate) fn sync_skill_to_agents_in(
    home: &Path,
    skill_name: &str,
    targets: &[String],
    dry_run: bool,
) -> Result<SkillSyncResult> {
    let clean_name = skill_name.trim();
    if clean_name.is_empty()
        || clean_name == "."
        || clean_name.starts_with('.')
        || clean_name.contains('/')
        || clean_name.contains('\\')
        || clean_name.contains("..")
    {
        return Err(CageError::SafetyBlocked("非法的技能名称".into()));
    }

    let roots = known_global_skill_roots(home);
    let root_map: HashMap<&str, PathBuf> = roots
        .iter()
        .map(|(id, _, p)| (*id, p.clone()))
        .collect();

    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut source_dir: Option<PathBuf> = None;
    for (_, _, dir) in &roots {
        let cand = dir.join(clean_name);
        let Ok(canon_cand) = fs::canonicalize(&cand) else {
            continue;
        };
        if !canon_cand.starts_with(&canon_home) || !canon_cand.is_dir() {
            continue;
        }
        let has_skill_md = fs::read_dir(&canon_cand)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("SKILL.md")
                    && e.path().is_file()
            });
        if has_skill_md {
            source_dir = Some(canon_cand);
            break;
        }
    }
    let Some(src) = source_dir else {
        return Err(CageError::NotFound(format!(
            "未在已知 Agent 技能目录中找到「{clean_name}」"
        )));
    };

    let desired_targets: Vec<String> = if targets.is_empty() {
        vec![
            "agents".into(),
            "claude".into(),
            "codex".into(),
            "cursor".into(),
            "antigravity".into(),
            "opencode".into(),
        ]
    } else {
        targets.iter().map(|s| s.trim().to_ascii_lowercase()).collect()
    };

    let mut linked_targets = Vec::new();
    let mut skipped_targets = Vec::new();

    for tid in desired_targets {
        let Some(base_dir) = root_map.get(tid.as_str()) else {
            skipped_targets.push(format!("{tid} (未知目标)"));
            continue;
        };
        let dest = base_dir.join(clean_name);
        if fs::canonicalize(&dest).ok().as_ref() == Some(&src) {
            skipped_targets.push(format!("{tid} (已存在)"));
            continue;
        }
        if fs::symlink_metadata(&dest).is_ok() {
            skipped_targets.push(format!("{tid} (已有同名目录)"));
            continue;
        }
        if !dry_run {
            crate::system::ensure_non_symlink_parent_dirs(&dest)?;
            fs::create_dir_all(base_dir)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&src, &dest)?;
            #[cfg(not(unix))]
            {
                return Err(CageError::Command("当前平台不支持技能软链同步".into()));
            }
        }
        linked_targets.push(tid);
    }

    let message = if linked_targets.is_empty() {
        format!("技能「{clean_name}」在目标 Agent 中均已同步")
    } else if dry_run {
        format!(
            "[预览] 将把技能「{clean_name}」同步至 {}",
            linked_targets.join(" / ")
        )
    } else {
        format!(
            "已将技能「{clean_name}」同步至 {}",
            linked_targets.join(" / ")
        )
    };

    Ok(SkillSyncResult {
        skill_name: clean_name.into(),
        source_path: src.display().to_string(),
        dry_run,
        linked_targets,
        skipped_targets,
        message,
    })
}

