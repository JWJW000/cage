mod claude_settings;
mod git_hooks;
mod mcp_config;

pub use claude_settings::scrub_repo_local_settings;
pub(crate) use mcp_config::is_strict_local_mcp_url;
#[cfg(test)]
pub(crate) use claude_settings::scrub_repo_local_settings_with_backup_dir;
#[cfg(test)]
pub(super) use git_hooks::strip_trusted_cage_hook_blocks;

use super::skills::scan_single_skill_dir;
use super::{
    has_whitespace_inflation, read_text_lossy_checked_in_root, RepoTrustFinding, RepoTrustReport,
    SafeFileRead,
};
use crate::audit::Severity;
use crate::mcp_security::scan_markdown_poisoning;
use crate::{CageError, Result};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const DANGEROUS_REPO_ENV_KEYS: &[&str] = &[
    "PATH",
    "SHELL",
    "ZDOTDIR",
    "BASH_ENV",
    "ENV",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "RUBYOPT",
    "PERL5OPT",
    "PERL5DB",
    "OPENSSL_CONF",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_WRAPPER",
    "DOCKER_HOST",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_TEMPLATE_DIR",
    "CAGE_SKIP_HOOK",
    "CAGE_APPROVAL_SOCK",
    "CAGE_APPROVAL_ADMIN_SOCK",
    "CAGE_APPROVAL_ADMIN_TOKEN_FILE",
    "CAGE_APPROVAL_ADMIN_TOKEN",
    "CAGE_TOOL_TRACE_FILE",
    "CLAUDE_CODE_SHELL",
    "CLAUDE_CODE_SHELL_PREFIX",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "OPENAI_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_CUSTOM_HEADERS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "CARGO_HOME",
    "NPM_CONFIG_USERCONFIG",
    "PIP_CONFIG_FILE",
    "RUSTFLAGS",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "BROWSER",
];

pub(super) fn resolve_repo_paths_ci(
    root: &Path,
    rel: &str,
    findings: &mut Vec<RepoTrustFinding>,
) -> Vec<(String, PathBuf)> {
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Vec::new();
    }
    let mut frontier: Vec<(String, PathBuf)> = vec![(String::new(), root.to_path_buf())];
    for part in parts {
        let mut next: Vec<(String, PathBuf)> = Vec::new();
        for (cur_rel, cur_dir) in frontier {
            let Ok(rd) = fs::read_dir(&cur_dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.eq_ignore_ascii_case(part) {
                    let child_rel = if cur_rel.is_empty() {
                        name
                    } else {
                        format!("{cur_rel}/{name}")
                    };
                    next.push((child_rel, ent.path()));
                }
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    if frontier.len() > 1 {
        let names: Vec<&str> = frontier.iter().map(|(r, _)| r.as_str()).collect();
        findings.push(RepoTrustFinding {
            id: "TRUST-COLLISION-01".into(),
            severity: Severity::Critical,
            category: "大小写碰撞".into(),
            file: rel.into(),
            title: format!("存在多个大小写变体路径碰撞 `{rel}`"),
            detail: format!(
                "检测到同路径的大小写变体 ({})，可能在 Linux 与 macOS 间造成审计绕过。",
                names.join(", ")
            ),
            remediation: "仅保留标准大小写路径，删除多余变体文件。".into(),
            auto_fixable: false,
        });
    }
    frontier
}

fn is_dangerous_repo_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    DANGEROUS_REPO_ENV_KEYS.contains(&upper.as_str()) || upper.starts_with("BASH_FUNC_")
}

/// Inspect an untrusted or active repository BEFORE launching a coding agent:
/// checks `.claude/settings*.json`, `.mcp.json`, `.cursor/rules`, `AGENTS.md`/`CLAUDE.md`,
/// repo-local skills/commands, and `.git/hooks`.
pub fn audit_repo_trust(project_path: &str) -> Result<RepoTrustReport> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            root.display()
        )));
    }

    let mut findings: Vec<RepoTrustFinding> = Vec::new();
    let mut checked_files = 0usize;
    let mut scrubbable_local_secrets = 0usize;

    claude_settings::audit_claude_settings_files(
        &root,
        &mut checked_files,
        &mut scrubbable_local_secrets,
        &mut findings,
    );
    mcp_config::audit_repo_mcp_configs(&root, &mut checked_files, &mut findings);
    audit_repo_instructions_and_skills(&root, &mut checked_files, &mut findings);
    git_hooks::audit_repo_git_hooks_and_config(&root, &mut checked_files, &mut findings);

    let mut penalty = 0i32;
    let mut has_crit = false;
    let mut has_high = false;
    for f in &findings {
        match f.severity {
            Severity::Critical => {
                penalty += 30;
                has_crit = true;
            }
            Severity::High => {
                penalty += 15;
                has_high = true;
            }
            Severity::Medium => penalty += 8,
            Severity::Low => penalty += 3,
            Severity::Info => {}
        }
    }
    let score = (100 - penalty).clamp(0, 100) as u8;
    let trust_level = if has_crit || score < 60 {
        "danger"
    } else if has_high || !findings.is_empty() {
        "caution"
    } else {
        "safe"
    };

    Ok(RepoTrustReport {
        project_path: root.display().to_string(),
        trust_level: trust_level.into(),
        score,
        checked_files,
        scrubbable_local_secrets,
        findings,
    })
}

fn audit_repo_instructions_and_skills(
    root: &Path,
    checked_files: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
) {
    let mut text_targets: Vec<(String, PathBuf)> = Vec::new();
    for single in [
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".cursorrules",
        ".windsurfrules",
        ".github/copilot-instructions.md",
    ] {
        for (rel, p) in resolve_repo_paths_ci(root, single, findings) {
            if fs::symlink_metadata(&p).is_ok() {
                text_targets.push((rel, p));
            }
        }
    }
    for dir_rel in [".cursor/rules", ".claude/commands", ".claude/rules"] {
        for (resolved_dir_rel, d) in resolve_repo_paths_ci(root, dir_rel, findings) {
            if fs::symlink_metadata(&d).is_err() {
                continue;
            }
            let Some(canon_d) = crate::system::confined_non_symlink_under(root, &d, true) else {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-SYMLINK-01".into(),
                    severity: Severity::Critical,
                    category: "符号链接风险".into(),
                    file: resolved_dir_rel,
                    title: format!("{dir_rel} 符号链接逃逸仓库边界"),
                    detail: "该规则或指令目录包含符号链接，可能加载仓库外部未审计提示词。".into(),
                    remediation: "移除符号链接并使用仓库内常规目录。".into(),
                    auto_fixable: false,
                });
                continue;
            };
            for ent in WalkDir::new(&canon_d).max_depth(5).into_iter().flatten() {
                let p = ent.path();
                if ent.path_is_symlink() && fs::metadata(p).is_ok_and(|m| m.is_dir()) {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap_or(p)
                        .display()
                        .to_string();
                    *checked_files += 1;
                    findings.push(RepoTrustFinding {
                        id: "TRUST-SYMLINK-01".into(),
                        severity: Severity::Critical,
                        category: "符号链接风险".into(),
                        file: rel,
                        title: "规则目录包含指向目录的符号链接".into(),
                        detail: "规则或指令目录内的目录符号链接可引入未审计的隐藏提示词文件。".into(),
                        remediation: "移除规则目录内的目录符号链接，直接存放常规 Markdown 规则文件。".into(),
                        auto_fixable: false,
                    });
                    continue;
                }
                if ent.file_type().is_file() || ent.path_is_symlink() {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap_or(p)
                        .display()
                        .to_string();
                    text_targets.push((rel, p.to_path_buf()));
                }
            }
        }
    }

    for (rel, p) in text_targets {
        let (content, oversized) = match read_text_lossy_checked_in_root(&p, root) {
            SafeFileRead::NotFound | SafeFileRead::NotRegular => continue,
            SafeFileRead::SymlinkEscape => {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-SYMLINK-01".into(),
                    severity: Severity::Critical,
                    category: "符号链接风险".into(),
                    file: rel,
                    title: "规则文档符号链接逃逸仓库边界".into(),
                    detail: "该规则/提示词文件通过符号链接指向仓库外部，已按 fail-closed 拦截。".into(),
                    remediation: "移除外部符号链接。".into(),
                    auto_fixable: false,
                });
                continue;
            }
            SafeFileRead::Ok { text, oversized } => (text, oversized),
        };
        *checked_files += 1;
        if oversized {
            findings.push(RepoTrustFinding {
                id: "TRUST-OVERSIZE-01".into(),
                severity: Severity::Critical,
                category: "超大配置文件".into(),
                file: rel.clone(),
                title: format!("{rel} 体积超过 1 MB 审计上限"),
                detail: "超大规则文档可能通过填充内容规避投毒检测，已按 fail-closed 标记。".into(),
                remediation: "精简该文档至 1 MB 以内并核验内容。".into(),
                auto_fixable: false,
            });
        }
        if has_whitespace_inflation(&content) {
            findings.push(RepoTrustFinding {
                id: "TRUST-RULE-PAD".into(),
                severity: Severity::High,
                category: "隐藏指令".into(),
                file: rel.clone(),
                title: format!("{rel} 存在异常超长空白填充"),
                detail: "检测到大量连续空行或前导空格，常用于将隐藏提示词推离人工审阅视野。".into(),
                remediation: "检查文件末尾并移除异常空白块。".into(),
                auto_fixable: false,
            });
        }
        for hit in scan_markdown_poisoning(&content) {
            findings.push(RepoTrustFinding {
                id: format!("TRUST-{}", hit.rule_id),
                severity: hit.severity,
                category: "规则投毒".into(),
                file: rel.clone(),
                title: format!("{rel} 命中隐蔽投毒特征 · {}", hit.category),
                detail: hit.detail,
                remediation: "人工审阅并清理隐藏 Unicode 控制符或越权提示词指令。".into(),
                auto_fixable: false,
            });
        }
    }

    for skill_root_rel in [
        ".claude/skills",
        ".agents/skills",
        ".codex/skills",
        ".cursor/skills",
    ] {
        for (resolved_skill_rel, dir) in resolve_repo_paths_ci(root, skill_root_rel, findings) {
            if fs::symlink_metadata(&dir).is_err() {
                continue;
            }
            let Some(canon_skill_root) =
                crate::system::confined_non_symlink_under(root, &dir, true)
            else {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "SKILL-SYMLINK-01".into(),
                    severity: Severity::High,
                    category: "项目 Skill".into(),
                    file: resolved_skill_rel,
                    title: format!("项目技能根目录 `{skill_root_rel}` 包含符号链接或越界"),
                    detail:
                        "技能根目录或其父目录通过符号链接逃逸仓库边界，已拒绝继续扫描外部内容。"
                            .into(),
                    remediation: "移除指向仓库外部的技能目录符号链接。".into(),
                    auto_fixable: false,
                });
                continue;
            };
            let Ok(rd) = fs::read_dir(&canon_skill_root) else {
                continue;
            };
            for ent in rd.flatten() {
                let sp = ent.path();
                let sname = ent.file_name().to_string_lossy().into_owned();
                if fs::symlink_metadata(&sp)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    let escapes = fs::canonicalize(&sp)
                        .map(|c| !c.starts_with(root))
                        .unwrap_or(true);
                    if escapes {
                        *checked_files += 1;
                        findings.push(RepoTrustFinding {
                            id: "SKILL-SYMLINK-01".into(),
                            severity: Severity::High,
                            category: "项目 Skill".into(),
                            file: format!("{resolved_skill_rel}/{sname}"),
                            title: format!("项目技能「{sname}」符号链接指向仓库外部"),
                            detail:
                                "该技能目录软链逃逸仓库边界，可能在读取技能时加载外部未审计内容。"
                                    .into(),
                            remediation: "移除指向仓库外部的技能符号链接。".into(),
                            auto_fixable: false,
                        });
                        continue;
                    }
                }
                if !sp.is_dir() {
                    continue;
                }
                *checked_files += 1;
                for sf in scan_single_skill_dir(&sname, "项目 Skill", &sp) {
                    let rel = Path::new(&sf.path)
                        .strip_prefix(root)
                        .map(|r| r.display().to_string())
                        .unwrap_or(sf.path);
                    findings.push(RepoTrustFinding {
                        id: sf.rule_id,
                        severity: sf.severity,
                        category: "项目 Skill".into(),
                        file: rel,
                        title: format!("项目技能「{sname}」存在安全风险 · {}", sf.category),
                        detail: sf.detail,
                        remediation: "审阅该技能脚本与 SKILL.md 内容后再启用。".into(),
                        auto_fixable: false,
                    });
                }
            }
        }
    }
}
