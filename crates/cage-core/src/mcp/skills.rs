use super::{
    move_to_cage_trash, normalize_no_trailing_slash, path_size_bytes, read_text_bounded_regular,
    SkillRuleItem, SkillUninstallResult,
};
use crate::{CageError, Result};
use std::fs;
use std::path::{Path, PathBuf};

fn known_global_rule_files(home: &Path) -> Vec<(&'static str, &'static str, PathBuf)> {
    vec![
        ("CLAUDE.md", "Claude Code", home.join(".claude").join("CLAUDE.md")),
        ("AGENTS.md", "Codex CLI", home.join(".codex").join("AGENTS.md")),
        ("AGENTS.md", "ZCode", home.join(".zcode").join("AGENTS.md")),
        ("prompt-inject.md", "DeepSeek Harness", home.join(".dsh").join("prompt-inject.md")),
        ("GEMINI.md", "Gemini CLI", home.join(".gemini").join("GEMINI.md")),
    ]
}

fn known_rule_dirs(home: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("Antigravity", home.join(".gemini").join("config").join("rules")),
        ("Cursor", home.join(".cursor").join("rules")),
        ("Trae", home.join(".trae").join("rules")),
    ]
}

fn known_skill_dirs(home: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("Claude Code", home.join(".claude").join("skills")),
        ("Antigravity", home.join(".gemini").join("config").join("skills")),
        ("Codex CLI", home.join(".codex").join("skills")),
        ("通用技能池 (~/.agents)", home.join(".agents").join("skills")),
        ("Pi / Oh-My-Pi", home.join(".pi").join("agent").join("skills")),
        ("DeepSeek Harness", home.join(".dsh").join("skills")),
        ("WorkBuddy AI", home.join(".workbuddy-ai").join("connectors").join("skills")),
        ("Cursor", home.join(".cursor").join("skills")),
    ]
}

fn is_confined_under_home(path: &Path, canon_home: &Path) -> bool {
    fs::canonicalize(path).is_ok_and(|c| c.starts_with(canon_home))
}

/// Discover local Agent Rules (`CLAUDE.md`, `AGENTS.md`, `rules/*.md`) and Skills folders.
pub fn discover_skills_and_rules() -> Vec<SkillRuleItem> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    let canon_home = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
    let mut items = Vec::new();

    // Global rule files across all detected agents
    for (name, source, path) in known_global_rule_files(&home) {
        if let Ok(sym_meta) = fs::symlink_metadata(&path) {
            let is_symlink = sym_meta.file_type().is_symlink();
            let symlink_target = if is_symlink {
                fs::read_link(&path).ok().map(|p| p.display().to_string())
            } else {
                None
            };
            let confined = !is_symlink || is_confined_under_home(&path, &canon_home);
            if confined {
                if let Ok(meta) = fs::metadata(&path) {
                    if meta.is_file() {
                        let text = read_text_bounded_regular(&path, 2 * 1024 * 1024);
                        let summary =
                            crate::guard::redact_secrets_in_text(&first_meaningful_line(&text));
                        let sz = meta.len();
                        let path_str = path.display().to_string();
                        items.push(SkillRuleItem {
                            name: name.into(),
                            source: source.into(),
                            kind: "rule".into(),
                            path: path_str.clone(),
                            size_bytes: sz,
                            estimated_tokens: crate::mcp_security::estimate_text_tokens(&text)
                                .max(1),
                            summary,
                            is_symlink,
                            symlink_target,
                            uninstall_target: path_str,
                        });
                    }
                }
            }
        }
    }

    // Rule directories
    for (source, dir) in known_rule_dirs(&home) {
        if !is_confined_under_home(&dir, &canon_home) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if name.starts_with('.') {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if matches!(ext, "md" | "mdc") {
                    let sym_meta = fs::symlink_metadata(&p).ok();
                    let is_symlink = sym_meta
                        .as_ref()
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false);
                    let symlink_target = if is_symlink {
                        fs::read_link(&p).ok().map(|t| t.display().to_string())
                    } else {
                        None
                    };
                    let confined = is_confined_under_home(&p, &canon_home);
                    let (sz, text) = if confined {
                        (
                            fs::metadata(&p).map(|m| m.len()).unwrap_or(0),
                            read_text_bounded_regular(&p, 2 * 1024 * 1024),
                        )
                    } else {
                        (0, String::new())
                    };
                    let path_str = p.display().to_string();
                    items.push(SkillRuleItem {
                        name,
                        source: source.into(),
                        kind: "rule".into(),
                        path: path_str.clone(),
                        size_bytes: sz,
                        estimated_tokens: crate::mcp_security::estimate_text_tokens(&text).max(1),
                        summary: crate::guard::redact_secrets_in_text(&first_meaningful_line(
                            &text,
                        )),
                        is_symlink,
                        symlink_target,
                        uninstall_target: path_str,
                    });
                }
            }
        }
    }

    // Skill directories across all detected local agents
    for (source, dir) in known_skill_dirs(&home) {
        if !is_confined_under_home(&dir, &canon_home) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if name.starts_with('.') {
                    continue;
                }
                if !is_confined_under_home(&p, &canon_home) || !p.is_dir() {
                    continue;
                }
                let skill_md = p.join("SKILL.md");
                if !skill_md.exists() {
                    continue;
                }
                let sym_meta = fs::symlink_metadata(&p).ok();
                let is_symlink = sym_meta
                    .as_ref()
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                let symlink_target = if is_symlink {
                    fs::read_link(&p).ok().map(|t| t.display().to_string())
                } else {
                    None
                };
                let confined_md = is_confined_under_home(&skill_md, &canon_home);
                let (sz, text) = if confined_md {
                    (
                        fs::metadata(&skill_md).map(|m| m.len()).unwrap_or(0),
                        read_text_bounded_regular(&skill_md, 2 * 1024 * 1024),
                    )
                } else {
                    (0, String::new())
                };
                items.push(SkillRuleItem {
                    name,
                    source: source.into(),
                    kind: "skill".into(),
                    path: skill_md.display().to_string(),
                    size_bytes: sz,
                    estimated_tokens: crate::mcp_security::estimate_text_tokens(&text).max(1),
                    summary: crate::guard::redact_secrets_in_text(&extract_skill_description(
                        &text,
                    )),
                    is_symlink,
                    symlink_target,
                    uninstall_target: p.display().to_string(),
                });
            }
        }
    }

    items.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
    items
}

/// Safely uninstall a discovered Skill directory (or symlink) or Rule file.
/// Strict allowlist ensures only direct user skills/rules can be uninstalled; builtin/system paths are rejected.
/// Symlinks are unlinked cleanly without deleting the referenced source directory; real directories/files are moved to `~/.config/cage/trash/skills/`.
pub fn uninstall_skill_or_rule(path: &str, dry_run: bool) -> Result<SkillUninstallResult> {
    let home = dirs::home_dir()
        .ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let expanded = if let Some(rest) = path.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(path)
    };
    uninstall_skill_at_path(&expanded, &home, dry_run)
}

pub(crate) fn uninstall_skill_at_path(
    raw_path: &Path,
    home: &Path,
    dry_run: bool,
) -> Result<SkillUninstallResult> {
    // Reject path traversal components
    if raw_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(
            "安全拦截：路径包含非法上级目录引用 (..)".into(),
        ));
    }

    // Protect builtin Antigravity / system application skills
    let raw_str = raw_path.to_string_lossy();
    if raw_str.contains("/builtin/skills") || raw_str.starts_with("/Applications/") {
        return Err(CageError::SafetyBlocked(
            "系统内置技能受保护，不可卸载".into(),
        ));
    }

    // Normalize away trailing `/` or `/.` BEFORE allowlist & symlink_metadata checks so
    // `lstat(2)` on a symlinked skill dir never silently follows the symlink!
    let clean_raw = normalize_no_trailing_slash(raw_path);
    let (raw_target, kind) = if clean_raw
        .file_name()
        .map(|n| n.eq_ignore_ascii_case("SKILL.md"))
        .unwrap_or(false)
    {
        let parent = clean_raw
            .parent()
            .ok_or_else(|| CageError::SafetyBlocked("无法解析技能目录".into()))?;
        (normalize_no_trailing_slash(parent), "skill")
    } else {
        // Check if target is a direct child of a known skill directory or rule file/directory
        let in_skill_dir = known_skill_dirs(home)
            .into_iter()
            .any(|(_, dir)| clean_raw.parent() == Some(dir.as_path()));
        (clean_raw, if in_skill_dir { "skill" } else { "rule" })
    };

    // Strict allowlist check: target MUST be either
    // 1) a direct non-hidden child of one of known_skill_dirs,
    // 2) a direct .md/.mdc child of one of known_rule_dirs, OR
    // 3) one of the exact known_global_rule_files.
    let target_name = raw_target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if target_name.is_empty() || target_name.starts_with('.') {
        return Err(CageError::SafetyBlocked(
            "安全拦截：不允许卸载隐藏目录或根目录".into(),
        ));
    }
    let target_parent = raw_target
        .parent()
        .ok_or_else(|| CageError::SafetyBlocked("无法解析目标父目录".into()))?;
    let target = target_parent.join(&target_name);
    // Walk every ancestor component from `home` down to `target_parent` so a symlinked
    // intermediate directory (e.g. `~/.claude` -> `/etc`) cannot bypass the allowlist check.
    if let Ok(rel_parent) = target_parent.strip_prefix(home) {
        let mut cursor = home.to_path_buf();
        for comp in rel_parent.components() {
            cursor.push(comp);
            if fs::symlink_metadata(&cursor)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(CageError::SafetyBlocked(format!(
                    "安全拦截：白名单祖先目录 {} 为符号链接，已拒绝卸载",
                    cursor.display()
                )));
            }
        }
    } else if fs::symlink_metadata(target_parent)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：白名单父目录 {} 为符号链接，已拒绝卸载",
            target_parent.display()
        )));
    }

    let allowed = if kind == "skill" {
        known_skill_dirs(home)
            .into_iter()
            .any(|(_, dir)| target.parent() == Some(dir.as_path()))
    } else {
        let is_global_rule = known_global_rule_files(home)
            .into_iter()
            .any(|(_, _, p)| p == target);
        let is_in_rule_dir = known_rule_dirs(home)
            .into_iter()
            .any(|(_, dir)| target.parent() == Some(dir.as_path()))
            && matches!(
                target.extension().and_then(|s| s.to_str()).unwrap_or(""),
                "md" | "mdc"
            );
        is_global_rule || is_in_rule_dir
    };

    if !allowed {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：{} 不在受控的本地 Agent 技能或规则白名单目录中，已拒绝卸载",
            target.display()
        )));
    }

    let sym_meta = fs::symlink_metadata(&target).map_err(|_| {
        CageError::NotFound(format!("目标不存在或已被移除：{}", target.display()))
    })?;
    let is_symlink = sym_meta.file_type().is_symlink();
    let symlink_target = if is_symlink {
        fs::read_link(&target).ok().map(|t| t.display().to_string())
    } else {
        None
    };
    let size_bytes = if is_symlink {
        sym_meta.len()
    } else {
        path_size_bytes(&target)
    };

    // Detect if other agents symlink to this real skill directory so users know before removing
    let mut referencing_agents: Vec<String> = Vec::new();
    if !is_symlink && kind == "skill" {
        if let Ok(target_canon) = fs::canonicalize(&target) {
            for (src_label, dir) in known_skill_dirs(home) {
                if let Ok(rd) = fs::read_dir(&dir) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p == target {
                            continue;
                        }
                        if fs::symlink_metadata(&p)
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(false)
                        {
                            if let Ok(resolved) = fs::canonicalize(&p) {
                                if resolved == target_canon {
                                    referencing_agents.push(src_label.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if dry_run {
        let ref_note = if referencing_agents.is_empty() {
            String::new()
        } else {
            format!(" · {} 中有软链指向此目录", referencing_agents.join("、"))
        };
        let msg = if is_symlink {
            format!(
                "演练预览：将解除软链接 {} · 源目录 {} 保持不动",
                target.display(),
                symlink_target.as_deref().unwrap_or("未知")
            )
        } else {
            format!(
                "演练预览：将{}「{}」移入 Cage 回收站 · ~/.config/cage/trash/skills/{}",
                if kind == "skill" { "技能目录" } else { "规则文件" },
                target_name,
                ref_note
            )
        };
        return Ok(SkillUninstallResult {
            name: target_name,
            kind: kind.into(),
            dry_run: true,
            target_path: target.display().to_string(),
            is_symlink,
            symlink_target,
            size_bytes,
            trash_path: None,
            message: msg,
        });
    }

    if is_symlink {
        fs::remove_file(&target)?;
        return Ok(SkillUninstallResult {
            name: target_name.clone(),
            kind: kind.into(),
            dry_run: false,
            target_path: target.display().to_string(),
            is_symlink: true,
            symlink_target: symlink_target.clone(),
            size_bytes,
            trash_path: None,
            message: format!(
                "已卸载软链{}「{}」· 源文件 {} 未受影响",
                if kind == "skill" { "技能" } else { "规则" },
                target_name,
                symlink_target.as_deref().unwrap_or("保留")
            ),
        });
    }

    let trash_dest = move_to_cage_trash(&target, home, "skills")?;
    Ok(SkillUninstallResult {
        name: target_name.clone(),
        kind: kind.into(),
        dry_run: false,
        target_path: target.display().to_string(),
        is_symlink: false,
        symlink_target: None,
        size_bytes,
        trash_path: Some(trash_dest.display().to_string()),
        message: format!(
            "已卸载{}「{}」· 已移入 Cage 回收站",
            if kind == "skill" { "技能" } else { "规则" },
            target_name
        ),
    })
}

fn first_meaningful_line(text: &str) -> String {
    text.lines()
        .map(|l| l.trim().trim_start_matches('#').trim())
        .find(|l| !l.is_empty() && !l.starts_with("---"))
        .unwrap_or("全局指令规则文件")
        .chars()
        .take(72)
        .collect()
}

fn extract_skill_description(text: &str) -> String {
    for line in text.lines().take(20) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("description:") {
            let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
            if !cleaned.is_empty() {
                return cleaned.chars().take(72).collect();
            }
        }
    }
    first_meaningful_line(text)
}

