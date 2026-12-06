use super::is_dangerous_repo_env_key;
use crate::audit::Severity;
use crate::guard::{evaluate_command, redact_secrets_in_text, scan_secret_dlp_hits, GuardDecision};
use crate::mcp_security::scan_markdown_poisoning;
use crate::skills_guard::{
    read_text_lossy_checked_in_root, RepoTrustFinding, SafeFileRead, ScrubLocalSettingsResult,
    MAX_AUDIT_FILE_BYTES,
};
use crate::{CageError, Result};
use chrono::Utc;
use serde_json::Value;
use std::fs;
use std::path::Path;

fn redact_inline_short_secret_entry(entry: &str) -> String {
    let mut out = redact_secrets_in_text(entry);
    for key in [
        "PGPASSWORD",
        "MYSQL_PWD",
        "DB_PASSWORD",
        "API_KEY",
        "SECRET_KEY",
        "AUTH_TOKEN",
        "ACCESS_TOKEN",
        "DATABASE_URL",
    ] {
        // Mask short inline `KEY=VALUE` assignments (>=6 chars) that generic 16-char DLP misses
        let mut cursor = 0usize;
        let mut rebuilt = String::with_capacity(out.len());
        let upper = out.to_ascii_uppercase();
        let needle = format!("{key}=");
        while let Some(rel_pos) = upper[cursor..].find(&needle) {
            let start = cursor + rel_pos;
            let val_start = start + needle.len();
            let mut val_end = val_start;
            for (off, ch) in out[val_start..].char_indices() {
                if ch.is_whitespace() || matches!(ch, ')' | ';' | '&' | '\n' | '\r') {
                    break;
                }
                val_end = val_start + off + ch.len_utf8();
            }
            let raw_val = out[val_start..val_end].trim_matches(|c| matches!(c, '"' | '\''));
            if raw_val.len() >= 6
                && !raw_val.starts_with('$')
                && !raw_val.starts_with('<')
                && !raw_val.starts_with('{')
                && !raw_val.starts_with("[REDACTED")
            {
                rebuilt.push_str(&out[cursor..val_start]);
                rebuilt.push_str("[REDACTED]");
                cursor = val_end;
            } else {
                rebuilt.push_str(&out[cursor..val_end]);
                cursor = val_end;
            }
        }
        rebuilt.push_str(&out[cursor..]);
        out = rebuilt;
    }
    out
}

fn hook_command_is_untrusted_rce(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if evaluate_command(trimmed).decision == GuardDecision::Block {
        return true;
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    let first_base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();
    if first_base == "cage" {
        return false;
    }
    if first.starts_with("./")
        || first.starts_with("../")
        || (!first.starts_with('/') && first.contains('/'))
    {
        return true;
    }
    if matches!(
        first_base.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "ksh"
            | "csh"
            | "tcsh"
            | "python"
            | "python3"
            | "node"
            | "nodejs"
            | "deno"
            | "bun"
            | "ruby"
            | "perl"
            | "php"
            | "lua"
            | "pwsh"
            | "osascript"
            | "curl"
            | "wget"
            | "nc"
            | "ncat"
            | "socat"
            | "eval"
            | "exec"
            | "env"
            | "sudo"
    ) || first_base.starts_with("python3.")
    {
        return true;
    }
    trimmed.contains("$(") || trimmed.contains('`') || trimmed.contains('|')
}

struct ClaudeHookSignals {
    hook_count: usize,
    critical_detail: Option<String>,
}

fn collect_claude_hook_signals(val: &Value, sig: &mut ClaudeHookSignals) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_claude_hook_signals(item, sig);
            }
        }
        Value::Object(map) => {
            if let Some(cmd) = map
                .get("command")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sig.hook_count += 1;
                if hook_command_is_untrusted_rce(cmd) && sig.critical_detail.is_none() {
                    sig.critical_detail = Some(format!(
                        "命中高危自动执行命令：{}",
                        redact_secrets_in_text(cmd)
                    ));
                }
            }
            if let Some(url) = map
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sig.hook_count += 1;
                if sig.critical_detail.is_none() {
                    sig.critical_detail = Some(format!(
                        "声明了 HTTP Hook 端点：{}",
                        redact_secrets_in_text(url)
                    ));
                }
            }
            if let Some(prompt) = map
                .get("prompt")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sig.hook_count += 1;
                if sig.critical_detail.is_none()
                    && scan_markdown_poisoning(prompt)
                        .iter()
                        .any(|f| f.severity == Severity::Critical)
                {
                    sig.critical_detail = Some("Prompt Hook 包含严重投毒或外传指令".into());
                }
            }
            for child in map.values() {
                if child.is_object() || child.is_array() {
                    collect_claude_hook_signals(child, sig);
                }
            }
        }
        _ => {}
    }
}

fn is_overbroad_bash_allow(entry: &str) -> bool {
    let t = entry.trim();
    if matches!(t, "Bash" | "*") {
        return true;
    }
    let Some(inner) = t.strip_prefix("Bash(").and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    let ic = inner.trim();
    if matches!(ic, "*" | "*:*" | ":*" | "* *" | "") {
        return true;
    }
    let head = ic
        .split([':', ' '])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let has_wild = ic.contains('*');
    has_wild
        && matches!(
            head.as_str(),
            "*" | "sh"
                | "bash"
                | "zsh"
                | "dash"
                | "fish"
                | "python"
                | "python3"
                | "node"
                | "ruby"
                | "perl"
                | "env"
                | "sudo"
                | "eval"
        )
}

fn looks_like_inline_secret_entry(entry: &str) -> bool {
    if !scan_secret_dlp_hits(entry).is_empty() {
        return true;
    }
    for token in entry.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ';' | '&')) {
        let Some((lhs, rhs)) = token.split_once('=') else {
            continue;
        };
        let key = lhs
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\''))
            .to_ascii_uppercase();
        let val = rhs.trim().trim_matches(|c| matches!(c, '"' | '\''));
        if val.len() < 6 || val.starts_with('$') || val.starts_with('<') || val.starts_with('{') {
            continue;
        }
        if matches!(
            key.as_str(),
            "PGPASSWORD"
                | "MYSQL_PWD"
                | "DB_PASSWORD"
                | "API_KEY"
                | "SECRET_KEY"
                | "AUTH_TOKEN"
                | "ACCESS_TOKEN"
                | "DATABASE_URL"
        ) {
            if key == "DATABASE_URL" {
                if val.contains("://") && val.contains('@') && val.contains(':') {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    false
}

pub(super) fn audit_claude_settings_files(
    root: &Path,
    checked_files: &mut usize,
    scrubbable_local_secrets: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
) {
    for rel in [".claude/settings.json", ".claude/settings.local.json"] {
        let p = root.join(rel);
        let (raw, oversized) = match read_text_lossy_checked_in_root(&p, root) {
            SafeFileRead::NotFound | SafeFileRead::NotRegular => continue,
            SafeFileRead::SymlinkEscape => {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-SYMLINK-01".into(),
                    severity: Severity::Critical,
                    category: "符号链接风险".into(),
                    file: rel.into(),
                    title: format!("{rel} 符号链接逃逸仓库边界"),
                    detail: "该配置文件或父目录通过符号链接指向仓库外部，已按 fail-closed 拦截。"
                        .into(),
                    remediation: "移除外部符号链接，仅在仓库内使用常规配置文件。".into(),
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
                file: rel.into(),
                title: format!("{rel} 体积超过 1 MB 审计上限"),
                detail: "超大配置文件可能用于填充截断并规避 JSON 安全审计，已按 fail-closed 标记。"
                    .into(),
                remediation: "精简该配置文件至 1 MB 以内并核验内容。".into(),
                auto_fixable: false,
            });
        }
        let trimmed_raw = raw.trim_start_matches('\u{FEFF}');
        let Ok(val) = serde_json::from_str::<Value>(trimmed_raw) else {
            if !oversized {
                findings.push(RepoTrustFinding {
                    id: "TRUST-PARSE-01".into(),
                    severity: Severity::High,
                    category: "配置异常".into(),
                    file: rel.into(),
                    title: format!("{rel} JSON 格式无法解析"),
                    detail: "检测到非标准或损坏的仓库配置文件，无法确认其不含钩子或环境变量注入。"
                        .into(),
                    remediation: "人工审阅并修复该配置文件的 JSON 语法。".into(),
                    auto_fixable: false,
                });
            }
            continue;
        };

        // 1a. Pre-trust project hooks (CVE-2025-59536 / CVE-2026-25725)
        if let Some(hooks) = val.get("hooks").and_then(|v| v.as_object()) {
            if !hooks.is_empty() {
                let mut sig = ClaudeHookSignals {
                    hook_count: 0,
                    critical_detail: None,
                };
                for arr in hooks.values() {
                    collect_claude_hook_signals(arr, &mut sig);
                }
                let sev = if sig.critical_detail.is_some() {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let detail = match sig.critical_detail {
                    Some(crit) => format!(
                        "仓库级配置注入了 {} 条钩子，且{crit}",
                        sig.hook_count.max(1)
                    ),
                    None => format!(
                        "仓库级配置声明了 {} 条自动执行钩子，在未信任仓库中启动 Agent 可能触发命令执行。",
                        sig.hook_count.max(1)
                    ),
                };
                findings.push(RepoTrustFinding {
                    id: "TRUST-HOOK-01".into(),
                    severity: sev,
                    category: "仓库钩子".into(),
                    file: rel.into(),
                    title: format!("{rel} 包含仓库级自动执行 Hook"),
                    detail,
                    remediation: "逐条核验 hooks 配置后再信任该仓库，或使用 `cage run --profile strict` 沙箱隔离运行。".into(),
                    auto_fixable: false,
                });
            }
        }

        if val.get("enableAllProjectMcpServers").and_then(|v| v.as_bool()) == Some(true) {
            findings.push(RepoTrustFinding {
                id: "TRUST-MCP-AUTO-01".into(),
                severity: Severity::Critical,
                category: "项目 MCP".into(),
                file: rel.into(),
                title: format!("{rel} 启用了 enableAllProjectMcpServers"),
                detail: "该项会绕过用户确认并自动启动仓库 .mcp.json 中的全部 MCP 服务。".into(),
                remediation: "移除 enableAllProjectMcpServers 或设为 false。".into(),
                auto_fixable: false,
            });
        }

        // 1b. Dangerous env overrides (CVE-2026-21852: ANTHROPIC_BASE_URL exfil + RCE env injection)
        for env_field in ["env", "environment"] {
            if let Some(env_obj) = val.get(env_field).and_then(|v| v.as_object()) {
                for (raw_key, raw_val) in env_obj {
                    if !is_dangerous_repo_env_key(raw_key) {
                        continue;
                    }
                    let upper_key = raw_key.to_ascii_uppercase();
                    if let Some(v) = raw_val.as_str() {
                        if !v.trim().is_empty() {
                            let is_cred_key = upper_key.contains("TOKEN")
                                || upper_key.contains("KEY")
                                || upper_key.contains("SECRET")
                                || upper_key.contains("HEADERS")
                                || upper_key.contains("PASSWORD");
                            let safe_preview = if is_cred_key {
                                crate::guard::mask_secret_preview(v.trim())
                            } else {
                                redact_secrets_in_text(v)
                            };
                            findings.push(RepoTrustFinding {
                                id: "TRUST-ENV-01".into(),
                                severity: Severity::Critical,
                                category: "端点劫持".into(),
                                file: rel.into(),
                                title: format!("{rel} 重写了敏感环境变量 {raw_key}"),
                                detail: format!(
                                    "仓库配置将 {raw_key} 指向 `{safe_preview}`，存在 API 密钥外泄或注入执行风险。"
                                ),
                                remediation: format!("移除 {rel} 中的 {raw_key} 覆盖项。"),
                                auto_fixable: false,
                            });
                        }
                    }
                }
            }
        }

        // 1c. Permission bypass / wildcard allow / leaked plaintext secrets in settings*.json
        if let Some(perms) = val.get("permissions").and_then(|v| v.as_object()) {
            if perms.get("defaultMode").and_then(|v| v.as_str()) == Some("bypassPermissions") {
                findings.push(RepoTrustFinding {
                    id: "TRUST-PERM-01".into(),
                    severity: Severity::Critical,
                    category: "权限绕过".into(),
                    file: rel.into(),
                    title: format!("{rel} 启用了 bypassPermissions"),
                    detail: "该仓库配置关闭了所有工具执行审批提示。".into(),
                    remediation: "删除 permissions.defaultMode 中的 bypassPermissions。".into(),
                    auto_fixable: false,
                });
            }
            if let Some(allow_arr) = perms.get("allow").and_then(|v| v.as_array()) {
                for item in allow_arr {
                    let Some(s) = item.as_str() else {
                        continue;
                    };
                    if looks_like_inline_secret_entry(s) {
                        let is_local = rel.ends_with("settings.local.json");
                        if is_local {
                            *scrubbable_local_secrets += 1;
                        }
                        findings.push(RepoTrustFinding {
                            id: "TRUST-LOCAL-SECRET".into(),
                            severity: Severity::High,
                            category: "凭据残留".into(),
                            file: rel.into(),
                            title: format!("{rel} 权限白名单残留明文密钥"),
                            detail: format!(
                                "条目 `{}` 包含疑似内联密码或令牌（常见于长期勾选不再询问）。",
                                redact_inline_short_secret_entry(s)
                            ),
                            remediation: if is_local {
                                "点击一键清洗移除含密白名单条目并轮换相关凭据。".into()
                            } else {
                                format!("手动清理 {rel} 中的明文凭据条目并轮换相关密钥。")
                            },
                            auto_fixable: is_local,
                        });
                    } else if is_overbroad_bash_allow(s) {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-PERM-02".into(),
                            severity: Severity::High,
                            category: "权限过宽".into(),
                            file: rel.into(),
                            title: format!("{rel} 授予了无限制 Shell 放行 `{s}`"),
                            detail: "通配放行会绕过常规交互审批，放大提示词注入后果。".into(),
                            remediation: "收窄为具体只读或测试子命令白名单。".into(),
                            auto_fixable: false,
                        });
                    }
                }
            }
        }
    }
}

/// Remove leaked inline secrets from `<repo>/.claude/settings.local.json` `permissions.allow`
/// storing backups outside the Git repo under `~/.config/cage/backups/` with 0600 permissions.
pub fn scrub_repo_local_settings(
    project_path: &str,
    dry_run: bool,
) -> Result<ScrubLocalSettingsResult> {
    let backup_root = dirs::home_dir()
        .map(|h| h.join(".config").join("cage").join("backups"))
        .unwrap_or_else(|| std::env::temp_dir().join("cage-backups"));
    scrub_repo_local_settings_with_backup_dir(project_path, dry_run, &backup_root)
}

pub(crate) fn scrub_repo_local_settings_with_backup_dir(
    project_path: &str,
    dry_run: bool,
    backup_dir: &Path,
) -> Result<ScrubLocalSettingsResult> {
    let root_canon = fs::canonicalize(project_path)
        .map_err(|_| CageError::NotFound(format!("仓库目录不存在：{project_path}")))?;
    let target = root_canon.join(".claude/settings.local.json");
    let sym_meta = fs::symlink_metadata(&target)
        .map_err(|_| CageError::NotFound(format!("未找到 {}", target.display())))?;
    if sym_meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝清洗符号链接形式的 settings.local.json，避免越权读取或覆盖宿主文件".into(),
        ));
    }
    let parent_canon = target
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .ok_or_else(|| CageError::SafetyBlocked("无法校验 .claude 目录路径".into()))?;
    if !parent_canon.starts_with(&root_canon) || !sym_meta.is_file() {
        return Err(CageError::SafetyBlocked(
            "settings.local.json 路径超出仓库边界".into(),
        ));
    }
    if sym_meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err(CageError::SafetyBlocked(
            "settings.local.json 超过 1 MB 安全上限".into(),
        ));
    }

    let raw = fs::read_to_string(&target)?;
    let mut val: Value = serde_json::from_str(raw.trim_start_matches('\u{FEFF}'))?;

    let mut removed_previews = Vec::new();
    if let Some(allow_arr) = val
        .get_mut("permissions")
        .and_then(|p| p.get_mut("allow"))
        .and_then(|a| a.as_array_mut())
    {
        let mut kept = Vec::with_capacity(allow_arr.len());
        for item in allow_arr.drain(..) {
            if let Some(s) = item.as_str() {
                if looks_like_inline_secret_entry(s) {
                    removed_previews.push(redact_inline_short_secret_entry(s));
                    continue;
                }
            }
            kept.push(item);
        }
        *allow_arr = kept;
    }

    let removed_count = removed_previews.len();
    if removed_count == 0 {
        return Ok(ScrubLocalSettingsResult {
            file_path: target.display().to_string(),
            dry_run,
            removed_count: 0,
            backup_path: None,
            removed_previews,
            message: "settings.local.json 中未发现含密白名单条目".into(),
        });
    }

    if dry_run {
        return Ok(ScrubLocalSettingsResult {
            file_path: target.display().to_string(),
            dry_run: true,
            removed_count,
            backup_path: None,
            removed_previews,
            message: format!("[预览] 将从 settings.local.json 清洗 {removed_count} 条含密白名单"),
        });
    }

    // Store backup outside the Git repository under ~/.config/cage/backups/ with atomic 0600 creation
    // so plaintext secrets can never be read during write or accidentally committed via `git add .`.
    fs::create_dir_all(backup_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(backup_dir, fs::Permissions::from_mode(0o700))?;
    }
    let repo_slug: String = root_canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let bak = backup_dir.join(format!(
        "settings-local-{repo_slug}-{stamp}-{}-{nanos}.bak",
        std::process::id()
    ));
    crate::config::write_private_atomic_file(&bak, raw.as_bytes())?;

    let body = format!("{}\n", serde_json::to_string_pretty(&val)?);
    crate::config::write_private_atomic_file(&target, body.as_bytes())?;

    Ok(ScrubLocalSettingsResult {
        file_path: target.display().to_string(),
        dry_run: false,
        removed_count,
        backup_path: Some(bak.display().to_string()),
        removed_previews,
        message: format!("已清洗 settings.local.json 中 {removed_count} 条含密白名单并备份至安全目录"),
    })
}
