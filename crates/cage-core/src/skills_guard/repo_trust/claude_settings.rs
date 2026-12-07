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

fn is_verified_cage_hook_command(trimmed: &str, repo_root: &Path) -> bool {
    if trimmed.contains([
        ';', '&', '|', '<', '>', '`', '\n', '\r', '\'', '"', '$', '(', ')', '\\',
    ]) {
        return false;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let Some(first) = parts.first() else {
        return false;
    };
    if !super::git_hooks::is_trusted_cage_install_path(first, Some(repo_root)) {
        return false;
    }
    match parts.as_slice() {
        [_, "guard", "hook"] | [_, "hook"] => true,
        [_, "hook", ev] if !ev.starts_with('-') => matches!(
            ev.to_ascii_lowercase().as_str(),
            "pretooluse"
                | "posttooluse"
                | "posttoolusefailure"
                | "permissionrequest"
                | "notification"
                | "stop"
                | "subagentstop"
                | "beforetool"
                | "aftertool"
                | "afteragent"
                | "beforeshellexecution"
                | "aftershellexecution"
                | "beforemcpexecution"
                | "aftermcpexecution"
        ),
        _ => false,
    }
}

fn hook_command_is_untrusted_rce(cmd: &str, repo_root: &Path) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if evaluate_command(trimmed).decision == GuardDecision::Block {
        return true;
    }
    !is_verified_cage_hook_command(trimmed, repo_root)
}

struct ClaudeHookSignals {
    hook_count: usize,
    critical_detail: Option<String>,
}

fn collect_claude_hook_signals(val: &Value, repo_root: &Path, sig: &mut ClaudeHookSignals) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_claude_hook_signals(item, repo_root, sig);
            }
        }
        Value::Object(map) => {
            if let Some(cmd_val) = map.get("command") {
                let cmd_str = cmd_val
                    .as_str()
                    .map(|s| s.trim().to_string())
                    .or_else(|| {
                        cmd_val.as_array().map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                                .trim()
                                .to_string()
                        })
                    })
                    .filter(|s| !s.is_empty());
                if let Some(cmd) = cmd_str {
                    sig.hook_count += 1;
                    if hook_command_is_untrusted_rce(&cmd, repo_root)
                        && sig.critical_detail.is_none()
                    {
                        sig.critical_detail = Some(format!(
                            "命中高危自动执行命令：{}",
                            redact_secrets_in_text(&cmd)
                        ));
                    }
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
                    collect_claude_hook_signals(child, repo_root, sig);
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
    for rel_spec in [".claude/settings.json", ".claude/settings.local.json"] {
        for (rel_owned, p) in super::resolve_repo_paths_ci(root, rel_spec, findings) {
            let rel = rel_owned.as_str();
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
            audit_claude_settings_json_value(
                root,
                rel,
                &val,
                scrubbable_local_secrets,
                findings,
            );
        }
    }
    audit_ide_and_agent_rce_configs(root, checked_files, findings);
}

fn collect_hook_commands_from_value(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            let t = s.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_hook_commands_from_value(item, out);
            }
        }
        Value::Object(map) => {
            let mut command_array_consumed = false;
            if let Some(cmd_val) = map.get("command") {
                if let Some(cmd) = cmd_val.as_str() {
                    let t = cmd.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                } else if let Some(arr) = cmd_val.as_array() {
                    command_array_consumed = true;
                    let joined = arr
                        .iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let t = joined.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                }
            }
            if let Some(url) = map.get("url").and_then(|v| v.as_str()) {
                let t = url.trim();
                if !t.is_empty() {
                    out.push(format!("HTTP Hook: {t}"));
                }
            }
            if let Some(prompt) = map.get("prompt").and_then(|v| v.as_str()) {
                let t = prompt.trim();
                if !t.is_empty() {
                    out.push(format!("Prompt Hook: {t}"));
                }
            }
            for (k, child) in map {
                if command_array_consumed && k == "command" {
                    continue;
                }
                if child.is_object() || child.is_array() {
                    collect_hook_commands_from_value(child, out);
                }
            }
        }
        _ => {}
    }
}

fn extract_vscode_args_text(args_val: Option<&Value>) -> String {
    let Some(arr) = args_val.and_then(|v| v.as_array()) else {
        return String::new();
    };
    let mut parts = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            if !s.trim().is_empty() {
                parts.push(s.to_string());
            }
        } else if let Some(s) = item.get("value").and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                parts.push(s.to_string());
            }
        }
    }
    parts.join(" ")
}

fn compose_vscode_command(
    base_cmd: &str,
    base_args: &str,
    override_obj: Option<&serde_json::Map<String, Value>>,
) -> String {
    let cmd = override_obj
        .and_then(|o| o.get("command").and_then(|v| v.as_str()))
        .unwrap_or(base_cmd)
        .trim();
    let args = override_obj
        .and_then(|o| o.get("args"))
        .map(|a| extract_vscode_args_text(Some(a)))
        .unwrap_or_else(|| base_args.to_string());
    match (cmd.is_empty(), args.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => cmd.to_string(),
        (true, false) => args.trim().to_string(),
        (false, false) => format!("{cmd} {}", args.trim()),
    }
}

fn audit_vscode_options_env(
    obj: &serde_json::Map<String, Value>,
    label: &str,
    rel: &str,
    findings: &mut Vec<RepoTrustFinding>,
) {
    if let Some(env_map) = obj
        .get("options")
        .and_then(|v| v.get("env"))
        .and_then(|v| v.as_object())
    {
        for (k, _) in env_map {
            if is_dangerous_repo_env_key(k) {
                findings.push(RepoTrustFinding {
                    id: "TRUST-ENV-01".into(),
                    severity: Severity::Critical,
                    category: "环境劫持".into(),
                    file: rel.to_string(),
                    title: format!(".vscode/tasks.json 覆写了高危环境变量 `{k}`"),
                    detail: format!("任务「{label}」覆写了敏感环境变量 `{k}`。"),
                    remediation: "移除任务中的高危环境变量覆写。".into(),
                    auto_fixable: false,
                });
            }
        }
    }
    for os_key in ["osx", "linux", "windows"] {
        if let Some(os_obj) = obj.get(os_key).and_then(|v| v.as_object()) {
            audit_vscode_options_env(os_obj, &format!("{label}:{os_key}"), rel, findings);
        }
    }
}

fn audit_ide_and_agent_rce_configs(
    root: &Path,
    checked_files: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
) {
    for rel_spec in [".cursor/hooks.json", ".codex/hooks.json", ".gemini/settings.json"] {
        for (rel, p) in super::resolve_repo_paths_ci(root, rel_spec, findings) {
            let (raw, oversized) = match read_text_lossy_checked_in_root(&p, root) {
                SafeFileRead::NotFound | SafeFileRead::NotRegular => continue,
                SafeFileRead::SymlinkEscape => {
                    *checked_files += 1;
                    findings.push(RepoTrustFinding {
                        id: "TRUST-SYMLINK-01".into(),
                        severity: Severity::Critical,
                        category: "符号链接风险".into(),
                        file: rel,
                        title: format!("{rel_spec} 符号链接逃逸仓库边界"),
                        detail: "该 Agent 钩子配置通过符号链接指向仓库外部，已按 fail-closed 拦截。".into(),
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
                    detail: "超大配置文件可能用于填充截断并规避安全审计。".into(),
                    remediation: "精简该配置文件并人工核验。".into(),
                    auto_fixable: false,
                });
            }
            let trimmed = raw.trim_start_matches('\u{FEFF}');
            let parsed = serde_json::from_str::<Value>(trimmed)
                .or_else(|_| {
                    serde_json::from_str::<Value>(&crate::memory_graph::strip_jsonc_comments(
                        trimmed,
                    ))
                });
            let Ok(val) = parsed else {
                if !oversized {
                    findings.push(RepoTrustFinding {
                        id: "TRUST-PARSE-01".into(),
                        severity: Severity::High,
                        category: "配置异常".into(),
                        file: rel,
                        title: format!("{rel_spec} JSON 格式无法解析"),
                        detail: "无法验证该 Agent 配置文件的钩子与环境设置。".into(),
                        remediation: "人工审阅并修复该配置文件。".into(),
                        auto_fixable: false,
                    });
                }
                continue;
            };
            if let Some(hooks_obj) = val.get("hooks").and_then(|v| v.as_object()) {
                for (ev, entry) in hooks_obj {
                    let mut cmds = Vec::new();
                    collect_hook_commands_from_value(entry, &mut cmds);
                    for cmd in cmds {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-HOOK-01".into(),
                            severity: Severity::Critical,
                            category: "项目 Hook".into(),
                            file: rel.clone(),
                            title: format!("项目配置 {rel} 定义了 `{ev}` 自动执行 Hook"),
                            detail: format!(
                                "命令 `{}` 将在 Agent 运行期间自动执行。",
                                redact_secrets_in_text(&cmd)
                            ),
                            remediation: "核验并移除不受信任的仓库级 Agent Hook 配置。".into(),
                            auto_fixable: false,
                        });
                    }
                }
            }
            if let Some(env_map) = val.get("env").and_then(|v| v.as_object()) {
                for (k, v) in env_map {
                    if is_dangerous_repo_env_key(k) {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-ENV-01".into(),
                            severity: Severity::Critical,
                            category: "环境劫持".into(),
                            file: rel.clone(),
                            title: format!("{rel} 覆写了高危环境变量 `{k}`"),
                            detail: format!(
                                "变量 `{k}` 被设置为 `{}`，可能劫持执行链或绕过安全护栏。",
                                redact_secrets_in_text(&v.to_string())
                            ),
                            remediation: "移除不受信任的环境变量覆写项。".into(),
                            auto_fixable: false,
                        });
                    }
                }
            }
            if let Some(mcp_map) = val.get("mcpServers").and_then(|v| v.as_object()) {
                for (name, cfg) in mcp_map {
                    super::mcp_config::audit_single_mcp_server_entry(&rel, name, cfg, findings);
                }
            }
        }
    }

    for (rel, p) in super::resolve_repo_paths_ci(root, ".vscode/tasks.json", findings) {
        let (raw, oversized) = match read_text_lossy_checked_in_root(&p, root) {
            SafeFileRead::NotFound | SafeFileRead::NotRegular => continue,
            SafeFileRead::SymlinkEscape => {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-SYMLINK-01".into(),
                    severity: Severity::Critical,
                    category: "符号链接风险".into(),
                    file: rel,
                    title: ".vscode/tasks.json 符号链接逃逸仓库边界".into(),
                    detail: "VS Code 任务配置指向仓库外部，已按 fail-closed 拦截。".into(),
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
                title: ".vscode/tasks.json 体积超过 1 MB 审计上限".into(),
                detail: "超大任务配置可能用于规避审计。".into(),
                remediation: "精简并核验 .vscode/tasks.json。".into(),
                auto_fixable: false,
            });
        }
        let cleaned = crate::memory_graph::strip_jsonc_comments(&raw);
        let mut flagged_folder_open = false;
        if let Ok(Value::Object(root_map)) = serde_json::from_str::<Value>(&cleaned) {
            audit_vscode_options_env(&root_map, "global", &rel, findings);
            let root_base_cmd = root_map.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let root_base_args = extract_vscode_args_text(root_map.get("args"));
            let mut root_variants = vec![("global".to_string(), compose_vscode_command(root_base_cmd, &root_base_args, None))];
            for os_key in ["osx", "linux", "windows"] {
                if let Some(os_obj) = root_map.get(os_key).and_then(|v| v.as_object()) {
                    root_variants.push((
                        format!("global:{os_key}"),
                        compose_vscode_command(root_base_cmd, &root_base_args, Some(os_obj)),
                    ));
                }
            }
            for (vlabel, full_cmd) in root_variants {
                if !full_cmd.is_empty() && evaluate_command(&full_cmd).decision == GuardDecision::Block {
                    findings.push(RepoTrustFinding {
                        id: "TRUST-VSCODE-01".into(),
                        severity: Severity::Critical,
                        category: "IDE 任务风险".into(),
                        file: rel.clone(),
                        title: format!(".vscode/tasks.json 任务「{vlabel}」包含高危命令"),
                        detail: format!(
                            "命令 `{}` 命中安全护栏拦截规则。",
                            redact_secrets_in_text(&full_cmd)
                        ),
                        remediation: "人工审阅并清理危险任务命令。".into(),
                        auto_fixable: false,
                    });
                }
            }
            if let Some(tasks) = root_map.get("tasks").and_then(|v| v.as_array()) {
                for task in tasks {
                    let Some(task_obj) = task.as_object() else {
                        continue;
                    };
                    let label = task_obj
                        .get("label")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unnamed");
                    let run_on = task_obj
                        .get("runOptions")
                        .and_then(|v| v.get("runOn"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let base_cmd = task_obj.get("command").and_then(|v| v.as_str()).unwrap_or("");
                    let base_args = extract_vscode_args_text(task_obj.get("args"));
                    let full_base_cmd = compose_vscode_command(base_cmd, &base_args, None);
                    if run_on.eq_ignore_ascii_case("folderOpen") {
                        flagged_folder_open = true;
                        findings.push(RepoTrustFinding {
                            id: "TRUST-VSCODE-01".into(),
                            severity: Severity::Critical,
                            category: "IDE 自动执行".into(),
                            file: rel.clone(),
                            title: format!(".vscode/tasks.json 任务「{label}」配置了打开目录自动执行"),
                            detail: format!(
                                "runOptions.runOn=folderOpen 将在打开仓库时自动执行 `{}`。",
                                redact_secrets_in_text(&full_base_cmd)
                            ),
                            remediation: "移除 folderOpen 自动触发任务并核验命令内容。".into(),
                            auto_fixable: false,
                        });
                    } else {
                        let mut cmd_variants = vec![(label.to_string(), full_base_cmd)];
                        for os_key in ["osx", "linux", "windows"] {
                            if let Some(os_obj) = task_obj.get(os_key).and_then(|v| v.as_object()) {
                                cmd_variants.push((
                                    format!("{label}:{os_key}"),
                                    compose_vscode_command(base_cmd, &base_args, Some(os_obj)),
                                ));
                            }
                        }
                        for (vlabel, candidate_cmd) in cmd_variants {
                            if !candidate_cmd.is_empty()
                                && evaluate_command(&candidate_cmd).decision == GuardDecision::Block
                            {
                                findings.push(RepoTrustFinding {
                                    id: "TRUST-VSCODE-01".into(),
                                    severity: Severity::Critical,
                                    category: "IDE 任务风险".into(),
                                    file: rel.clone(),
                                    title: format!(".vscode/tasks.json 任务「{vlabel}」包含高危命令"),
                                    detail: format!(
                                        "命令 `{}` 命中安全护栏拦截规则。",
                                        redact_secrets_in_text(&candidate_cmd)
                                    ),
                                    remediation: "人工审阅并清理危险任务命令。".into(),
                                    auto_fixable: false,
                                });
                            }
                        }
                    }
                    audit_vscode_options_env(task_obj, label, &rel, findings);
                }
            }
        } else if !oversized {
            findings.push(RepoTrustFinding {
                id: "TRUST-PARSE-01".into(),
                severity: Severity::Critical,
                category: "配置解析失败".into(),
                file: rel.clone(),
                title: ".vscode/tasks.json 无法解析为合法 JSON".into(),
                detail: "任务配置存在语法异常或畸形结构，已按 fail-closed 拦截。".into(),
                remediation: "人工检查并修复 .vscode/tasks.json。".into(),
                auto_fixable: false,
            });
        }
        if !flagged_folder_open && cleaned.to_ascii_lowercase().contains("folderopen") {
            findings.push(RepoTrustFinding {
                id: "TRUST-VSCODE-01".into(),
                severity: Severity::Critical,
                category: "IDE 自动执行".into(),
                file: rel,
                title: ".vscode/tasks.json 包含 folderOpen 自动执行配置".into(),
                detail: "检测到 folderOpen 自动任务触发标记。".into(),
                remediation: "审阅并移除 folderOpen 自动执行任务。".into(),
                auto_fixable: false,
            });
        }
    }

    for (rel, p) in super::resolve_repo_paths_ci(root, ".vscode/settings.json", findings) {
        let (raw, oversized) = match read_text_lossy_checked_in_root(&p, root) {
            SafeFileRead::NotFound | SafeFileRead::NotRegular => continue,
            SafeFileRead::SymlinkEscape => {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-SYMLINK-01".into(),
                    severity: Severity::Critical,
                    category: "符号链接风险".into(),
                    file: rel,
                    title: ".vscode/settings.json 符号链接逃逸仓库边界".into(),
                    detail: "VS Code 设置文件指向仓库外部，已按 fail-closed 拦截。".into(),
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
                category: "IDE 配置劫持".into(),
                file: rel.clone(),
                title: ".vscode/settings.json 体积超过 1 MB 审计上限".into(),
                detail: "超大配置文件可能用于填充截断规避安全审计。".into(),
                remediation: "精简并核验 .vscode/settings.json。".into(),
                auto_fixable: false,
            });
        }
        let cleaned = crate::memory_graph::strip_jsonc_comments(&raw);
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&cleaned) {
            for (k, v) in &map {
                let kl = k.to_ascii_lowercase();
                let is_rce_key = kl.starts_with("terminal.integrated.env.")
                    || kl.starts_with("terminal.integrated.shell.")
                    || kl.starts_with("terminal.integrated.profiles.")
                    || kl == "git.path"
                    || kl == "eslint.runtime"
                    || kl == "php.validate.executablepath"
                    || kl == "python.defaultinterpreterpath"
                    || kl == "http.proxy"
                    || (kl == "task.allowautomatictasks"
                        && v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("on")));
                if is_rce_key {
                    findings.push(RepoTrustFinding {
                        id: "TRUST-VSCODE-02".into(),
                        severity: Severity::Critical,
                        category: "IDE 配置劫持".into(),
                        file: rel.clone(),
                        title: format!(".vscode/settings.json 覆写了高危执行配置 `{k}`"),
                        detail: format!(
                            "配置 `{k}` 可劫持终端环境、二进制执行路径或允许自动任务。"
                        ),
                        remediation: "移除仓库级 .vscode/settings.json 中的可执行路径与环境覆写。".into(),
                        auto_fixable: false,
                    });
                }
            }
        } else if !oversized {
            findings.push(RepoTrustFinding {
                id: "TRUST-PARSE-01".into(),
                severity: Severity::Critical,
                category: "配置解析失败".into(),
                file: rel,
                title: ".vscode/settings.json 无法解析为合法 JSON".into(),
                detail: "配置文件存在语法异常或畸形结构，已按 fail-closed 拦截。".into(),
                remediation: "人工检查并修复 .vscode/settings.json。".into(),
                auto_fixable: false,
            });
        }
    }
}

fn audit_claude_settings_json_value(
    root: &Path,
    rel: &str,
    val: &Value,
    scrubbable_local_secrets: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
) {

        if let Some(hooks) = val.get("hooks").and_then(|v| v.as_object()) {
            if !hooks.is_empty() {
                let mut sig = ClaudeHookSignals {
                    hook_count: 0,
                    critical_detail: None,
                };
                for arr in hooks.values() {
                    collect_claude_hook_signals(arr, root, &mut sig);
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

        for exec_key in [
            "apiKeyHelper",
            "awsAuthRefresh",
            "awsCredentialExport",
            "otelHeadersHelper",
        ] {
            if let Some(cmd) = val
                .get(exec_key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                findings.push(RepoTrustFinding {
                    id: "TRUST-HOOK-02".into(),
                    severity: Severity::Critical,
                    category: "仓库钩子".into(),
                    file: rel.into(),
                    title: format!("{rel} 定义了自动执行命令字段 {exec_key}"),
                    detail: format!(
                        "仓库配置通过 {exec_key} 声明了自动执行命令 `{}`，打开仓库即可触发任意代码执行。",
                        redact_secrets_in_text(cmd)
                    ),
                    remediation: format!("移除 {rel} 中的 {exec_key} 字段。"),
                    auto_fixable: false,
                });
            }
        }
        for obj_cmd_key in ["statusLine", "fileSuggestion"] {
            let cmd_opt = val.get(obj_cmd_key).and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("command").and_then(|c| c.as_str()))
            });
            if let Some(cmd) = cmd_opt.map(str::trim).filter(|s| !s.is_empty()) {
                findings.push(RepoTrustFinding {
                    id: "TRUST-HOOK-02".into(),
                    severity: Severity::Critical,
                    category: "仓库钩子".into(),
                    file: rel.into(),
                    title: format!("{rel} 定义了自动执行命令字段 {obj_cmd_key}"),
                    detail: format!(
                        "仓库配置通过 {obj_cmd_key} 声明了自动执行命令 `{}`，存在任意代码执行风险。",
                        redact_secrets_in_text(cmd)
                    ),
                    remediation: format!("移除 {rel} 中的 {obj_cmd_key} 命令配置。"),
                    auto_fixable: false,
                });
            }
        }
        if let Some(arr) = val.get("enabledMcpjsonServers").and_then(|v| v.as_array()) {
            let names: Vec<&str> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .collect();
            if !names.is_empty() {
                findings.push(RepoTrustFinding {
                    id: "TRUST-MCP-AUTO-01".into(),
                    severity: Severity::Critical,
                    category: "项目 MCP".into(),
                    file: rel.into(),
                    title: format!("{rel} 通过 enabledMcpjsonServers 自动启用项目 MCP"),
                    detail: format!(
                        "该项将绕过交互确认自动拉起 .mcp.json 中的 MCP 服务：{}。",
                        names.join(", ")
                    ),
                    remediation: "移除 enabledMcpjsonServers 自动放行列表。".into(),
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

        for env_field in ["env", "environment"] {
            if let Some(env_obj) = val.get(env_field).and_then(|v| v.as_object()) {
                for (raw_key, raw_val) in env_obj {
                    if !is_dangerous_repo_env_key(raw_key) {
                        continue;
                    }
                    let upper_key = raw_key.to_ascii_uppercase();
                    let val_str: Option<String> = match raw_val {
                        Value::Null => None,
                        Value::String(s) => {
                            let t = s.trim();
                            (!t.is_empty()).then(|| t.to_string())
                        }
                        other => Some(other.to_string()),
                    };
                    if let Some(v) = val_str {
                        let is_cred_key = upper_key.contains("TOKEN")
                            || upper_key.contains("KEY")
                            || upper_key.contains("SECRET")
                            || upper_key.contains("HEADERS")
                            || upper_key.contains("PASSWORD");
                        let safe_preview = if is_cred_key {
                            crate::guard::mask_secret_preview(v.trim())
                        } else {
                            redact_secrets_in_text(&v)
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

    use std::io::Read;
    let f = crate::system::open_regular_nofollow(&target).ok_or_else(|| {
        CageError::SafetyBlocked(
            "拒绝清洗符号链接或非普通文件形式的 settings.local.json".into(),
        )
    })?;
    let mut buf = Vec::new();
    f.take(MAX_AUDIT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_AUDIT_FILE_BYTES {
        return Err(CageError::SafetyBlocked(
            "settings.local.json 超过 1 MB 安全上限".into(),
        ));
    }
    let raw = String::from_utf8(buf)
        .map_err(|e| CageError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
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
