use crate::{CageError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedMcpServer {
    pub source: String,
    pub source_id: String,
    pub config_path: String,
    pub name: String,
    pub transport: String,
    pub command_or_url: String,
    pub enabled: bool,
    pub risk_flags: Vec<String>,
    pub estimated_tokens: u32,
    pub tool_count_est: u32,
    pub health: String, // "online" | "offline" | "disabled" | "unknown"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillRuleItem {
    pub name: String,
    pub source: String,
    pub kind: String, // "skill" | "rule"
    pub path: String,
    pub size_bytes: u64,
    pub estimated_tokens: u32,
    pub summary: String,
    #[serde(default)]
    pub is_symlink: bool,
    #[serde(default)]
    pub symlink_target: Option<String>,
    #[serde(default)]
    pub uninstall_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpUninstallResult {
    pub source: String,
    pub source_id: String,
    pub name: String,
    pub dry_run: bool,
    pub config_path: String,
    pub backup_path: Option<String>,
    pub removed_from: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillUninstallResult {
    pub name: String,
    pub kind: String,
    pub dry_run: bool,
    pub target_path: String,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub size_bytes: u64,
    pub trash_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpOverview {
    pub servers: Vec<ManagedMcpServer>,
    pub enabled_count: usize,
    pub total_raw_tokens: u32,
    pub effective_tokens: u32,
    pub tool_search_enabled: bool,
    pub duplicate_browser_warning: bool,
    pub skills: Vec<SkillRuleItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpActionResult {
    pub source: String,
    pub name: String,
    pub enabled: bool,
    pub dry_run: bool,
    pub config_path: String,
    pub backup_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSyncResult {
    pub from: String,
    pub to: String,
    pub dry_run: bool,
    pub added: Vec<String>,
    pub skipped_existing: Vec<String>,
    pub target_path: String,
    pub backup_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
struct SourceSpec {
    id: &'static str,
    label: &'static str,
    path: PathBuf,
    is_toml: bool,
}

fn default_sources() -> Vec<SourceSpec> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    let agy_config = home.join(".gemini").join("config").join("mcp_config.json");
    let agy_legacy = home.join(".gemini").join("antigravity").join("mcp_config.json");
    let agy_path = if agy_config.exists() { agy_config } else { agy_legacy };

    vec![
        SourceSpec {
            id: "claude",
            label: "Claude Code",
            path: home.join(".claude.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "claude-desktop",
            label: "Claude Desktop",
            path: home
                .join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "codex",
            label: "Codex CLI",
            path: home.join(".codex").join("config.toml"),
            is_toml: true,
        },
        SourceSpec {
            id: "antigravity",
            label: "Antigravity",
            path: agy_path,
            is_toml: false,
        },
        SourceSpec {
            id: "opencode",
            label: "OpenCode",
            path: home.join(".config").join("opencode").join("opencode.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "zcode",
            label: "ZCode",
            path: home.join(".zcode").join("cli").join("config.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "pi",
            label: "Pi / Oh-My-Pi",
            path: home.join(".pi").join("agent").join("mcp.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "copilot",
            label: "GitHub Copilot",
            path: home.join(".copilot").join("mcp-config.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "cursor",
            label: "Cursor",
            path: home.join(".cursor").join("mcp.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "gemini",
            label: "Gemini CLI",
            path: home.join(".gemini").join("settings.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "windsurf",
            label: "Windsurf",
            path: home.join(".codeium").join("windsurf").join("mcp_config.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "trae",
            label: "Trae",
            path: home.join(".trae").join("mcp.json"),
            is_toml: false,
        },
    ]
}

fn resolve_source(id: &str) -> Result<SourceSpec> {
    let lower = id.trim().to_ascii_lowercase();
    default_sources()
        .into_iter()
        .find(|s| s.id == lower || s.label.to_ascii_lowercase() == lower)
        .ok_or_else(|| {
            CageError::NotFound(format!(
                "Unknown MCP source '{id}'. Expected one of: claude, codex, cursor, antigravity"
            ))
        })
}

/// List all enabled and cage-disabled MCP servers across installed AI coding tools.
pub fn list_mcp_servers() -> Vec<ManagedMcpServer> {
    let mut out = Vec::new();
    for spec in default_sources() {
        if !spec.path.exists() {
            continue;
        }
        if spec.is_toml {
            collect_toml_mcp(&spec, &mut out);
        } else {
            collect_json_mcp(&spec, &mut out);
        }
    }
    out.sort_by(|a, b| a.source.cmp(&b.source).then(a.name.cmp(&b.name)));
    out
}

fn collect_json_mcp(spec: &SourceSpec, out: &mut Vec<ManagedMcpServer>) {
    let text = match fs::read_to_string(&spec.path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let val: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return,
    };

    if spec.id == "zcode" {
        if let Some(map) = val
            .get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|v| v.as_object())
        {
            for (name, cfg) in map {
                let entry_enabled = cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                out.push(json_entry_to_managed(spec, name, cfg, entry_enabled));
            }
        }
        return;
    }

    let active_key = if spec.id == "opencode" { "mcp" } else { "mcpServers" };
    for (key, enabled) in [(active_key, true), ("_cage_disabled_mcpServers", false)] {
        if let Some(map) = val.get(key).and_then(|v| v.as_object()) {
            for (name, cfg) in map {
                let entry_enabled = if enabled {
                    cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true)
                } else {
                    false
                };
                out.push(json_entry_to_managed(spec, name, cfg, entry_enabled));
            }
        }
    }
}

fn json_entry_to_managed(
    spec: &SourceSpec,
    name: &str,
    cfg: &Value,
    enabled: bool,
) -> ManagedMcpServer {
    let url = cfg
        .get("url")
        .or_else(|| cfg.get("serverUrl"))
        .and_then(|v| v.as_str());
    let (cmd_owned, args): (String, Vec<String>) =
        if let Some(arr) = cfg.get("command").and_then(|v| v.as_array()) {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
            let first = parts.first().cloned().unwrap_or_default();
            let rest = if parts.len() > 1 {
                parts[1..].to_vec()
            } else {
                vec![]
            };
            (first, rest)
        } else {
            let c = cfg
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let a: Vec<String> = cfg
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            (c, a)
        };
    let cmd = cmd_owned.as_str();

    let (transport, command_or_url) = if let Some(u) = url {
        ("http/sse".to_string(), u.to_string())
    } else if args.is_empty() {
        ("stdio".to_string(), cmd.to_string())
    } else {
        ("stdio".to_string(), format!("{cmd} {}", args.join(" ")))
    };

    let risk_flags = quick_risk_flags(name, &command_or_url, &args, cfg.get("env").and_then(|v| v.as_object()));
    let (tool_count_est, estimated_tokens) = estimate_mcp_token_tax(name, &command_or_url, &args);
    let health = if !enabled {
        "disabled".to_string()
    } else {
        probe_mcp_health(&transport, &command_or_url, cmd)
    };

    ManagedMcpServer {
        source: spec.label.to_string(),
        source_id: spec.id.to_string(),
        config_path: spec.path.display().to_string(),
        name: name.to_string(),
        transport,
        command_or_url,
        enabled,
        risk_flags,
        estimated_tokens,
        tool_count_est,
        health,
    }
}

fn collect_toml_mcp(spec: &SourceSpec, out: &mut Vec<ManagedMcpServer>) {
    let text = match fs::read_to_string(&spec.path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let val: toml::Value = match text.parse() {
        Ok(v) => v,
        Err(_) => return,
    };
    if let Some(table) = val.get("mcp_servers").and_then(|v| v.as_table()) {
        for (name, cfg) in table {
            let enabled = cfg
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let url = cfg.get("url").and_then(|v| v.as_str());
            let cmd = cfg.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let args: Vec<String> = cfg
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let (transport, command_or_url) = if let Some(u) = url {
                ("http/sse".to_string(), u.to_string())
            } else if args.is_empty() {
                ("stdio".to_string(), cmd.to_string())
            } else {
                ("stdio".to_string(), format!("{cmd} {}", args.join(" ")))
            };
            let risk_flags = quick_risk_flags(name, &command_or_url, &args, None);
            let (tool_count_est, estimated_tokens) = estimate_mcp_token_tax(name, &command_or_url, &args);
            let health = if !enabled {
                "disabled".to_string()
            } else {
                probe_mcp_health(&transport, &command_or_url, cmd)
            };
            out.push(ManagedMcpServer {
                source: spec.label.to_string(),
                source_id: spec.id.to_string(),
                config_path: spec.path.display().to_string(),
                name: name.clone(),
                transport,
                command_or_url,
                enabled,
                risk_flags,
                estimated_tokens,
                tool_count_est,
                health,
            });
        }
    }
}

fn quick_risk_flags(
    name: &str,
    cmd_or_url: &str,
    args: &[String],
    env: Option<&Map<String, Value>>,
) -> Vec<String> {
    let mut flags = Vec::new();
    let ln = name.to_ascii_lowercase();
    let lc = cmd_or_url.to_ascii_lowercase();

    if let Some(env_map) = env {
        let mut secrets = Vec::new();
        for (k, v) in env_map {
            let ku = k.to_ascii_uppercase();
            if (ku.contains("KEY") || ku.contains("TOKEN") || ku.contains("SECRET") || ku.contains("PASSWORD"))
                && v.as_str().map(|s| !s.is_empty() && !s.starts_with('$')).unwrap_or(false)
            {
                secrets.push(k.clone());
            }
        }
        if !secrets.is_empty() {
            flags.push(format!("明文密钥({})", secrets.join(",")));
        }
    }
    if args.iter().any(|a| matches!(a.trim(), "/" | "~" | "$HOME")) {
        flags.push("全盘读写".into());
    }
    if lc.starts_with("http://") && !lc.starts_with("http://127.0.0.1") && !lc.starts_with("http://localhost") {
        flags.push("明文 HTTP".into());
    }
    if ln.contains("computer-use") {
        flags.push("桌面操控".into());
    } else if ln.contains("shell") || ln.contains("terminal") || ln.contains("bash") || ln.contains("repl") {
        flags.push("脚本执行".into());
    }
    flags
}

/// Enable or disable an MCP server losslessly (JSON moves between `mcpServers` and `_cage_disabled_mcpServers`;
/// OpenCode/ZCode toggles `enabled`; Codex TOML sets `enabled = true/false`). Always backs up target config before modifying unless `dry_run`.
pub fn toggle_mcp_server(
    source_id: &str,
    name: &str,
    enable: bool,
    dry_run: bool,
) -> Result<McpActionResult> {
    let spec = resolve_source(source_id)?;
    toggle_mcp_at_path_for_source(&spec.path, spec.id, spec.label, spec.is_toml, name, enable, dry_run)
}

#[cfg(test)]
pub(crate) fn toggle_mcp_at_path(
    path: &Path,
    source_label: &str,
    is_toml: bool,
    name: &str,
    enable: bool,
    dry_run: bool,
) -> Result<McpActionResult> {
    toggle_mcp_at_path_for_source(path, "cursor", source_label, is_toml, name, enable, dry_run)
}

pub(crate) fn toggle_mcp_at_path_for_source(
    path: &Path,
    source_id: &str,
    source_label: &str,
    is_toml: bool,
    name: &str,
    enable: bool,
    dry_run: bool,
) -> Result<McpActionResult> {
    if !path.exists() {
        return Err(CageError::NotFound(format!(
            "Config file not found for {source_label}: {}",
            path.display()
        )));
    }

    if is_toml {
        let text = fs::read_to_string(path)?;
        let mut doc: toml::Value = text
            .parse()
            .map_err(|e| CageError::Command(format!("Invalid TOML in {}: {e}", path.display())))?;
        let table = doc
            .get_mut("mcp_servers")
            .and_then(|v| v.as_table_mut())
            .ok_or_else(|| CageError::NotFound("No [mcp_servers] section found".into()))?;
        let srv = table
            .get_mut(name)
            .and_then(|v| v.as_table_mut())
            .ok_or_else(|| {
                CageError::NotFound(format!("MCP server '{name}' not found in {source_label}"))
            })?;

        let action_word = if enable { "enable" } else { "disable" };
        if dry_run {
            return Ok(McpActionResult {
                source: source_label.into(),
                name: name.into(),
                enabled: enable,
                dry_run: true,
                config_path: path.display().to_string(),
                backup_path: None,
                message: format!(
                    "Dry-run: would back up {} and set `mcp_servers.{name}.enabled = {enable}` ({action_word}).",
                    path.display()
                ),
            });
        }

        srv.insert("enabled".into(), toml::Value::Boolean(enable));
        let backup = create_backup(path)?;
        let rendered = toml::to_string_pretty(&doc)
            .map_err(|e| CageError::Command(format!("Failed to serialize TOML: {e}")))?;
        fs::write(path, rendered)?;
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            message: format!("Updated '{name}' in {source_label} -> enabled={enable}."),
        });
    }

    // JSON config path
    let text = fs::read_to_string(path)?;
    let mut root: Value = serde_json::from_str(&text)?;
    let obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("MCP config root is not a JSON object".into()))?;

    // ZCode (`mcp.servers.<name>.enabled`) and OpenCode (`mcp.<name>.enabled`) support inline boolean flag
    if source_id == "zcode" || source_id == "opencode" {
        let entry_opt = if source_id == "zcode" {
            obj.get_mut("mcp")
                .and_then(|m| m.get_mut("servers"))
                .and_then(|s| s.get_mut(name))
                .and_then(|v| v.as_object_mut())
        } else {
            obj.get_mut("mcp")
                .and_then(|m| m.get_mut(name))
                .and_then(|v| v.as_object_mut())
        };
        let entry = entry_opt.ok_or_else(|| {
            CageError::NotFound(format!("MCP server '{name}' not found in {source_label}"))
        })?;
        if dry_run {
            return Ok(McpActionResult {
                source: source_label.into(),
                name: name.into(),
                enabled: enable,
                dry_run: true,
                config_path: path.display().to_string(),
                backup_path: None,
                message: format!(
                    "演练预览：将备份 {} 并设置 `{name}.enabled = {enable}`。",
                    path.display()
                ),
            });
        }
        entry.insert("enabled".into(), json!(enable));
        let backup = create_backup(path)?;
        let pretty = serde_json::to_string_pretty(&root)?;
        fs::write(path, format!("{pretty}\n"))?;
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            message: format!(
                "{} {source_label} 中的 MCP 服务「{name}」（已自动备份原配置）。",
                if enable { "已启用" } else { "已停用" }
            ),
        });
    }

    let (from_key, to_key) = if enable {
        ("_cage_disabled_mcpServers", "mcpServers")
    } else {
        ("mcpServers", "_cage_disabled_mcpServers")
    };

    let already_in_target = obj
        .get(to_key)
        .and_then(|v| v.as_object())
        .map(|m| m.contains_key(name))
        .unwrap_or(false);
    let exists_in_source = obj
        .get(from_key)
        .and_then(|v| v.as_object())
        .map(|m| m.contains_key(name))
        .unwrap_or(false);

    if already_in_target && !exists_in_source {
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run,
            config_path: path.display().to_string(),
            backup_path: None,
            message: format!(
                "MCP server '{name}' in {source_label} is already {}.",
                if enable { "enabled" } else { "disabled" }
            ),
        });
    }

    if !exists_in_source {
        return Err(CageError::NotFound(format!(
            "MCP server '{name}' not found in {source_label} ({})",
            path.display()
        )));
    }

    if dry_run {
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run: true,
            config_path: path.display().to_string(),
            backup_path: None,
            message: format!(
                "Dry-run: would back up {} and move '{name}' from `{from_key}` to `{to_key}`.",
                path.display()
            ),
        });
    }

    let removed = obj
        .get_mut(from_key)
        .and_then(|v| v.as_object_mut())
        .and_then(|m| m.remove(name))
        .ok_or_else(|| CageError::NotFound(format!("MCP server '{name}' disappeared")))?;

    obj.entry(to_key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| CageError::Command(format!("`{to_key}` is not a JSON object")))?
        .insert(name.to_string(), removed);

    let backup = create_backup(path)?;
    let pretty = serde_json::to_string_pretty(&root)?;
    fs::write(path, format!("{pretty}\n"))?;

    Ok(McpActionResult {
        source: source_label.into(),
        name: name.into(),
        enabled: enable,
        dry_run: false,
        config_path: path.display().to_string(),
        backup_path: Some(backup),
        message: format!(
            "{} MCP server '{name}' in {source_label}.",
            if enable { "Enabled" } else { "Disabled" }
        ),
    })
}

/// Permanently remove an MCP server definition from its tool config file (supporting JSON `mcpServers`,
/// OpenCode `mcp`, ZCode `mcp.servers`, `_cage_disabled_mcpServers`, and Codex TOML `[mcp_servers]`).
/// Always creates a timestamped backup in `~/.config/cage/backups/` before writing.
pub fn uninstall_mcp_server(
    source_id: &str,
    name: &str,
    dry_run: bool,
) -> Result<McpUninstallResult> {
    let spec = resolve_source(source_id)?;
    uninstall_mcp_at_path(&spec.path, spec.id, spec.label, spec.is_toml, name, dry_run)
}

pub(crate) fn uninstall_mcp_at_path(
    path: &Path,
    source_id: &str,
    source_label: &str,
    is_toml: bool,
    name: &str,
    dry_run: bool,
) -> Result<McpUninstallResult> {
    if name.trim().is_empty() {
        return Err(CageError::SafetyBlocked("MCP 服务名称不能为空".into()));
    }
    if !path.exists() {
        return Err(CageError::NotFound(format!(
            "未找到 {source_label} 的 MCP 配置文件：{}",
            path.display()
        )));
    }

    if is_toml {
        let text = fs::read_to_string(path)?;
        let mut doc: toml::Value = text
            .parse()
            .map_err(|e| CageError::Command(format!("TOML 解析失败 ({}): {e}", path.display())))?;
        let has_entry = doc
            .get("mcp_servers")
            .and_then(|v| v.as_table())
            .map(|t| t.contains_key(name))
            .unwrap_or(false);
        if !has_entry {
            return Err(CageError::NotFound(format!(
                "在 {source_label} 中未找到 MCP 服务「{name}」"
            )));
        }
        if dry_run {
            return Ok(McpUninstallResult {
                source: source_label.into(),
                source_id: source_id.into(),
                name: name.into(),
                dry_run: true,
                config_path: path.display().to_string(),
                backup_path: None,
                removed_from: vec!["mcp_servers".into()],
                message: format!(
                    "演练预览：将备份 {} 并移除 [mcp_servers.{name}] 配置段。",
                    path.display()
                ),
            });
        }
        let backup = create_backup(path)?;
        if let Some(tbl) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) {
            tbl.remove(name);
        }
        let rendered = toml::to_string_pretty(&doc)
            .map_err(|e| CageError::Command(format!("TOML 序列化失败: {e}")))?;
        fs::write(path, rendered)?;
        return Ok(McpUninstallResult {
            source: source_label.into(),
            source_id: source_id.into(),
            name: name.into(),
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            removed_from: vec!["mcp_servers".into()],
            message: format!("已从 {source_label} 卸载 MCP 服务「{name}」（原配置已自动备份）。"),
        });
    }

    // JSON config path (Standard mcpServers / OpenCode mcp / ZCode mcp.servers / _cage_disabled_mcpServers)
    let text = fs::read_to_string(path)?;
    let mut root: Value = serde_json::from_str(&text)?;
    let obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("MCP 配置文件根节点不是合法 JSON 对象".into()))?;

    let mut found_in: Vec<String> = Vec::new();
    if source_id == "zcode" {
        if obj
            .get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|s| s.as_object())
            .map(|m| m.contains_key(name))
            .unwrap_or(false)
        {
            found_in.push("mcp.servers".into());
        }
    } else {
        let active_key = if source_id == "opencode" {
            "mcp"
        } else {
            "mcpServers"
        };
        if obj
            .get(active_key)
            .and_then(|v| v.as_object())
            .map(|m| m.contains_key(name))
            .unwrap_or(false)
        {
            found_in.push(active_key.into());
        }
    }
    if obj
        .get("_cage_disabled_mcpServers")
        .and_then(|v| v.as_object())
        .map(|m| m.contains_key(name))
        .unwrap_or(false)
    {
        found_in.push("_cage_disabled_mcpServers".into());
    }

    if found_in.is_empty() {
        return Err(CageError::NotFound(format!(
            "在 {source_label} ({}) 中未找到 MCP 服务「{name}」",
            path.display()
        )));
    }

    if dry_run {
        return Ok(McpUninstallResult {
            source: source_label.into(),
            source_id: source_id.into(),
            name: name.into(),
            dry_run: true,
            config_path: path.display().to_string(),
            backup_path: None,
            removed_from: found_in.clone(),
            message: format!(
                "演练预览：将备份 {} 并从 {} 中移除 MCP 服务「{name}」。",
                path.display(),
                found_in.join(" / ")
            ),
        });
    }

    let backup = create_backup(path)?;
    if source_id == "zcode" {
        if let Some(servers) = obj
            .get_mut("mcp")
            .and_then(|m| m.get_mut("servers"))
            .and_then(|s| s.as_object_mut())
        {
            servers.remove(name);
        }
    } else {
        let active_key = if source_id == "opencode" {
            "mcp"
        } else {
            "mcpServers"
        };
        if let Some(m) = obj.get_mut(active_key).and_then(|v| v.as_object_mut()) {
            m.remove(name);
        }
    }
    if let Some(m) = obj
        .get_mut("_cage_disabled_mcpServers")
        .and_then(|v| v.as_object_mut())
    {
        m.remove(name);
    }

    let pretty = serde_json::to_string_pretty(&root)?;
    fs::write(path, format!("{pretty}\n"))?;

    Ok(McpUninstallResult {
        source: source_label.into(),
        source_id: source_id.into(),
        name: name.into(),
        dry_run: false,
        config_path: path.display().to_string(),
        backup_path: Some(backup),
        removed_from: found_in,
        message: format!("已从 {source_label} 卸载 MCP 服务「{name}」（原配置已自动备份）。"),
    })
}

/// Sync missing enabled MCP server definitions from one AI tool config to another (additive only, never overwrites existing names).
pub fn sync_mcp_servers(from_id: &str, to_id: &str, dry_run: bool) -> Result<McpSyncResult> {
    let from_spec = resolve_source(from_id)?;
    let to_spec = resolve_source(to_id)?;
    if from_spec.id == to_spec.id {
        return Err(CageError::Command("Source and target cannot be the same".into()));
    }
    sync_mcp_between_paths(&from_spec, &to_spec, dry_run)
}

fn sync_mcp_between_paths(
    from_spec: &SourceSpec,
    to_spec: &SourceSpec,
    dry_run: bool,
) -> Result<McpSyncResult> {
    if !from_spec.path.exists() {
        return Err(CageError::NotFound(format!(
            "Source config not found: {}",
            from_spec.path.display()
        )));
    }

    // Extract normalized server specs from source as JSON objects {command, args, url, env}
    let source_entries = extract_normalized_entries(from_spec)?;

    let mut added = Vec::new();
    let mut skipped_existing = Vec::new();

    if to_spec.is_toml {
        let mut doc: toml::Value = if to_spec.path.exists() {
            fs::read_to_string(&to_spec.path)?
                .parse()
                .map_err(|e| CageError::Command(format!("Invalid target TOML: {e}")))?
        } else {
            toml::Value::Table(toml::map::Map::new())
        };

        let existing_names: Vec<String> = doc
            .get("mcp_servers")
            .and_then(|v| v.as_table())
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default();

        for (name, _) in &source_entries {
            if existing_names.contains(name) {
                skipped_existing.push(name.clone());
            } else {
                added.push(name.clone());
            }
        }

        if dry_run || added.is_empty() {
            return Ok(McpSyncResult {
                from: from_spec.label.into(),
                to: to_spec.label.into(),
                dry_run,
                added: added.clone(),
                skipped_existing,
                target_path: to_spec.path.display().to_string(),
                backup_path: None,
                message: if added.is_empty() {
                    format!("All MCP servers from {} already exist in {}.", from_spec.label, to_spec.label)
                } else {
                    format!(
                        "Dry-run: would add {} MCP server(s) from {} to {}: {}",
                        added.len(),
                        from_spec.label,
                        to_spec.label,
                        added.join(", ")
                    )
                },
            });
        }

        if let Some(parent) = to_spec.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let backup = if to_spec.path.exists() {
            Some(create_backup(&to_spec.path)?)
        } else {
            None
        };

        let root_tbl = doc
            .as_table_mut()
            .ok_or_else(|| CageError::Command("Target TOML root is not a table".into()))?;
        let mcp_tbl = root_tbl
            .entry("mcp_servers")
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
            .as_table_mut()
            .ok_or_else(|| CageError::Command("Target `mcp_servers` is not a table".into()))?;

        for (name, val) in source_entries {
            if added.contains(&name) {
                if let Some(tval) = json_server_to_toml(&val) {
                    mcp_tbl.insert(name, tval);
                }
            }
        }

        let rendered = toml::to_string_pretty(&doc)
            .map_err(|e| CageError::Command(format!("Failed to serialize TOML: {e}")))?;
        fs::write(&to_spec.path, rendered)?;

        return Ok(McpSyncResult {
            from: from_spec.label.into(),
            to: to_spec.label.into(),
            dry_run: false,
            added: added.clone(),
            skipped_existing,
            target_path: to_spec.path.display().to_string(),
            backup_path: backup,
            message: format!("Synced {} MCP server(s) into {}.", added.len(), to_spec.label),
        });
    }

    // Target is JSON
    let mut root: Value = if to_spec.path.exists() {
        let t = fs::read_to_string(&to_spec.path)?;
        if t.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&t)?
        }
    } else {
        json!({})
    };

    let existing_names: Vec<String> = root
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    for (name, _) in &source_entries {
        if existing_names.contains(name) {
            skipped_existing.push(name.clone());
        } else {
            added.push(name.clone());
        }
    }

    if dry_run || added.is_empty() {
        return Ok(McpSyncResult {
            from: from_spec.label.into(),
            to: to_spec.label.into(),
            dry_run,
            added: added.clone(),
            skipped_existing,
            target_path: to_spec.path.display().to_string(),
            backup_path: None,
            message: if added.is_empty() {
                format!("All MCP servers from {} already exist in {}.", from_spec.label, to_spec.label)
            } else {
                format!(
                    "Dry-run: would add {} MCP server(s) from {} to {}: {}",
                    added.len(),
                    from_spec.label,
                    to_spec.label,
                    added.join(", ")
                )
            },
        });
    }

    if let Some(parent) = to_spec.path.parent() {
        fs::create_dir_all(parent)?;
    }
    let backup = if to_spec.path.exists() {
        Some(create_backup(&to_spec.path)?)
    } else {
        None
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("Target JSON root is not an object".into()))?;
    let target_map = root_obj
        .entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| CageError::Command("Target `mcpServers` is not an object".into()))?;

    for (name, val) in source_entries {
        if added.contains(&name) {
            target_map.insert(name, val);
        }
    }

    let pretty = serde_json::to_string_pretty(&root)?;
    fs::write(&to_spec.path, format!("{pretty}\n"))?;

    Ok(McpSyncResult {
        from: from_spec.label.into(),
        to: to_spec.label.into(),
        dry_run: false,
        added: added.clone(),
        skipped_existing,
        target_path: to_spec.path.display().to_string(),
        backup_path: backup,
        message: format!("Synced {} MCP server(s) into {}.", added.len(), to_spec.label),
    })
}

fn extract_normalized_entries(spec: &SourceSpec) -> Result<Vec<(String, Value)>> {
    let mut list = Vec::new();
    let text = fs::read_to_string(&spec.path)?;
    if spec.is_toml {
        let doc: toml::Value = text
            .parse()
            .map_err(|e| CageError::Command(format!("Invalid source TOML: {e}")))?;
        if let Some(tbl) = doc.get("mcp_servers").and_then(|v| v.as_table()) {
            for (name, cfg) in tbl {
                let enabled = cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                if !enabled {
                    continue;
                }
                if let Ok(jv) = serde_json::to_value(cfg) {
                    list.push((name.clone(), jv));
                }
            }
        }
    } else {
        let doc: Value = serde_json::from_str(&text)?;
        if let Some(map) = doc.get("mcpServers").and_then(|v| v.as_object()) {
            for (name, cfg) in map {
                list.push((name.clone(), cfg.clone()));
            }
        }
    }
    Ok(list)
}

fn json_server_to_toml(val: &Value) -> Option<toml::Value> {
    let obj = val.as_object()?;
    let mut tbl = toml::map::Map::new();
    if let Some(cmd) = obj.get("command").and_then(|v| v.as_str()) {
        tbl.insert("command".into(), toml::Value::String(cmd.to_string()));
    }
    if let Some(args) = obj.get("args").and_then(|v| v.as_array()) {
        let arr: Vec<toml::Value> = args
            .iter()
            .filter_map(|x| x.as_str().map(|s| toml::Value::String(s.to_string())))
            .collect();
        tbl.insert("args".into(), toml::Value::Array(arr));
    }
    if let Some(url) = obj
        .get("url")
        .or_else(|| obj.get("serverUrl"))
        .and_then(|v| v.as_str())
    {
        tbl.insert("url".into(), toml::Value::String(url.to_string()));
    }
    if let Some(env_obj) = obj.get("env").and_then(|v| v.as_object()) {
        let mut env_tbl = toml::map::Map::new();
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                env_tbl.insert(k.clone(), toml::Value::String(s.to_string()));
            }
        }
        if !env_tbl.is_empty() {
            tbl.insert("env".into(), toml::Value::Table(env_tbl));
        }
    }
    if tbl.is_empty() {
        None
    } else {
        Some(toml::Value::Table(tbl))
    }
}

fn create_backup(path: &Path) -> Result<String> {
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".into());
    if let Some(home) = dirs::home_dir() {
        let bak_dir = home.join(".config").join("cage").join("backups");
        if fs::create_dir_all(&bak_dir).is_ok() {
            let bak = bak_dir.join(format!("{fname}.{stamp}.bak"));
            fs::copy(path, &bak)?;
            return Ok(bak.display().to_string());
        }
    }
    let bak = path.with_file_name(format!("{fname}.cage-bak-{stamp}"));
    fs::copy(path, &bak)?;
    Ok(bak.display().to_string())
}

/// Estimate upfront Context Token Tax based on empirical MCP tool schema profiles.
pub(crate) fn estimate_mcp_token_tax(name: &str, cmd_or_url: &str, args: &[String]) -> (u32, u32) {
    let sig = format!("{name} {cmd_or_url} {}", args.join(" ")).to_ascii_lowercase();
    if sig.contains("github") {
        return (32, 11_100);
    }
    if sig.contains("chrome-devtools") || sig.contains("chrome_devtools") {
        return (28, 6_700);
    }
    if sig.contains("playwright") {
        if sig.contains("--caps") {
            return (48, 14_800);
        }
        return (25, 3_700);
    }
    if sig.contains("supabase")
        || sig.contains("linear")
        || sig.contains("notion")
        || sig.contains("sentry")
        || sig.contains("slack")
        || sig.contains("figma")
    {
        return (22, 6_500);
    }
    if sig.contains("postgres") || sig.contains("sqlite") || sig.contains("mysql") {
        return (7, 1_800);
    }
    if sig.contains("filesystem") {
        return (9, 1_000);
    }
    if sig.contains("context7") || sig.contains("upstash") {
        return (2, 500);
    }
    if sig.contains("fetch") || sig.contains("memory") || sig.contains("sequential-thinking") || sig.contains("calc") {
        return (4, 800);
    }
    if sig.contains("computer-use") {
        return (14, 4_200);
    }
    if sig.contains("codegraph") {
        return (12, 3_100);
    }
    (10, 2_200)
}

fn find_executable_in_path(target: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(target).is_file() {
                return true;
            }
        }
    }
    let mut extras: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
    ];
    if let Some(home) = dirs::home_dir() {
        extras.push(home.join(".local/bin"));
        extras.push(home.join(".bun/bin"));
        extras.push(home.join(".cargo/bin"));
    }
    extras.into_iter().any(|d| d.join(target).is_file())
}

fn probe_mcp_health(transport: &str, cmd_or_url: &str, bin: &str) -> String {
    if transport == "http/sse" {
        if let Some(host_port) = extract_host_port(cmd_or_url) {
            let ok = host_port
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
                .map(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok())
                .unwrap_or(false);
            return if ok { "online" } else { "offline" }.to_string();
        }
        return "unknown".to_string();
    }
    // stdio: fast in-process PATH lookup (zero `/usr/bin/which` subprocess forks)
    let target = bin.trim();
    if target.is_empty() {
        return "unknown".to_string();
    }
    let p = Path::new(target);
    if p.is_absolute() || target.starts_with("./") {
        return if p.exists() { "online" } else { "offline" }.to_string();
    }
    if find_executable_in_path(target) {
        "online".to_string()
    } else {
        "offline".to_string()
    }
}

fn extract_host_port(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let is_https = url.starts_with("https://");
    let authority = rest.split('/').next()?;
    if authority.contains(':') {
        Some(authority.to_string())
    } else {
        Some(format!("{authority}:{}", if is_https { 443 } else { 80 }))
    }
}

pub fn claude_tool_search_enabled() -> bool {
    let path = match dirs::home_dir() {
        Some(h) => h.join(".claude").join("settings.json"),
        None => return false,
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return false,
    };
    let val: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return false,
    };
    val.get("env")
        .and_then(|e| e.get("ENABLE_TOOL_SEARCH"))
        .and_then(|v| v.as_str())
        .map(|s| matches!(s.to_ascii_lowercase().as_str(), "true" | "auto" | "1"))
        .unwrap_or(false)
}

/// One-click optimizer: enable `env.ENABLE_TOOL_SEARCH = "true"` in `~/.claude/settings.json`
/// to defer MCP schema loading and cut upfront context token tax by 55%-85%.
pub fn enable_claude_tool_search(dry_run: bool) -> Result<String> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("Home directory unavailable".into()))?;
    let path = home.join(".claude").join("settings.json");
    if dry_run {
        return Ok("安全演练：将在 ~/.claude/settings.json 中写入 env.ENABLE_TOOL_SEARCH = \"true\"（预计减少 60%–80% MCP 上下文占用）。".into());
    }

    let mut root: Value = if path.exists() {
        let t = fs::read_to_string(&path)?;
        if t.trim().is_empty() { json!({}) } else { serde_json::from_str(&t)? }
    } else {
        json!({})
    };

    if path.exists() {
        let _ = create_backup(&path);
    } else if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("~/.claude/settings.json is not a JSON object".into()))?;
    let env_obj = obj
        .entry("env")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| CageError::Command("`env` in settings.json is not an object".into()))?;
    env_obj.insert("ENABLE_TOOL_SEARCH".into(), json!("true"));

    fs::write(&path, format!("{}\n", serde_json::to_string_pretty(&root)?))?;
    Ok("已开启 Claude Code 按需加载 MCP（ENABLE_TOOL_SEARCH = true），自动备份原配置。".into())
}

/// Compute recursive size of a file or directory without following symlinks.
pub(crate) fn path_size_bytes(path: &Path) -> u64 {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        return meta.len();
    }
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(path).follow_links(false).into_iter().flatten() {
        if let Ok(m) = entry.metadata() {
            if m.is_file() {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

/// Safely quarantine a file or directory into `~/.config/cage/trash/<category>/` instead of permanent deletion.
/// Uses atomic `fs::rename` on the same volume, with macOS `ditto` / copy fallback across volumes.
pub(crate) fn move_to_cage_trash(path: &Path, home: &Path, category: &str) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        CageError::NotFound(format!("无法访问待移入回收站的目标 {}: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "内部安全检查：软链接应直接解除链接，不应移动目标本体".into(),
        ));
    }

    let trash_dir = home.join(".config").join("cage").join("trash").join(category);
    fs::create_dir_all(&trash_dir)?;

    let raw_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".into());
    let safe_name: String = raw_name
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let mut dest = trash_dir.join(format!("{stamp}-{safe_name}"));
    let mut seq = 1u32;
    while dest.exists() {
        dest = trash_dir.join(format!("{stamp}-{seq}-{safe_name}"));
        seq += 1;
    }

    if fs::rename(path, &dest).is_ok() {
        return Ok(dest);
    }

    // Cross-volume fallback (preserve macOS .app bundles & symlinks cleanly via /usr/bin/ditto, or cp -a on Linux)
    if meta.is_dir() {
        #[cfg(target_os = "macos")]
        let status = Command::new("/usr/bin/ditto")
            .arg(path)
            .arg(&dest)
            .status()
            .map_err(|e| CageError::Command(format!("调用 ditto 迁移失败: {e}")))?;
        #[cfg(not(target_os = "macos"))]
        let status = Command::new("cp")
            .arg("-a")
            .arg(path)
            .arg(&dest)
            .status()
            .map_err(|e| CageError::Command(format!("调用 cp 迁移失败: {e}")))?;
        if !status.success() || !dest.exists() {
            return Err(CageError::Command(format!(
                "无法将 {} 备份迁移到回收站（权限不足或文件被占用）",
                path.display()
            )));
        }
        fs::remove_dir_all(path)?;
    } else {
        fs::copy(path, &dest)?;
        if !dest.exists() {
            return Err(CageError::Command("文件备份到回收站失败".into()));
        }
        fs::remove_file(path)?;
    }
    Ok(dest)
}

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

/// Discover local Agent Rules (`CLAUDE.md`, `AGENTS.md`, `rules/*.md`) and Skills folders.
pub fn discover_skills_and_rules() -> Vec<SkillRuleItem> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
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
            if let Ok(meta) = fs::metadata(&path) {
                if meta.is_file() {
                    let text = fs::read_to_string(&path).unwrap_or_default();
                    let summary = first_meaningful_line(&text);
                    let sz = meta.len();
                    let path_str = path.display().to_string();
                    items.push(SkillRuleItem {
                        name: name.into(),
                        source: source.into(),
                        kind: "rule".into(),
                        path: path_str.clone(),
                        size_bytes: sz,
                        estimated_tokens: (sz / 4).max(1) as u32,
                        summary,
                        is_symlink,
                        symlink_target,
                        uninstall_target: path_str,
                    });
                }
            }
        }
    }

    // Rule directories
    for (source, dir) in known_rule_dirs(&home) {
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
                    let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    let text = fs::read_to_string(&p).unwrap_or_default();
                    let path_str = p.display().to_string();
                    items.push(SkillRuleItem {
                        name,
                        source: source.into(),
                        kind: "rule".into(),
                        path: path_str.clone(),
                        size_bytes: sz,
                        estimated_tokens: (sz / 4).max(1) as u32,
                        summary: first_meaningful_line(&text),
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
                if !p.is_dir() {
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
                let sz = fs::metadata(&skill_md).map(|m| m.len()).unwrap_or(0);
                let text = fs::read_to_string(&skill_md).unwrap_or_default();
                items.push(SkillRuleItem {
                    name,
                    source: source.into(),
                    kind: "skill".into(),
                    path: skill_md.display().to_string(),
                    size_bytes: sz,
                    estimated_tokens: (sz / 4).max(1) as u32,
                    summary: extract_skill_description(&text),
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

    // If caller passed `.../skills/<name>/SKILL.md`, resolve to the skill folder `.../skills/<name>`
    let (target, kind) = if raw_path
        .file_name()
        .map(|n| n.eq_ignore_ascii_case("SKILL.md"))
        .unwrap_or(false)
    {
        let parent = raw_path
            .parent()
            .ok_or_else(|| CageError::SafetyBlocked("无法解析技能目录".into()))?;
        (parent.to_path_buf(), "skill")
    } else {
        // Check if target is a direct child of a known skill directory or rule file/directory
        let in_skill_dir = known_skill_dirs(home)
            .into_iter()
            .any(|(_, dir)| raw_path.parent() == Some(dir.as_path()));
        (raw_path.to_path_buf(), if in_skill_dir { "skill" } else { "rule" })
    };

    // Strict allowlist check: target MUST be either
    // 1) a direct non-hidden child of one of known_skill_dirs,
    // 2) a direct .md/.mdc child of one of known_rule_dirs, OR
    // 3) one of the exact known_global_rule_files.
    let target_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if target_name.is_empty() || target_name.starts_with('.') {
        return Err(CageError::SafetyBlocked(
            "安全拦截：不允许卸载隐藏目录或根目录".into(),
        ));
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
            format!("（注意：{} 中有软链指向此目录）", referencing_agents.join("、"))
        };
        let msg = if is_symlink {
            format!(
                "演练预览：将仅解除软链接 {}（源目录 {} 保持不动）。",
                target.display(),
                symlink_target.as_deref().unwrap_or("未知")
            )
        } else {
            format!(
                "演练预览：将{}「{}」移入 Cage 回收站（~/.config/cage/trash/skills/），可随时恢复。{}",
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
                "已卸载软链{}「{}」（源文件 {} 未受影响）。",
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
            "已卸载{}「{}」，已安全移入 Cage 回收站（可恢复）。",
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

/// Complete MCP overview with token tax, ENABLE_TOOL_SEARCH detection, duplicate browser check, and Skills.
pub fn get_mcp_overview() -> McpOverview {
    let servers = list_mcp_servers();
    let enabled_servers: Vec<&ManagedMcpServer> = servers.iter().filter(|s| s.enabled).collect();
    let enabled_count = enabled_servers.len();

    // Deduplicate by server name for realistic single-session context tax
    let mut seen = std::collections::HashSet::new();
    let mut total_raw_tokens = 0u32;
    let mut has_playwright = false;
    let mut has_chrome_dt = false;

    for s in &enabled_servers {
        let ln = s.name.to_ascii_lowercase();
        let lc = s.command_or_url.to_ascii_lowercase();
        if ln.contains("playwright") || lc.contains("playwright") {
            has_playwright = true;
        }
        if ln.contains("chrome-devtools") || lc.contains("chrome-devtools") {
            has_chrome_dt = true;
        }
        if seen.insert(ln) {
            total_raw_tokens = total_raw_tokens.saturating_add(s.estimated_tokens);
        }
    }

    let tool_search_enabled = claude_tool_search_enabled();
    let effective_tokens = if tool_search_enabled {
        ((total_raw_tokens as f64) * 0.30).round() as u32
    } else {
        total_raw_tokens
    };

    let skills = discover_skills_and_rules();

    McpOverview {
        servers,
        enabled_count,
        total_raw_tokens,
        effective_tokens,
        tool_search_enabled,
        duplicate_browser_warning: has_playwright && has_chrome_dt,
        skills,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggles_json_mcp_server_losslessly_with_backup() {
        let dir = std::env::temp_dir().join(format!("cage_mcp_json_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("mcp.json");
        fs::write(
            &cfg,
            r#"{"mcpServers":{"demo":{"command":"node","args":["server.js"]}}}"#,
        )
        .unwrap();

        let dis = toggle_mcp_at_path(&cfg, "Cursor", false, "demo", false, false).unwrap();
        assert!(!dis.enabled);
        assert!(dis.backup_path.is_some());

        let text = fs::read_to_string(&cfg).unwrap();
        assert!(text.contains("_cage_disabled_mcpServers"));

        let ena = toggle_mcp_at_path(&cfg, "Cursor", false, "demo", true, false).unwrap();
        assert!(ena.enabled);
        let text2 = fs::read_to_string(&cfg).unwrap();
        let v: Value = serde_json::from_str(&text2).unwrap();
        assert!(v["mcpServers"]["demo"].is_object());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn syncs_missing_mcp_servers_without_overwriting() {
        let dir = std::env::temp_dir().join(format!("cage_mcp_sync_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("claude.json");
        let dst_path = dir.join("codex.toml");
        fs::write(
            &src_path,
            r#"{"mcpServers":{"alpha":{"command":"npx","args":["-y","alpha"]},"beta":{"url":"http://127.0.0.1:4000/mcp"}}}"#,
        )
        .unwrap();
        fs::write(&dst_path, "[mcp_servers.alpha]\ncommand = \"custom\"\n").unwrap();

        let from = SourceSpec {
            id: "claude",
            label: "Claude Code",
            path: src_path,
            is_toml: false,
        };
        let to = SourceSpec {
            id: "codex",
            label: "Codex CLI",
            path: dst_path.clone(),
            is_toml: true,
        };

        let res = sync_mcp_between_paths(&from, &to, false).unwrap();
        assert_eq!(res.added, vec!["beta".to_string()]);
        assert_eq!(res.skipped_existing, vec!["alpha".to_string()]);
        let out = fs::read_to_string(&dst_path).unwrap();
        assert!(out.contains("command = \"custom\""));
        assert!(out.contains("http://127.0.0.1:4000/mcp"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstalls_mcp_across_json_opencode_zcode_and_toml_with_backup() {
        let dir = std::env::temp_dir().join(format!("cage_mcp_uninstall_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Standard JSON (both active and disabled)
        let std_cfg = dir.join("claude.json");
        fs::write(
            &std_cfg,
            r#"{"mcpServers":{"keep":{"command":"node"},"rm_active":{"command":"npx"}},"_cage_disabled_mcpServers":{"rm_disabled":{"command":"py"}}}"#,
        )
        .unwrap();
        let dry = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_active", true).unwrap();
        assert!(dry.dry_run);
        assert!(fs::read_to_string(&std_cfg).unwrap().contains("rm_active"));

        let res1 = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_active", false).unwrap();
        assert!(res1.backup_path.is_some());
        let res2 = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_disabled", false).unwrap();
        assert_eq!(res2.removed_from, vec!["_cage_disabled_mcpServers".to_string()]);
        let v: Value = serde_json::from_str(&fs::read_to_string(&std_cfg).unwrap()).unwrap();
        assert!(v["mcpServers"]["keep"].is_object());
        assert!(v["mcpServers"].get("rm_active").is_none());
        assert!(v["_cage_disabled_mcpServers"].get("rm_disabled").is_none());

        // 2. OpenCode (`mcp`)
        let oc_cfg = dir.join("opencode.json");
        fs::write(&oc_cfg, r#"{"mcp":{"a":{"command":["npx","a"]},"b":{"command":["npx","b"]}}}"#).unwrap();
        uninstall_mcp_at_path(&oc_cfg, "opencode", "OpenCode", false, "a", false).unwrap();
        let ov: Value = serde_json::from_str(&fs::read_to_string(&oc_cfg).unwrap()).unwrap();
        assert!(ov["mcp"].get("a").is_none());
        assert!(ov["mcp"].get("b").is_some());

        // 3. ZCode (`mcp.servers`)
        let zc_cfg = dir.join("zcode.json");
        fs::write(&zc_cfg, r#"{"mcp":{"servers":{"x":{"command":"x"},"y":{"command":"y"}}}}"#).unwrap();
        uninstall_mcp_at_path(&zc_cfg, "zcode", "ZCode", false, "x", false).unwrap();
        let zv: Value = serde_json::from_str(&fs::read_to_string(&zc_cfg).unwrap()).unwrap();
        assert!(zv["mcp"]["servers"].get("x").is_none());
        assert!(zv["mcp"]["servers"].get("y").is_some());

        // 4. Codex TOML (`[mcp_servers.<name>]` + nested `.env`)
        let toml_cfg = dir.join("config.toml");
        fs::write(
            &toml_cfg,
            "[mcp_servers.keep]\ncommand = \"node\"\n\n[mcp_servers.remove_me]\ncommand = \"npx\"\n\n[mcp_servers.remove_me.env]\nFOO = \"bar\"\n",
        )
        .unwrap();
        uninstall_mcp_at_path(&toml_cfg, "codex", "Codex CLI", true, "remove_me", false).unwrap();
        let parsed: toml::Value = fs::read_to_string(&toml_cfg).unwrap().parse().unwrap();
        let tbl = parsed["mcp_servers"].as_table().unwrap();
        assert!(tbl.contains_key("keep"));
        assert!(!tbl.contains_key("remove_me"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstalls_real_skill_symlink_skill_and_blocks_unsafe_paths() {
        let fake_home = std::env::temp_dir().join(format!("cage_skill_home_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_home);

        // Setup real skill, shared skill target, symlinked skill, and rule file
        let real_skill = fake_home.join(".claude").join("skills").join("my-skill");
        let shared_skill = fake_home.join(".agents").join("skills").join("shared-skill");
        let sym_skill = fake_home.join(".claude").join("skills").join("shared-skill");
        let rule_file = fake_home.join(".gemini").join("config").join("rules").join("custom.md");
        let secret_file = fake_home.join(".ssh").join("id_ed25519");

        fs::create_dir_all(&real_skill).unwrap();
        fs::create_dir_all(&shared_skill).unwrap();
        fs::create_dir_all(rule_file.parent().unwrap()).unwrap();
        fs::create_dir_all(secret_file.parent().unwrap()).unwrap();
        fs::write(real_skill.join("SKILL.md"), "# My Skill\ndescription: test\n").unwrap();
        fs::write(shared_skill.join("SKILL.md"), "# Shared Skill\n").unwrap();
        fs::write(&rule_file, "# Rule\n").unwrap();
        fs::write(&secret_file, "PRIVATE").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&shared_skill, &sym_skill).unwrap();

        // Dry run keeps real skill intact
        let dry = uninstall_skill_at_path(&real_skill.join("SKILL.md"), &fake_home, true).unwrap();
        assert!(dry.dry_run);
        assert!(real_skill.exists());

        // Real uninstall moves skill dir to trash
        let res = uninstall_skill_at_path(&real_skill.join("SKILL.md"), &fake_home, false).unwrap();
        assert!(!real_skill.exists());
        assert!(PathBuf::from(res.trash_path.unwrap()).join("SKILL.md").exists());

        // Symlink uninstall ONLY removes symlink, NEVER deletes shared target!
        #[cfg(unix)]
        {
            let sres = uninstall_skill_at_path(&sym_skill.join("SKILL.md"), &fake_home, false).unwrap();
            assert!(sres.is_symlink);
            assert!(fs::symlink_metadata(&sym_skill).is_err());
            assert!(shared_skill.join("SKILL.md").exists());
        }

        // Rule uninstall moves single rule file to trash, keeping rules/ dir intact
        let rres = uninstall_skill_at_path(&rule_file, &fake_home, false).unwrap();
        assert!(!rule_file.exists());
        assert!(rule_file.parent().unwrap().exists());
        assert!(PathBuf::from(rres.trash_path.unwrap()).exists());

        // Safety blocks: secret file, root skills dir, traversal, builtin skills
        assert!(uninstall_skill_at_path(&secret_file, &fake_home, false).is_err());
        assert!(uninstall_skill_at_path(&fake_home.join(".claude").join("skills"), &fake_home, false).is_err());
        assert!(uninstall_skill_at_path(&fake_home.join(".claude/skills/../CLAUDE.md"), &fake_home, false).is_err());
        assert!(uninstall_skill_at_path(
            &fake_home.join(".gemini/antigravity/builtin/skills/plugin/SKILL.md"),
            &fake_home,
            false
        )
        .is_err());

        let _ = fs::remove_dir_all(&fake_home);
    }
}
