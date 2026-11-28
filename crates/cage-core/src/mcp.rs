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
/// Codex TOML sets `enabled = true/false`). Always backs up target config before modifying unless `dry_run`.
pub fn toggle_mcp_server(
    source_id: &str,
    name: &str,
    enable: bool,
    dry_run: bool,
) -> Result<McpActionResult> {
    let spec = resolve_source(source_id)?;
    toggle_mcp_at_path(&spec.path, spec.label, spec.is_toml, name, enable, dry_run)
}

pub(crate) fn toggle_mcp_at_path(
    path: &Path,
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

fn probe_mcp_health(transport: &str, cmd_or_url: &str, bin: &str) -> String {
    if transport == "http/sse" {
        if let Some(host_port) = extract_host_port(cmd_or_url) {
            let ok = host_port
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
                .map(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(140)).is_ok())
                .unwrap_or(false);
            return if ok { "online" } else { "offline" }.to_string();
        }
        return "unknown".to_string();
    }
    // stdio: check executable presence
    let target = bin.trim();
    if target.is_empty() {
        return "unknown".to_string();
    }
    let p = Path::new(target);
    if p.is_absolute() || target.starts_with("./") {
        return if p.exists() { "online" } else { "offline" }.to_string();
    }
    let found = Command::new("/usr/bin/which")
        .arg(target)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if found { "online" } else { "offline" }.to_string()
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

/// Discover local Agent Rules (`CLAUDE.md`, `AGENTS.md`, `rules/*.md`) and Skills folders.
pub fn discover_skills_and_rules() -> Vec<SkillRuleItem> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    let mut items = Vec::new();

    // Global rule files across all detected agents
    let rule_files = [
        ("CLAUDE.md", "Claude Code", home.join(".claude").join("CLAUDE.md")),
        ("AGENTS.md", "Codex CLI", home.join(".codex").join("AGENTS.md")),
        ("AGENTS.md", "ZCode", home.join(".zcode").join("AGENTS.md")),
        ("prompt-inject.md", "DeepSeek Harness", home.join(".dsh").join("prompt-inject.md")),
        ("GEMINI.md", "Gemini CLI", home.join(".gemini").join("GEMINI.md")),
    ];
    for (name, source, path) in rule_files {
        if let Ok(meta) = fs::metadata(&path) {
            if meta.is_file() {
                let text = fs::read_to_string(&path).unwrap_or_default();
                let summary = first_meaningful_line(&text);
                let sz = meta.len();
                items.push(SkillRuleItem {
                    name: name.into(),
                    source: source.into(),
                    kind: "rule".into(),
                    path: path.display().to_string(),
                    size_bytes: sz,
                    estimated_tokens: (sz / 4).max(1) as u32,
                    summary,
                });
            }
        }
    }

    // Rule directories
    let rule_dirs = [
        ("Antigravity", home.join(".gemini").join("config").join("rules")),
        ("Cursor", home.join(".cursor").join("rules")),
        ("Trae", home.join(".trae").join("rules")),
    ];
    for (source, dir) in rule_dirs {
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if matches!(ext, "md" | "mdc") {
                    let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
                    let text = fs::read_to_string(&p).unwrap_or_default();
                    let name = p
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    items.push(SkillRuleItem {
                        name,
                        source: source.into(),
                        kind: "rule".into(),
                        path: p.display().to_string(),
                        size_bytes: sz,
                        estimated_tokens: (sz / 4).max(1) as u32,
                        summary: first_meaningful_line(&text),
                    });
                }
            }
        }
    }

    // Skill directories across all detected local agents
    let skill_dirs = [
        ("Claude Code", home.join(".claude").join("skills")),
        ("Antigravity", home.join(".gemini").join("config").join("skills")),
        ("Codex CLI", home.join(".codex").join("skills")),
        ("通用技能池 (~/.agents)", home.join(".agents").join("skills")),
        ("Pi / Oh-My-Pi", home.join(".pi").join("agent").join("skills")),
        ("DeepSeek Harness", home.join(".dsh").join("skills")),
        ("WorkBuddy AI", home.join(".workbuddy-ai").join("connectors").join("skills")),
    ];
    for (source, dir) in skill_dirs {
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                if !p.is_dir() {
                    continue;
                }
                let skill_md = p.join("SKILL.md");
                if !skill_md.exists() {
                    continue;
                }
                let sz = fs::metadata(&skill_md).map(|m| m.len()).unwrap_or(0);
                let text = fs::read_to_string(&skill_md).unwrap_or_default();
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                items.push(SkillRuleItem {
                    name,
                    source: source.into(),
                    kind: "skill".into(),
                    path: skill_md.display().to_string(),
                    size_bytes: sz,
                    estimated_tokens: (sz / 4).max(1) as u32,
                    summary: extract_skill_description(&text),
                });
            }
        }
    }

    items.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
    items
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
}
