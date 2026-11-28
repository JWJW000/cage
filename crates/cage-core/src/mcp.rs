use crate::{CageError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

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
            id: "antigravity",
            label: "Antigravity",
            path: home.join(".gemini").join("antigravity").join("mcp_config.json"),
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

    for (key, enabled) in [("mcpServers", true), ("_cage_disabled_mcpServers", false)] {
        if let Some(map) = val.get(key).and_then(|v| v.as_object()) {
            for (name, cfg) in map {
                out.push(json_entry_to_managed(spec, name, cfg, enabled));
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

    let risk_flags = quick_risk_flags(name, &command_or_url, &args, cfg.get("env").and_then(|v| v.as_object()));

    ManagedMcpServer {
        source: spec.label.to_string(),
        source_id: spec.id.to_string(),
        config_path: spec.path.display().to_string(),
        name: name.to_string(),
        transport,
        command_or_url,
        enabled,
        risk_flags,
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
            out.push(ManagedMcpServer {
                source: spec.label.to_string(),
                source_id: spec.id.to_string(),
                config_path: spec.path.display().to_string(),
                name: name.clone(),
                transport,
                command_or_url,
                enabled,
                risk_flags,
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
            flags.push(format!("inline-secret({})", secrets.join(",")));
        }
    }
    if args.iter().any(|a| matches!(a.trim(), "/" | "~" | "$HOME")) {
        flags.push("broad-fs-root".into());
    }
    if lc.starts_with("http://") && !lc.starts_with("http://127.0.0.1") && !lc.starts_with("http://localhost") {
        flags.push("plaintext-http".into());
    }
    if ln.contains("computer-use") {
        flags.push("desktop-control".into());
    } else if ln.contains("shell") || ln.contains("terminal") || ln.contains("bash") || ln.contains("repl") {
        flags.push("shell-or-repl-exec".into());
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
    let bak = path.with_file_name(format!("{fname}.cage-bak-{stamp}"));
    fs::copy(path, &bak)?;
    Ok(bak.display().to_string())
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
