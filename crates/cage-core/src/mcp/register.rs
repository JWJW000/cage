use super::{
    append_toml_mcp_section_preserving_comments, atomic_write_text, create_backup_in,
    default_sources_in, list_mcp_servers_in_opts, read_regular_config_nofollow,
    remove_toml_mcp_section_preserving_comments, validate_writable_config_path, McpActionResult,
};
use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

/// Register Cage's built-in local Code-Graph & Verified-Memory MCP Server (`cage mcp serve`)
/// into a target coding agent (`claude` | `codex` | `cursor` | `opencode` | `gemini`).
pub fn register_cage_mcp_server(agent_id: &str, dry_run: bool) -> Result<McpActionResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    register_named_mcp_server_in(
        &home,
        agent_id,
        "cage",
        &["mcp", "serve"],
        "Cage 本地代码图谱与记忆 MCP 服务",
        dry_run,
    )
}

pub(crate) fn register_named_mcp_server_in(
    home: &Path,
    agent_id: &str,
    server_name: &str,
    args: &[&str],
    desc_label: &str,
    dry_run: bool,
) -> Result<McpActionResult> {
    let spec = default_sources_in(home)
        .into_iter()
        .find(|s| s.id == agent_id)
        .ok_or_else(|| CageError::NotFound(format!("不支持的 MCP 目标：{agent_id}")))?;
    let cage_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());

    if dry_run {
        validate_writable_config_path(&spec.path, false)?;
        return Ok(McpActionResult {
            source: spec.label.into(),
            name: server_name.into(),
            enabled: true,
            dry_run: true,
            config_path: spec.path.display().to_string(),
            backup_path: None,
            message: format!(
                "演练预览：将 {desc_label} 写入 {} · `{cage_bin} {}`",
                spec.path.display(),
                args.join(" ")
            ),
        });
    }

    validate_writable_config_path(&spec.path, true)?;

    if spec.is_toml {
        let existing = if spec.path.is_file() {
            read_regular_config_nofollow(&spec.path)?
        } else {
            String::new()
        };
        let cleaned = remove_toml_mcp_section_preserving_comments(&existing, server_name);
        let candidate = append_toml_mcp_section_preserving_comments(
            &cleaned,
            server_name,
            &cage_bin,
            args,
        );
        let updated = if candidate.parse::<toml::Value>().is_ok() {
            candidate
        } else {
            let mut doc: toml::Value = if existing.trim().is_empty() {
                toml::Value::Table(toml::map::Map::new())
            } else {
                existing
                    .parse::<toml::Value>()
                    .map_err(|e| CageError::Command(format!("现有 TOML 配置解析失败：{e}")))?
            };
            let root = doc
                .as_table_mut()
                .ok_or_else(|| CageError::Command("目标 TOML 配置不是合法表对象".into()))?;
            let servers = root
                .entry("mcp_servers".to_string())
                .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
            if !servers.is_table() {
                *servers = toml::Value::Table(toml::map::Map::new());
            }
            let servers_tbl = servers
                .as_table_mut()
                .ok_or_else(|| CageError::Command("mcp_servers 字段不是合法表对象".into()))?;
            let mut entry = toml::map::Map::new();
            entry.insert("command".into(), toml::Value::String(cage_bin.clone()));
            entry.insert(
                "args".into(),
                toml::Value::Array(args.iter().map(|a| toml::Value::String((*a).to_string())).collect()),
            );
            entry.insert("enabled".into(), toml::Value::Boolean(true));
            servers_tbl.insert(server_name.to_string(), toml::Value::Table(entry));
            toml::to_string_pretty(&doc)
                .map_err(|e| CageError::Command(format!("生成的 TOML 配置不合法：{e}")))?
        };
        let backup = if spec.path.exists() {
            Some(create_backup_in(&spec.path, Some(home))?)
        } else {
            None
        };
        atomic_write_text(&spec.path, &updated)?;
        return Ok(McpActionResult {
            source: spec.label.into(),
            name: server_name.into(),
            enabled: true,
            dry_run: false,
            config_path: spec.path.display().to_string(),
            backup_path: backup,
            message: format!("已向 {} 注册 {desc_label}。", spec.label),
        });
    }

    let mut root: Value = if spec.path.is_file() {
        let raw = read_regular_config_nofollow(&spec.path)?;
        if raw.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&raw)?
        }
    } else {
        json!({})
    };
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("目标 MCP 配置不是合法 JSON 对象".into()))?;
    if spec.id == "opencode" {
        let mut cmd_vec = Vec::with_capacity(1 + args.len());
        cmd_vec.push(cage_bin.clone());
        for a in args {
            cmd_vec.push((*a).to_string());
        }
        let map = root_obj
            .entry("mcp")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("`mcp` 字段不是对象".into()))?;
        map.insert(
            server_name.into(),
            json!({
                "type": "local",
                "command": cmd_vec,
                "enabled": true
            }),
        );
    } else if spec.id == "zcode" {
        let mcp_obj = root_obj
            .entry("mcp")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("`mcp` 字段不是对象".into()))?;
        let map = mcp_obj
            .entry("servers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("`mcp.servers` 字段不是对象".into()))?;
        map.insert(
            server_name.into(),
            json!({
                "command": cage_bin,
                "args": args,
                "enabled": true
            }),
        );
    } else {
        let map = root_obj
            .entry("mcpServers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("`mcpServers` 字段不是对象".into()))?;
        map.insert(
            server_name.into(),
            json!({
                "command": cage_bin,
                "args": args
            }),
        );
        if let Some(dis) = root_obj
            .get_mut("_cage_disabled_mcpServers")
            .and_then(|v| v.as_object_mut())
        {
            dis.remove(server_name);
        }
    }
    let pretty = serde_json::to_string_pretty(&root)?;
    let backup = if spec.path.exists() {
        Some(create_backup_in(&spec.path, Some(home))?)
    } else {
        None
    };
    atomic_write_text(&spec.path, &format!("{pretty}\n"))?;

    Ok(McpActionResult {
        source: spec.label.into(),
        name: server_name.into(),
        enabled: true,
        dry_run: false,
        config_path: spec.path.display().to_string(),
        backup_path: backup,
        message: format!("已向 {} 注册 {desc_label}。", spec.label),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageMcpTargetStatus {
    pub agent_id: String,
    pub label: String,
    pub config_path: String,
    pub config_exists: bool,
    pub registered: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageMcpStatusOverview {
    pub cli_bin: String,
    pub cli_found: bool,
    pub targets: Vec<CageMcpTargetStatus>,
}

/// Inspect which local coding agents already have Cage's built-in stdio MCP server (`cage mcp serve`) registered.
pub fn get_cage_mcp_status() -> CageMcpStatusOverview {
    let home = dirs::home_dir();
    get_named_mcp_status_in(home.as_deref(), "cage")
}

pub(crate) fn get_named_mcp_status_in(
    home: Option<&Path>,
    server_name: &str,
) -> CageMcpStatusOverview {
    let resolved = crate::guard::resolve_cage_cli_bin();
    let cli_found = resolved.is_some();
    let cli_bin = resolved
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());
    let Some(home_dir) = home else {
        return CageMcpStatusOverview {
            cli_bin,
            cli_found,
            targets: Vec::new(),
        };
    };
    let servers = list_mcp_servers_in_opts(home_dir, false);
    let priority_ids = ["claude", "codex", "cursor", "opencode", "gemini", "antigravity"];
    let mut targets = Vec::new();
    for spec in default_sources_in(home_dir) {
        if !priority_ids.contains(&spec.id) {
            continue;
        }
        let existing = servers
            .iter()
            .find(|s| s.source == spec.label && s.name == server_name);
        let config_exists = if spec.id == "claude" {
            // ~/.claude.json sits directly inside $HOME; require either the file or ~/.claude/ dir
            spec.path.is_file()
                || spec
                    .path
                    .parent()
                    .map(|h| h.join(".claude").is_dir())
                    .unwrap_or(false)
        } else {
            spec.path.is_file()
                || spec
                    .path
                    .parent()
                    .map(|p| p.is_dir())
                    .unwrap_or(false)
        };
        targets.push(CageMcpTargetStatus {
            agent_id: spec.id.into(),
            label: spec.label.into(),
            config_path: spec.path.display().to_string(),
            config_exists,
            registered: existing.is_some(),
            enabled: existing.map(|e| e.enabled).unwrap_or(false),
        });
    }
    CageMcpStatusOverview {
        cli_bin,
        cli_found,
        targets,
    }
}

/// Register Cage's built-in stdio MCP server (`cage mcp serve`) into one agent or `"all"` detected agents.
pub fn register_cage_mcp_multi(agent_id: &str, dry_run: bool) -> Result<Vec<McpActionResult>> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    register_named_mcp_multi_in(
        &home,
        agent_id,
        "cage",
        &["mcp", "serve"],
        "Cage 本地代码图谱与记忆 MCP 服务",
        dry_run,
    )
}

pub(crate) fn register_named_mcp_multi_in(
    home: &Path,
    agent_id: &str,
    server_name: &str,
    args: &[&str],
    desc_label: &str,
    dry_run: bool,
) -> Result<Vec<McpActionResult>> {
    if agent_id == "all" {
        let overview = get_named_mcp_status_in(Some(home), server_name);
        let mut results = Vec::new();
        for t in overview.targets {
            if t.config_exists {
                results.push(register_named_mcp_server_in(
                    home,
                    &t.agent_id,
                    server_name,
                    args,
                    desc_label,
                    dry_run,
                )?);
            }
        }
        if results.is_empty() {
            return Err(CageError::NotFound(
                "未检测到已安装的 Coding Agent 配置目录".into(),
            ));
        }
        return Ok(results);
    }
    Ok(vec![register_named_mcp_server_in(
        home,
        agent_id,
        server_name,
        args,
        desc_label,
        dry_run,
    )?])
}

