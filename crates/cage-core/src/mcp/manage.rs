use super::{
    append_toml_mcp_table_preserving_comments, atomic_write_text, create_backup_in,
    extract_normalized_entries, is_json_mcp_entry_enabled, json_server_to_toml,
    normalized_to_opencode_entry, read_regular_config_nofollow,
    remove_toml_mcp_section_preserving_comments, resolve_source,
    set_toml_mcp_enabled_preserving_comments, validate_writable_config_path, McpActionResult,
    McpSyncResult, McpUninstallResult, SourceSpec,
};
use crate::{CageError, Result};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub(crate) struct McpTarget<'a> {
    pub path: &'a Path,
    pub source_id: &'a str,
    pub source_label: &'a str,
    pub is_toml: bool,
}

impl<'a> McpTarget<'a> {
    fn from_spec(spec: &'a SourceSpec) -> Self {
        Self {
            path: &spec.path,
            source_id: spec.id,
            source_label: spec.label,
            is_toml: spec.is_toml,
        }
    }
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
    toggle_mcp_at_path_for_source_in(
        McpTarget::from_spec(&spec),
        name,
        enable,
        dry_run,
        dirs::home_dir().as_deref(),
    )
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
    toggle_mcp_at_path_for_source_in(
        McpTarget {
            path,
            source_id: "cursor",
            source_label,
            is_toml,
        },
        name,
        enable,
        dry_run,
        None,
    )
}

pub(crate) fn toggle_mcp_at_path_for_source_in(
    target: McpTarget<'_>,
    name: &str,
    enable: bool,
    dry_run: bool,
    backup_home: Option<&Path>,
) -> Result<McpActionResult> {
    let McpTarget {
        path,
        source_id,
        source_label,
        is_toml,
    } = target;
    if !path.exists() {
        return Err(CageError::NotFound(format!(
            "Config file not found for {source_label}: {}",
            path.display()
        )));
    }
    validate_writable_config_path(path, false)?;

    if is_toml {
        let text = read_regular_config_nofollow(path)?;
        let doc: toml::Value = text
            .parse()
            .map_err(|e| CageError::Command(format!("Invalid TOML in {}: {e}", path.display())))?;
        let table = doc
            .get("mcp_servers")
            .and_then(|v| v.as_table())
            .ok_or_else(|| CageError::NotFound("No [mcp_servers] section found".into()))?;
        if !table.contains_key(name) {
            return Err(CageError::NotFound(format!(
                "MCP server '{name}' not found in {source_label}"
            )));
        }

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

        let backup = create_backup_in(path, backup_home)?;
        let updated = set_toml_mcp_enabled_preserving_comments(&text, name, enable);
        if let Err(e) = updated.parse::<toml::Value>() {
            return Err(CageError::Command(format!("更新后的 TOML 配置不合法：{e}")));
        }
        atomic_write_text(path, &updated)?;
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
    let text = read_regular_config_nofollow(path)?;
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
        if enable {
            entry.remove("disabled");
        }
        let backup = create_backup_in(path, backup_home)?;
        let pretty = serde_json::to_string_pretty(&root)?;
        atomic_write_text(path, &format!("{pretty}\n"))?;
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            message: format!(
                "{} {source_label} 中的 MCP 服务「{name}」· 已备份原配置",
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

    if enable && already_in_target && exists_in_source {
        if dry_run {
            return Ok(McpActionResult {
                source: source_label.into(),
                name: name.into(),
                enabled: true,
                dry_run: true,
                config_path: path.display().to_string(),
                backup_path: None,
                message: format!(
                    "Dry-run: would back up {}, remove stale duplicate '{name}' from `{from_key}` and preserve live `mcpServers.{name}`.",
                    path.display()
                ),
            });
        }
        if let Some(disabled_map) = obj.get_mut(from_key).and_then(|v| v.as_object_mut()) {
            disabled_map.remove(name);
        }
        if let Some(entry_obj) = obj
            .get_mut("mcpServers")
            .and_then(|v| v.as_object_mut())
            .and_then(|m| m.get_mut(name))
            .and_then(|v| v.as_object_mut())
        {
            if entry_obj.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
                entry_obj.insert("enabled".into(), json!(true));
            }
            entry_obj.remove("disabled");
        }
        let backup = create_backup_in(path, backup_home)?;
        let pretty = serde_json::to_string_pretty(&root)?;
        atomic_write_text(path, &format!("{pretty}\n"))?;
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: true,
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            message: format!(
                "Enabled MCP server '{name}' in {source_label} (preserved live config and removed stale disabled copy)."
            ),
        });
    }

    if already_in_target && !exists_in_source {
        let inline_disabled = enable
            && obj
                .get("mcpServers")
                .and_then(|v| v.as_object())
                .and_then(|m| m.get(name))
                .is_some_and(|v| !is_json_mcp_entry_enabled(v));
        if inline_disabled {
            if dry_run {
                return Ok(McpActionResult {
                    source: source_label.into(),
                    name: name.into(),
                    enabled: true,
                    dry_run: true,
                    config_path: path.display().to_string(),
                    backup_path: None,
                    message: format!(
                        "Dry-run: would back up {} and set `mcpServers.{name}.enabled = true`.",
                        path.display()
                    ),
                });
            }
            if let Some(entry_obj) = obj
                .get_mut("mcpServers")
                .and_then(|v| v.as_object_mut())
                .and_then(|m| m.get_mut(name))
                .and_then(|v| v.as_object_mut())
            {
                if entry_obj.contains_key("enabled") {
                    entry_obj.insert("enabled".into(), json!(true));
                }
                entry_obj.remove("disabled");
            }
            let backup = create_backup_in(path, backup_home)?;
            let pretty = serde_json::to_string_pretty(&root)?;
            atomic_write_text(path, &format!("{pretty}\n"))?;
            return Ok(McpActionResult {
                source: source_label.into(),
                name: name.into(),
                enabled: true,
                dry_run: false,
                config_path: path.display().to_string(),
                backup_path: Some(backup),
                message: format!("Enabled MCP server '{name}' in {source_label}."),
            });
        }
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

    let mut removed = obj
        .get_mut(from_key)
        .and_then(|v| v.as_object_mut())
        .and_then(|m| m.remove(name))
        .ok_or_else(|| CageError::NotFound(format!("MCP server '{name}' disappeared")))?;

    if enable {
        if let Some(entry_obj) = removed.as_object_mut() {
            if entry_obj.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
                entry_obj.insert("enabled".into(), json!(true));
            }
            entry_obj.remove("disabled");
        }
    }

    obj.entry(to_key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| CageError::Command(format!("`{to_key}` is not a JSON object")))?
        .insert(name.to_string(), removed);

    let backup = create_backup_in(path, backup_home)?;
    let pretty = serde_json::to_string_pretty(&root)?;
    atomic_write_text(path, &format!("{pretty}\n"))?;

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
    uninstall_mcp_at_path_in(
        McpTarget::from_spec(&spec),
        name,
        dry_run,
        dirs::home_dir().as_deref(),
    )
}

#[cfg(test)]
pub(crate) fn uninstall_mcp_at_path(
    path: &Path,
    source_id: &str,
    source_label: &str,
    is_toml: bool,
    name: &str,
    dry_run: bool,
) -> Result<McpUninstallResult> {
    uninstall_mcp_at_path_in(
        McpTarget {
            path,
            source_id,
            source_label,
            is_toml,
        },
        name,
        dry_run,
        None,
    )
}

pub(crate) fn uninstall_mcp_at_path_in(
    target: McpTarget<'_>,
    name: &str,
    dry_run: bool,
    backup_home: Option<&Path>,
) -> Result<McpUninstallResult> {
    let McpTarget {
        path,
        source_id,
        source_label,
        is_toml,
    } = target;
    if name.trim().is_empty() {
        return Err(CageError::SafetyBlocked("MCP 服务名称不能为空".into()));
    }
    if !path.exists() {
        return Err(CageError::NotFound(format!(
            "未找到 {source_label} 的 MCP 配置文件：{}",
            path.display()
        )));
    }
    validate_writable_config_path(path, false)?;

    if is_toml {
        let text = read_regular_config_nofollow(path)?;
        let doc: toml::Value = text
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
        let backup = create_backup_in(path, backup_home)?;
        let updated = remove_toml_mcp_section_preserving_comments(&text, name);
        if let Err(e) = updated.parse::<toml::Value>() {
            return Err(CageError::Command(format!("移除后的 TOML 配置不合法：{e}")));
        }
        atomic_write_text(path, &updated)?;
        return Ok(McpUninstallResult {
            source: source_label.into(),
            source_id: source_id.into(),
            name: name.into(),
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            removed_from: vec!["mcp_servers".into()],
            message: format!("已从 {source_label} 卸载 MCP 服务「{name}」· 已备份原配置"),
        });
    }

    // JSON config path (Standard mcpServers / OpenCode mcp / ZCode mcp.servers / _cage_disabled_mcpServers)
    let text = read_regular_config_nofollow(path)?;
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

    let backup = create_backup_in(path, backup_home)?;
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
    atomic_write_text(path, &format!("{pretty}\n"))?;

    Ok(McpUninstallResult {
        source: source_label.into(),
        source_id: source_id.into(),
        name: name.into(),
        dry_run: false,
        config_path: path.display().to_string(),
        backup_path: Some(backup),
        removed_from: found_in,
        message: format!("已从 {source_label} 卸载 MCP 服务「{name}」· 已备份原配置"),
    })
}

/// Sync missing enabled MCP server definitions from one AI tool config to another (additive only, never overwrites existing names).
pub fn sync_mcp_servers(from_id: &str, to_id: &str, dry_run: bool) -> Result<McpSyncResult> {
    let from_spec = resolve_source(from_id)?;
    let to_spec = resolve_source(to_id)?;
    if from_spec.id == to_spec.id {
        return Err(CageError::Command("Source and target cannot be the same".into()));
    }
    sync_mcp_between_paths_in(&from_spec, &to_spec, dry_run, dirs::home_dir().as_deref())
}

#[cfg(test)]
pub(super) fn sync_mcp_between_paths(
    from_spec: &SourceSpec,
    to_spec: &SourceSpec,
    dry_run: bool,
) -> Result<McpSyncResult> {
    sync_mcp_between_paths_in(from_spec, to_spec, dry_run, None)
}

pub(super) fn sync_mcp_between_paths_in(
    from_spec: &SourceSpec,
    to_spec: &SourceSpec,
    dry_run: bool,
    backup_home: Option<&Path>,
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
        validate_writable_config_path(&to_spec.path, false)?;
        let existing_text = if to_spec.path.exists() {
            read_regular_config_nofollow(&to_spec.path)?
        } else {
            String::new()
        };
        let mut doc: toml::Value = if existing_text.trim().is_empty() {
            toml::Value::Table(toml::map::Map::new())
        } else {
            existing_text
                .parse()
                .map_err(|e| CageError::Command(format!("Invalid target TOML: {e}")))?
        };

        let existing_names: Vec<String> = doc
            .get("mcp_servers")
            .and_then(|v| v.as_table())
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default();

        let mut toml_candidates: Vec<(String, toml::Value)> = Vec::new();
        for (name, val) in &source_entries {
            if existing_names.contains(name) {
                skipped_existing.push(name.clone());
            } else if let Some(tval) = json_server_to_toml(val) {
                added.push(name.clone());
                toml_candidates.push((name.clone(), tval));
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

        validate_writable_config_path(&to_spec.path, true)?;
        let backup = if to_spec.path.exists() {
            Some(create_backup_in(&to_spec.path, backup_home)?)
        } else {
            None
        };

        let preserved = toml_candidates.iter().try_fold(existing_text, |cur, (name, tval)| {
            append_toml_mcp_table_preserving_comments(&cur, name, tval)
        });
        let rendered = if let Some(out) = preserved {
            out
        } else {
            let root_tbl = doc
                .as_table_mut()
                .ok_or_else(|| CageError::Command("Target TOML root is not a table".into()))?;
            let mcp_tbl = root_tbl
                .entry("mcp_servers")
                .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
                .as_table_mut()
                .ok_or_else(|| CageError::Command("Target `mcp_servers` is not a table".into()))?;
            for (name, tval) in toml_candidates {
                mcp_tbl.insert(name, tval);
            }
            toml::to_string_pretty(&doc)
                .map_err(|e| CageError::Command(format!("Failed to serialize TOML: {e}")))?
        };
        atomic_write_text(&to_spec.path, &rendered)?;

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
    validate_writable_config_path(&to_spec.path, false)?;
    let mut root: Value = if to_spec.path.exists() {
        let t = read_regular_config_nofollow(&to_spec.path)?;
        if t.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&t)?
        }
    } else {
        json!({})
    };

    let existing_names: Vec<String> = if to_spec.id == "opencode" {
        root.get("mcp")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    } else if to_spec.id == "zcode" {
        root.get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    } else {
        let mut names: Vec<String> = root
            .get("mcpServers")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        if let Some(dis) = root
            .get("_cage_disabled_mcpServers")
            .and_then(|v| v.as_object())
        {
            for k in dis.keys() {
                if !names.contains(k) {
                    names.push(k.clone());
                }
            }
        }
        names
    };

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

    validate_writable_config_path(&to_spec.path, true)?;
    let backup = if to_spec.path.exists() {
        Some(create_backup_in(&to_spec.path, backup_home)?)
    } else {
        None
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("Target JSON root is not an object".into()))?;
    let target_map = if to_spec.id == "opencode" {
        root_obj
            .entry("mcp")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("Target `mcp` is not an object".into()))?
    } else if to_spec.id == "zcode" {
        let mcp_obj = root_obj
            .entry("mcp")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("Target `mcp` is not an object".into()))?;
        mcp_obj
            .entry("servers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("Target `mcp.servers` is not an object".into()))?
    } else {
        root_obj
            .entry("mcpServers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("Target `mcpServers` is not an object".into()))?
    };

    for (name, val) in source_entries {
        if added.contains(&name) {
            let formatted = if to_spec.id == "opencode" {
                normalized_to_opencode_entry(&val)
            } else {
                val
            };
            target_map.insert(name, formatted);
        }
    }
    if to_spec.id != "opencode" && to_spec.id != "zcode" {
        if let Some(dis) = root_obj
            .get_mut("_cage_disabled_mcpServers")
            .and_then(|v| v.as_object_mut())
        {
            for name in &added {
                dis.remove(name);
            }
        }
    }

    let pretty = serde_json::to_string_pretty(&root)?;
    atomic_write_text(&to_spec.path, &format!("{pretty}\n"))?;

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

