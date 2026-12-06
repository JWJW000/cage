use super::catalog::{is_self_gateway_spec, source_priority};
use super::{
    default_gateway_vault_path, save_gateway_vault_at, try_load_gateway_vault_at,
    GatewayMigrateResult, GatewayVaultStore,
};
use crate::mcp::{list_mcp_server_specs_in, McpServerSpec};
use crate::{CageError, Result};
use chrono::Utc;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

struct PlannedClientMigration {
    source_id: String,
    source_label: String,
    config_path: PathBuf,
    is_toml: bool,
    specs: Vec<McpServerSpec>,
}

fn referenced_backup_keys(vault: &GatewayVaultStore) -> HashSet<String> {
    vault
        .client_backups
        .values()
        .flat_map(|v| v.iter().map(|s| s.to_ascii_lowercase()))
        .collect()
}

fn recompute_vault_upstream_for_key(
    vault: &mut GatewayVaultStore,
    kl: &str,
    fallback_pre_existing: Option<&McpServerSpec>,
) {
    let best = vault
        .client_upstream_backups
        .values()
        .filter_map(|specs| specs.get(kl))
        .min_by_key(|spec| source_priority(&spec.source_id))
        .cloned();
    if let Some(spec) = best {
        vault.upstreams.insert(kl.to_string(), spec);
    } else if referenced_backup_keys(vault).contains(kl) {
        if let Some(prev) = fallback_pre_existing {
            vault.upstreams.insert(kl.to_string(), prev.clone());
        }
    } else {
        vault.upstreams.remove(kl);
    }
}

fn persist_planned_upstreams_to_vault(
    vault_path: &Path,
    vault: &mut GatewayVaultStore,
    planned: &[PlannedClientMigration],
) -> Result<()> {
    let mut vault_dirty = false;
    let mut touched_keys: HashSet<String> = HashSet::new();
    for plan in planned {
        let mut moved_for_client = vault
            .client_backups
            .get(&plan.source_id)
            .cloned()
            .unwrap_or_default();
        let client_specs = vault
            .client_upstream_backups
            .entry(plan.source_id.clone())
            .or_default();
        for spec in &plan.specs {
            let key = spec.name.to_ascii_lowercase();
            client_specs.insert(key.clone(), spec.clone());
            touched_keys.insert(key);
            vault_dirty = true;
            if !moved_for_client.iter().any(|n| n == &spec.name) {
                moved_for_client.push(spec.name.clone());
            }
        }
        if !moved_for_client.is_empty() {
            vault
                .client_backups
                .insert(plan.source_id.clone(), moved_for_client);
        }
        if client_specs.is_empty() {
            vault.client_upstream_backups.remove(&plan.source_id);
        }
    }
    for kl in touched_keys {
        recompute_vault_upstream_for_key(vault, &kl, None);
    }
    if vault_dirty {
        vault.updated_at = Some(Utc::now());
        save_gateway_vault_at(vault_path, vault)?;
    }
    Ok(())
}

/// Migrate enabled direct MCP servers from a client config into Cage's private Gateway Vault
/// (`~/.config/cage/gateway-upstreams.json`), losslessly disable them in the client config so
/// cold-start tokens actually drop 85%+, and register `cage-gateway`. With `rollback == true`,
/// restores the previously migrated servers back into the client config.
pub fn migrate_client_to_gateway(
    agent_id: &str,
    dry_run: bool,
    rollback: bool,
) -> Result<GatewayMigrateResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    let vault_path = default_gateway_vault_path()
        .ok_or_else(|| CageError::NotFound("无法定位 Gateway Vault 路径".into()))?;
    migrate_client_to_gateway_in(&home, &vault_path, agent_id, dry_run, rollback)
}

pub(crate) fn migrate_client_to_gateway_in(
    home: &Path,
    vault_path: &Path,
    agent_id: &str,
    dry_run: bool,
    rollback: bool,
) -> Result<GatewayMigrateResult> {
    let norm = agent_id.trim().to_ascii_lowercase();
    let target_agents: Vec<&str> = if norm == "all" || norm.is_empty() {
        vec!["claude", "codex", "cursor", "gemini", "opencode", "antigravity"]
    } else {
        vec![norm.as_str()]
    };

    let _vault_lock = if !dry_run {
        let lock_path = vault_path.with_extension("lock");
        Some(crate::system::AdvisoryFileLock::acquire_exclusive(&lock_path)?)
    } else {
        None
    };

    let mut vault = try_load_gateway_vault_at(vault_path)?;
    if vault.version == 0 {
        vault.version = 1;
    }

    let mut migrated_servers = Vec::new();
    let mut restored_servers = Vec::new();
    let mut skipped_servers = Vec::new();
    let mut gateway_registered = false;

    if rollback {
        let mut removed_on_rollback: HashSet<String> = HashSet::new();
        for aid in &target_agents {
            let Some((src_id, src_label, cfg_path, is_toml)) =
                crate::mcp::resolve_source_in(home, aid)
            else {
                continue;
            };
            let Some(backed_up) = vault.client_backups.get(&src_id).cloned() else {
                continue;
            };
            if !cfg_path.is_file() {
                continue;
            }
            let mut failed_for_client = Vec::new();
            for name in &backed_up {
                match crate::mcp::toggle_mcp_at_path_for_source_in(
                    crate::mcp::McpTarget {
                        path: &cfg_path,
                        source_id: &src_id,
                        source_label: &src_label,
                        is_toml,
                    },
                    name,
                    true,
                    dry_run,
                    Some(home),
                ) {
                    Ok(_) => {
                        restored_servers.push(format!("{src_id}::{name}"));
                        removed_on_rollback.insert(name.to_ascii_lowercase());
                    }
                    Err(_) => {
                        skipped_servers.push(format!("{src_id}::{name}"));
                        failed_for_client.push(name.clone());
                    }
                }
            }
            if !dry_run {
                if failed_for_client.is_empty() {
                    vault.client_backups.remove(&src_id);
                    vault.client_upstream_backups.remove(&src_id);
                } else {
                    let failed_set: HashSet<String> = failed_for_client
                        .iter()
                        .map(|n| n.to_ascii_lowercase())
                        .collect();
                    vault.client_backups.insert(src_id.clone(), failed_for_client);
                    if let Some(spec_map) = vault.client_upstream_backups.get_mut(&src_id) {
                        spec_map.retain(|k, _| failed_set.contains(k));
                        if spec_map.is_empty() {
                            vault.client_upstream_backups.remove(&src_id);
                        }
                    }
                }
            }
        }
        if !dry_run && !removed_on_rollback.is_empty() {
            for kl in &removed_on_rollback {
                recompute_vault_upstream_for_key(&mut vault, kl, None);
            }
            vault.updated_at = Some(Utc::now());
            save_gateway_vault_at(vault_path, &vault)?;
        }
        let msg = if restored_servers.is_empty() {
            "未发现可回滚的网关迁移记录".to_string()
        } else if dry_run {
            format!("预演：将回滚恢复 {} 个直连 MCP 服务", restored_servers.len())
        } else {
            format!("已回滚恢复 {} 个直连 MCP 服务", restored_servers.len())
        };
        return Ok(GatewayMigrateResult {
            agent_id: norm,
            dry_run,
            rollback: true,
            migrated_servers,
            restored_servers,
            skipped_servers,
            gateway_registered: false,
            vault_path: vault_path.display().to_string(),
            message: msg,
        });
    }

    let all_specs = list_mcp_server_specs_in(Some(home), None);
    let mut planned: Vec<PlannedClientMigration> = Vec::new();
    for aid in &target_agents {
        let Some((src_id, src_label, cfg_path, is_toml)) =
            crate::mcp::resolve_source_in(home, aid)
        else {
            continue;
        };
        if !cfg_path.is_file() {
            continue;
        }
        let client_specs: Vec<McpServerSpec> = all_specs
            .iter()
            .filter(|s| {
                s.enabled
                    && s.source_id.eq_ignore_ascii_case(&src_id)
                    && !is_self_gateway_spec(s)
                    && !s.name.eq_ignore_ascii_case("cage")
            })
            .cloned()
            .collect();
        planned.push(PlannedClientMigration {
            source_id: src_id,
            source_label: src_label,
            config_path: cfg_path,
            is_toml,
            specs: client_specs,
        });
    }

    let pre_existing_upstreams = vault.upstreams.clone();
    let mut succeeded_keys: HashSet<String> = HashSet::new();
    if !dry_run {
        persist_planned_upstreams_to_vault(vault_path, &mut vault, &planned)?;
    }

    let mut failed_keys_to_reconcile: Vec<(String, String)> = Vec::new();
    let mut gateway_reg_errors: Vec<String> = Vec::new();
    for plan in planned {
        for spec in plan.specs {
            let name = spec.name.clone();
            match crate::mcp::toggle_mcp_at_path_for_source_in(
                crate::mcp::McpTarget {
                    path: &plan.config_path,
                    source_id: &plan.source_id,
                    source_label: &plan.source_label,
                    is_toml: plan.is_toml,
                },
                &name,
                false,
                dry_run,
                Some(home),
            ) {
                Ok(_) => {
                    migrated_servers.push(format!("{}::{name}", plan.source_id));
                    succeeded_keys.insert(name.to_ascii_lowercase());
                }
                Err(_) => {
                    skipped_servers.push(format!("{}::{name}", plan.source_id));
                    if !dry_run {
                        failed_keys_to_reconcile.push((plan.source_id.clone(), name));
                    }
                }
            }
        }
        match register_gateway_client_in(home, &plan.source_id, dry_run) {
            Ok(_) => {
                gateway_registered = true;
            }
            Err(err) => {
                skipped_servers.push(format!("{}::cage-gateway", plan.source_id));
                gateway_reg_errors.push(format!("{}: {err}", plan.source_id));
            }
        }
    }

    if !dry_run && !failed_keys_to_reconcile.is_empty() {
        let mut reconciled_keys: HashSet<String> = HashSet::new();
        for (src_id, name) in &failed_keys_to_reconcile {
            let kl = name.to_ascii_lowercase();
            reconciled_keys.insert(kl.clone());
            if let Some(list) = vault.client_backups.get_mut(src_id) {
                list.retain(|n| n != name);
                if list.is_empty() {
                    vault.client_backups.remove(src_id);
                }
            }
            if let Some(spec_map) = vault.client_upstream_backups.get_mut(src_id) {
                spec_map.remove(&kl);
                if spec_map.is_empty() {
                    vault.client_upstream_backups.remove(src_id);
                }
            }
        }
        for kl in reconciled_keys {
            recompute_vault_upstream_for_key(
                &mut vault,
                &kl,
                pre_existing_upstreams.get(&kl),
            );
        }
        vault.updated_at = Some(Utc::now());
        save_gateway_vault_at(vault_path, &vault)?;
    }

    let msg = if !gateway_reg_errors.is_empty() && !gateway_registered {
        format!(
            "已迁移 {} 个直连 MCP 至 Vault，但接入 cage-gateway 失败：{}",
            migrated_servers.len(),
            gateway_reg_errors.join("；")
        )
    } else if migrated_servers.is_empty() {
        if gateway_registered {
            "客户端已接入 cage-gateway，无可迁移的直连 MCP 服务".to_string()
        } else {
            "未发现可迁移的直连 MCP 服务".to_string()
        }
    } else if dry_run {
        format!(
            "预演：将迁移 {} 个直连 MCP 至网关 Vault 并关闭直连加载",
            migrated_servers.len()
        )
    } else {
        format!(
            "已迁移 {} 个直连 MCP 至网关 Vault 并启用按需代理",
            migrated_servers.len()
        )
    };

    Ok(GatewayMigrateResult {
        agent_id: norm,
        dry_run,
        rollback: false,
        migrated_servers,
        restored_servers,
        skipped_servers,
        gateway_registered,
        vault_path: vault_path.display().to_string(),
        message: msg,
    })
}

pub fn register_gateway_client(
    agent_id: &str,
    dry_run: bool,
) -> Result<crate::mcp::McpActionResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    register_gateway_client_in(&home, agent_id, dry_run)
}

pub(crate) fn register_gateway_client_in(
    home: &Path,
    agent_id: &str,
    dry_run: bool,
) -> Result<crate::mcp::McpActionResult> {
    crate::mcp::register_named_mcp_server_in(
        home,
        agent_id,
        "cage-gateway",
        &["mcp", "gateway"],
        "Cage Lazy MCP Gateway",
        dry_run,
    )
}

pub fn register_gateway_multi(
    agent_id: &str,
    dry_run: bool,
) -> Result<Vec<crate::mcp::McpActionResult>> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    register_gateway_multi_in(&home, agent_id, dry_run)
}

pub(crate) fn register_gateway_multi_in(
    home: &Path,
    agent_id: &str,
    dry_run: bool,
) -> Result<Vec<crate::mcp::McpActionResult>> {
    crate::mcp::register_named_mcp_multi_in(
        home,
        agent_id,
        "cage-gateway",
        &["mcp", "gateway"],
        "Cage Lazy MCP Gateway",
        dry_run,
    )
}

pub fn get_mcp_gateway_clients_status() -> crate::mcp::CageMcpStatusOverview {
    let home = dirs::home_dir();
    crate::mcp::get_named_mcp_status_in(home.as_deref(), "cage-gateway")
}

