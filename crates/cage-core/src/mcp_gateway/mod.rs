mod catalog;
mod migrate;
mod runtime;
mod upstream;

#[cfg(test)]
mod tests;

pub use catalog::{get_mcp_gateway_status, refresh_gateway_catalog};
pub use migrate::{
    get_mcp_gateway_clients_status, migrate_client_to_gateway, register_gateway_client,
    register_gateway_multi,
};
#[cfg(test)]
pub(crate) use migrate::{migrate_client_to_gateway_in, register_gateway_multi_in};
pub use runtime::GatewayRuntime;

use crate::mcp::McpServerSpec;
use crate::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};

pub(super) const GATEWAY_PROTOCOL_VERSION: &str = "2024-11-05";
pub(super) const GATEWAY_META_TOKENS_EST: u32 = 580;
pub(super) const TOOL_CALL_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewaySecurityPolicy {
    Block,
    Warn,
}

impl GatewaySecurityPolicy {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "warn" => Self::Warn,
            _ => Self::Block,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayCatalogTool {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(default)]
    pub has_critical_poisoning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayCatalogServer {
    pub server_name: String,
    pub source_id: String,
    pub source_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_path: Option<String>,
    pub transport: String,
    #[serde(default)]
    pub instructions: Option<String>,
    #[serde(default)]
    pub has_critical_instructions_poisoning: bool,
    pub tools: Vec<GatewayCatalogTool>,
    pub estimated_tokens: u32,
    pub schema_bundle_sha256: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct GatewayCatalogStore {
    pub updated_at: Option<DateTime<Utc>>,
    pub servers: HashMap<String, GatewayCatalogServer>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct GatewayVaultStore {
    pub version: u32,
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, McpServerSpec>,
    #[serde(default)]
    pub client_backups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub client_upstream_backups: BTreeMap<String, BTreeMap<String, McpServerSpec>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayMigrateResult {
    pub agent_id: String,
    pub dry_run: bool,
    pub rollback: bool,
    pub migrated_servers: Vec<String>,
    pub restored_servers: Vec<String>,
    pub skipped_servers: Vec<String>,
    pub gateway_registered: bool,
    pub vault_path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayServerSummary {
    pub server_name: String,
    pub source_id: String,
    pub transport: String,
    pub tool_count: usize,
    pub estimated_tokens: u32,
    pub cached: bool,
    pub builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpGatewayStatus {
    pub catalog_path: String,
    pub catalog_updated_at: Option<String>,
    pub upstream_server_count: usize,
    pub cached_server_count: usize,
    pub total_upstream_tools: usize,
    pub raw_upfront_tokens: u32,
    pub gateway_meta_tokens: u32,
    pub token_savings_pct: u8,
    pub cli_command: String,
    pub claude_mcp_snippet: String,
    pub codex_toml_snippet: String,
    pub servers: Vec<GatewayServerSummary>,
    #[serde(default)]
    pub targets: Vec<crate::mcp::CageMcpTargetStatus>,
    #[serde(default)]
    pub vault_server_count: usize,
    #[serde(default)]
    pub duplicate_direct_servers: Vec<String>,
}

pub fn default_gateway_catalog_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config/cage/mcp-gateway-catalog.json"))
}

pub fn default_gateway_vault_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config/cage/gateway-upstreams.json"))
}

pub fn try_load_gateway_vault_at(path: &Path) -> Result<GatewayVaultStore> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(GatewayVaultStore::default());
        }
        Err(e) => return Err(crate::CageError::Io(e)),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(crate::CageError::SafetyBlocked(format!(
            "Gateway Vault 路径为符号链接或非普通文件：{}",
            path.display()
        )));
    }
    let raw = crate::system::read_file_capped_nofollow(path, 4 * 1024 * 1024).ok_or_else(|| {
        crate::CageError::Command(format!(
            "Gateway Vault 不可读或超出 4 MiB 安全上限：{}",
            path.display()
        ))
    })?;
    if raw.trim().is_empty() {
        return Err(crate::CageError::Command(format!(
            "Gateway Vault 文件为空或已损坏：{}",
            path.display()
        )));
    }
    serde_json::from_str::<GatewayVaultStore>(&raw).map_err(|e| {
        crate::CageError::Command(format!(
            "Gateway Vault JSON 已损坏 ({}): {e}",
            path.display()
        ))
    })
}

pub fn load_gateway_vault_at(path: &Path) -> GatewayVaultStore {
    try_load_gateway_vault_at(path).unwrap_or_default()
}

pub fn save_gateway_vault_at(path: &Path, store: &GatewayVaultStore) -> Result<()> {
    let body = format!("{}\n", serde_json::to_string_pretty(store)?);
    crate::config::write_private_atomic_file(path, body.as_bytes())
}

pub fn load_gateway_catalog_at(path: &Path) -> GatewayCatalogStore {
    crate::system::read_file_capped_nofollow(path, 8 * 1024 * 1024)
        .and_then(|raw| serde_json::from_str::<GatewayCatalogStore>(&raw).ok())
        .unwrap_or_default()
}

pub fn save_gateway_catalog_at(path: &Path, store: &GatewayCatalogStore) -> Result<()> {
    let body = format!("{}\n", serde_json::to_string_pretty(store)?);
    crate::config::write_private_atomic_file(path, body.as_bytes())
}

pub(super) fn acquire_gateway_catalog_lock(path: &Path) -> Result<crate::system::AdvisoryFileLock> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp-gateway-catalog.json");
    let lock_path = path.with_file_name(format!("{fname}.lock"));
    crate::system::AdvisoryFileLock::acquire_exclusive(&lock_path)
}

pub(super) fn upsert_gateway_catalog_server_at(
    path: &Path,
    key: &str,
    entry: GatewayCatalogServer,
) -> Result<()> {
    if key == "cage" {
        return Ok(());
    }
    let _lock = acquire_gateway_catalog_lock(path)?;
    let mut store = load_gateway_catalog_at(path);
    store.servers.remove("cage");
    store.servers.insert(key.to_string(), entry);
    store.updated_at = Some(Utc::now());
    save_gateway_catalog_at(path, &store)
}

pub(super) fn remove_gateway_catalog_server_at(path: &Path, key: &str) -> Result<()> {
    if key == "cage" {
        return Ok(());
    }
    let _lock = acquire_gateway_catalog_lock(path)?;
    let mut store = load_gateway_catalog_at(path);
    store.servers.remove("cage");
    if store.servers.remove(key).is_some() {
        store.updated_at = Some(Utc::now());
        save_gateway_catalog_at(path, &store)?;
    }
    Ok(())
}


/// Run the Cage Lazy MCP Gateway over stdio until EOF.
/// Guaranteed to clean up all lazily-spawned upstream child processes on exit.
pub fn serve_gateway_stdio(
    source_filter: Option<&str>,
    policy: GatewaySecurityPolicy,
) -> Result<()> {
    let mut rt = GatewayRuntime::new(source_filter, policy);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    rt.serve_reader_writer(&mut reader, &mut writer)
}

