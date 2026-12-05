use serde::{Deserialize, Serialize};

mod discover;
mod registry;
mod uninstall;

#[cfg(test)]
mod tests;

pub use discover::{discover_local_agents, discover_local_agents_with};
pub use uninstall::{build_agent_uninstall_plan, uninstall_agent};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallActionItem {
    /// "app_bundle" | "cli_binary" | "npm_package" | "brew_package" | "guard_hook" | "config_dir" | "config_file"
    pub kind: String,
    pub label: String,
    pub path: String,
    pub size_bytes: u64,
    pub is_program: bool,
    pub is_symlink: bool,
    pub command_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUninstallPlan {
    pub agent_id: String,
    pub agent_name: String,
    pub running: bool,
    pub protected: bool,
    pub protected_reason: Option<String>,
    pub program_items: Vec<UninstallActionItem>,
    pub config_items: Vec<UninstallActionItem>,
    pub total_program_bytes: u64,
    pub total_config_bytes: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUninstallResult {
    pub agent_id: String,
    pub agent_name: String,
    pub dry_run: bool,
    pub remove_config: bool,
    pub removed: Vec<String>,
    pub failed: Vec<String>,
    pub trash_paths: Vec<String>,
    pub freed_bytes: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedAgent {
    pub id: String,
    pub name: String,
    /// "cli" | "ide" | "desktop" | "orchestrator" | "extension"
    pub category: String,
    pub installed: bool,
    pub running: bool,
    pub app_or_bin_path: Option<String>,
    pub config_dir: Option<String>,
    pub mcp_config_path: Option<String>,
    pub mcp_count: usize,
    pub skills_count: usize,
    pub rules_count: usize,
    pub memory_sources_count: usize,
    pub hook_supported: bool,
    pub hook_installed: bool,
    pub summary: String,
}

