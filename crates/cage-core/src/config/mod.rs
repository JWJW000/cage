use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomGuardRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub decision: String, // "block" | "warn"
    pub reason: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CageConfig {
    /// Pinned Git repository paths shown in the Workbench sidebar
    pub pinned_repos: Vec<String>,
    /// Default coding agent for new parallel tasks: "claude" | "codex" | "gemini" | "opencode" | "cursor"
    #[serde(default = "default_agent")]
    pub default_agent: String,
    /// Default sandbox profile on dispatch: "off" | "workspace" | "strict" | "offline" | "review"
    #[serde(default = "default_sandbox_profile")]
    pub default_sandbox_profile: String,
    /// Default merge strategy when landing a worktree: "squash" | "merge" | "ff-only"
    #[serde(default = "default_land_strategy")]
    pub default_land_strategy: String,
    /// Preferred macOS terminal ID ("auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal")
    #[serde(default = "default_preferred_terminal")]
    pub preferred_terminal: String,
    /// Send macOS notification when guard blocks an agent command
    pub notify_on_guard_block: bool,
    /// Per built-in rule mode overrides: "block" | "warn" | "off"
    pub rule_overrides: HashMap<String, String>,
    /// User-defined regex guard rules
    pub custom_rules: Vec<CustomGuardRule>,
    /// Trusted workspace directories exempt from warning prompts
    pub trusted_dirs: Vec<String>,
    /// Enable interactive desktop approval socket bridge on PermissionRequest
    #[serde(default = "default_true")]
    pub interactive_approval: bool,
    /// Interactive approval timeout in seconds (clamped 5..=120)
    #[serde(default = "default_approval_timeout_secs")]
    pub approval_timeout_secs: u64,
    /// Desktop notification filter: "all" | "approvals" | "off"
    #[serde(default = "default_notify_filter")]
    pub notify_filter: String,
    /// Play sound on macOS notifications
    #[serde(default = "default_true")]
    pub notify_sound: bool,
    /// Automatic shadow checkpoint mode: "off" | "risky" | "turn"
    #[serde(default = "default_auto_checkpoint_mode")]
    pub auto_checkpoint_mode: String,
    /// Number of auto-created shadow checkpoints to keep per repo (manual checkpoints are preserved)
    #[serde(default = "default_auto_checkpoint_keep")]
    pub auto_checkpoint_keep: usize,
}

fn default_agent() -> String {
    "claude".into()
}

fn default_sandbox_profile() -> String {
    "off".into()
}

fn default_land_strategy() -> String {
    "squash".into()
}

fn default_preferred_terminal() -> String {
    "auto".into()
}

fn default_true() -> bool {
    true
}

fn default_approval_timeout_secs() -> u64 {
    55
}

fn default_notify_filter() -> String {
    "all".into()
}

fn default_auto_checkpoint_mode() -> String {
    "risky".into()
}

fn default_auto_checkpoint_keep() -> usize {
    30
}

impl Default for CageConfig {
    fn default() -> Self {
        Self {
            pinned_repos: Vec::new(),
            default_agent: default_agent(),
            default_sandbox_profile: default_sandbox_profile(),
            default_land_strategy: default_land_strategy(),
            preferred_terminal: default_preferred_terminal(),
            notify_on_guard_block: true,
            rule_overrides: HashMap::new(),
            custom_rules: Vec::new(),
            trusted_dirs: Vec::new(),
            interactive_approval: true,
            approval_timeout_secs: default_approval_timeout_secs(),
            notify_filter: default_notify_filter(),
            notify_sound: true,
            auto_checkpoint_mode: default_auto_checkpoint_mode(),
            auto_checkpoint_keep: default_auto_checkpoint_keep(),
        }
    }
}

mod io;
mod validate;

#[cfg(test)]
mod tests;

pub use io::{
    config_path, load_config, load_config_strict, runtime_policy_snapshot_path, save_config,
    update_config_atomic, update_config_atomic_with, write_private_atomic_file,
    write_runtime_policy_snapshot,
};
pub use validate::{
    add_pinned_repo, remove_pinned_repo, validate_and_normalize_config,
};
