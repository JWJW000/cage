mod env;
mod exec;
mod profile;
#[cfg(test)]
mod tests;

pub use env::scrub_environment;
pub(crate) use env::is_secret_env_key_name;
pub use exec::{run_sandboxed_command, run_sandboxed_command_with_options};
pub use profile::{preview_sandbox_profile, preview_sandbox_profile_with_options};
#[cfg(any(target_os = "macos", test))]
pub(crate) use profile::{
    preview_sandbox_profile_in_with_env_and_denies, sbpl_escape, SandboxPreviewOpts,
};
#[cfg(test)]
pub(crate) use profile::{preview_sandbox_profile_in, preview_sandbox_profile_in_with_env};

use crate::{CageError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxProfileKind {
    Workspace,
    Strict,
    Offline,
    Review,
}

impl SandboxProfileKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "workspace" | "default" => Ok(Self::Workspace),
            "strict" => Ok(Self::Strict),
            "offline" | "no-net" | "nonet" => Ok(Self::Offline),
            "review" | "read-only" | "readonly" => Ok(Self::Review),
            other => Err(CageError::Command(format!(
                "不支持的沙箱档位 `{other}`，可选：workspace | strict | offline | review"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Strict => "strict",
            Self::Offline => "offline",
            Self::Review => "review",
        }
    }

    pub fn strictness_rank(self) -> u8 {
        match self {
            Self::Workspace => 1,
            Self::Strict => 2,
            Self::Offline => 3,
            Self::Review => 4,
        }
    }

    pub fn max_strict(self, other: Self) -> Self {
        if other.strictness_rank() > self.strictness_rank() {
            other
        } else {
            self
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxEnvPolicy {
    Scrub,
    Inherit,
}

impl SandboxEnvPolicy {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "scrub" => Ok(Self::Scrub),
            "inherit" => Ok(Self::Inherit),
            other => Err(CageError::Command(format!(
                "不支持的环境变量策略 `{other}`，可选：scrub | inherit"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Scrub => "scrub",
            Self::Inherit => "inherit",
        }
    }

    pub fn default_for_profile(profile: SandboxProfileKind) -> Self {
        match profile {
            SandboxProfileKind::Strict
            | SandboxProfileKind::Offline
            | SandboxProfileKind::Review => Self::Scrub,
            SandboxProfileKind::Workspace => Self::Inherit,
        }
    }
}

fn default_env_policy_str() -> String {
    "scrub".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxProfilePreview {
    pub profile: String,
    pub workspace: String,
    pub supported_on_os: bool,
    pub denied_read_paths: Vec<String>,
    pub allowed_write_paths: Vec<String>,
    pub denied_workspace_writes: Vec<String>,
    pub network_mode: String,
    pub seatbelt_sbpl: String,
    pub sample_commands: Vec<String>,
    #[serde(default = "default_env_policy_str")]
    pub env_policy: String,
    #[serde(default)]
    pub stripped_env_keys: Vec<String>,
}

