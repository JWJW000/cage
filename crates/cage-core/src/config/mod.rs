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
pub struct LlmConfig {
    /// Whether optional LLM-assisted memory distillation is enabled
    pub enabled: bool,
    /// Provider wire format: "openai_compatible" | "anthropic"
    pub provider: String,
    /// Base URL, e.g. "http://127.0.0.1:11434/v1" or "https://api.deepseek.com/v1"
    pub base_url: String,
    /// Model identifier, e.g. "deepseek-chat", "qwen2.5:14b", "claude-sonnet-4-5"
    pub model: String,
    /// Optional API key (stored locally with 0600 permissions; empty allowed for Ollama)
    pub api_key: String,
    /// Direct-first by default (`false`); enable proxy only if direct connection is blocked
    pub use_proxy: bool,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "openai_compatible".into(),
            base_url: "https://api.deepseek.com/v1".into(),
            model: "deepseek-chat".into(),
            api_key: String::new(),
            use_proxy: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LlmHeader {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmModelItem {
    pub id: String,
    pub display_name: String,
    pub enabled: bool,
    /// Capability tags: "reasoning" | "fast" | "vision" | "tools" | "local" | "free"
    pub tags: Vec<String>,
    pub context_k: Option<u32>,
    pub last_latency_ms: Option<u64>,
}

impl Default for LlmModelItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            display_name: String::new(),
            enabled: true,
            tags: Vec::new(),
            context_k: None,
            last_latency_ms: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmProviderConfig {
    pub id: String,
    pub name: String,
    /// Preset ID: "deepseek" | "zhipu" | "qwen" | "moonshot" | "siliconflow" | "volcengine"
    /// | "anthropic" | "openai" | "gemini" | "openrouter" | "xai" | "ollama" | "lmstudio" | "custom"
    pub preset: String,
    /// Wire protocol: "openai_chat" | "openai_responses" | "anthropic" | "gemini"
    pub protocol: String,
    pub base_url: String,
    /// Optional verbatim endpoint URL override (disables automatic suffix resolution)
    pub endpoint_override: String,
    /// Local 0600 API key or `$ENV_VAR` reference (empty allowed for local Ollama / LM Studio)
    pub api_key: String,
    pub enabled: bool,
    /// Direct-first by default (`false`); per-provider opt-in proxy for blocked overseas APIs
    pub use_proxy: bool,
    pub timeout_secs: u32,
    pub custom_headers: Vec<LlmHeader>,
    pub models: Vec<LlmModelItem>,
    /// Origin label: "manual" | "migrated" | "import:magpie" | "import:alma" | "import:cc-switch" | ...
    pub source_tag: String,
    pub website: String,
}

impl Default for LlmProviderConfig {
    fn default() -> Self {
        Self {
            id: "custom".into(),
            name: "自定义服务商".into(),
            preset: "custom".into(),
            protocol: "openai_chat".into(),
            base_url: String::new(),
            endpoint_override: String::new(),
            api_key: String::new(),
            enabled: true,
            use_proxy: false,
            timeout_secs: 60,
            custom_headers: Vec::new(),
            models: Vec::new(),
            source_tag: "manual".into(),
            website: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LlmModelRef {
    pub provider_id: String,
    pub model_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmHubConfig {
    pub providers: Vec<LlmProviderConfig>,
    /// Default model used for routine memory distillation & summaries
    pub default_model: Option<LlmModelRef>,
    /// Optional stronger model for deep semantic hallucination & cross-doc conflict audits
    pub audit_model: Option<LlmModelRef>,
    /// Optional automatic fallback model when primary hits 429 / 5xx / timeout
    pub fallback_model: Option<LlmModelRef>,
    /// Failover trigger policy: "errors_429_5xx" | "any_error" | "off"
    pub failover_policy: String,
    pub temperature: f64,
    pub max_tokens: u32,
    /// Reasoning effort for reasoning-capable models: "off" | "low" | "medium" | "high"
    pub reasoning_effort: String,
}

impl Default for LlmHubConfig {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            default_model: None,
            audit_model: None,
            fallback_model: None,
            failover_policy: "errors_429_5xx".into(),
            temperature: 0.2,
            max_tokens: 2048,
            reasoning_effort: "off".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ModelPricingOverride {
    pub model_pattern: String,
    pub input_per_m: f64,
    pub output_per_m: f64,
    pub cache_read_per_m: f64,
    pub cache_write_per_m: f64,
}

const MAX_MODEL_PRICING_RATE_USD_PER_M: f64 = 100_000.0;

impl ModelPricingOverride {
    pub fn validate(&self) -> Result<()> {
        let pat = self.model_pattern.trim();
        if pat.is_empty() {
            return Err(crate::CageError::SafetyBlocked(
                "model_pattern cannot be empty".into(),
            ));
        }
        if pat.chars().any(|c| c.is_control()) {
            return Err(crate::CageError::SafetyBlocked(
                "model_pattern cannot contain control characters".into(),
            ));
        }
        for (label, val) in [
            ("input_per_m", self.input_per_m),
            ("output_per_m", self.output_per_m),
            ("cache_read_per_m", self.cache_read_per_m),
            ("cache_write_per_m", self.cache_write_per_m),
        ] {
            if !val.is_finite() || !(0.0..=MAX_MODEL_PRICING_RATE_USD_PER_M).contains(&val) {
                return Err(crate::CageError::SafetyBlocked(format!(
                    "{label} must be a finite number in 0..={MAX_MODEL_PRICING_RATE_USD_PER_M}"
                )));
            }
        }
        Ok(())
    }

    pub fn sanitized(&self) -> Self {
        let clamp_rate = |v: f64| {
            if v.is_finite() && v >= 0.0 {
                v.min(MAX_MODEL_PRICING_RATE_USD_PER_M)
            } else {
                0.0
            }
        };
        Self {
            model_pattern: self.model_pattern.trim().to_string(),
            input_per_m: clamp_rate(self.input_per_m),
            output_per_m: clamp_rate(self.output_per_m),
            cache_read_per_m: clamp_rate(self.cache_read_per_m),
            cache_write_per_m: clamp_rate(self.cache_write_per_m),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LaunchPreset {
    pub name: String,
    pub agent: String,
    pub sandbox_profile: String,
    pub env_policy: String,
    pub terminal_id: String,
    pub allow_write: Vec<String>,
    pub pass_env: Vec<String>,
    pub prompt_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CageConfig {
    /// Display currency: "CNY" or "USD"
    pub currency: String,
    /// Recharge FX rate: CNY per $1 API credit (7.25 official, or 2.0 / 1.0 / 0.5 for relays)
    pub fx_rate: f64,
    /// Relay channel / group multiplier (default 1.0)
    pub group_multiplier: f64,
    /// If true, relay does not honor prompt cache read discount (cache_read priced as full input)
    pub disable_cache_discount: bool,
    /// Monthly AI spend budget in USD equivalent
    pub monthly_budget_usd: f64,
    /// 5-hour rolling session block reference cap in USD equivalent
    pub block_limit_usd: f64,
    /// Send macOS notification when guard blocks an agent command
    pub notify_on_guard_block: bool,
    /// Send macOS notification when budget threshold (80%/100%) is crossed
    pub notify_on_budget_alert: bool,
    /// Hook-level budget circuit-breaker mode: "off" | "warn" | "block"
    #[serde(default = "default_budget_guard_mode")]
    pub budget_guard_mode: String,
    /// Single-session spend threshold in USD equivalent for bloat warnings
    #[serde(default = "default_session_cost_warn_usd")]
    pub session_cost_warn_usd: f64,
    /// Per built-in rule mode overrides: "block" | "warn" | "off"
    pub rule_overrides: HashMap<String, String>,
    /// User-defined regex guard rules
    pub custom_rules: Vec<CustomGuardRule>,
    /// Trusted workspace directories exempt from warning prompts
    pub trusted_dirs: Vec<String>,
    /// Extra workspace root folders to scan for Project Memory
    pub memory_watch_roots: Vec<String>,
    /// Custom per-model token pricing overrides (USD per 1M tokens)
    #[serde(default)]
    pub custom_model_pricing: Vec<ModelPricingOverride>,
    /// Legacy single-LLM config (auto-migrated & synced with `llm_hub.default_model`)
    pub llm: LlmConfig,
    /// Full multi-provider LLM Hub configuration
    pub llm_hub: LlmHubConfig,
    /// Preferred macOS terminal ID ("auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal")
    #[serde(default = "default_preferred_terminal")]
    pub preferred_terminal: String,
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
    /// Saved quick launch presets (no secrets/API keys permitted)
    #[serde(default)]
    pub launch_presets: Vec<LaunchPreset>,
    /// Active PreToolUse loop circuit-breaker mode: "off" | "warn" | "block"
    #[serde(default = "default_loop_guard_mode")]
    pub loop_guard_mode: String,
    /// Automatic shadow checkpoint mode: "off" | "risky" | "turn"
    #[serde(default = "default_auto_checkpoint_mode")]
    pub auto_checkpoint_mode: String,
    /// Number of auto-created shadow checkpoints to keep per repo (manual checkpoints are preserved)
    #[serde(default = "default_auto_checkpoint_keep")]
    pub auto_checkpoint_keep: usize,
    /// Per-tool MCP gateway firewall rules: "server::tool_glob = allow|approve|deny"
    #[serde(default)]
    pub mcp_tool_rules: Vec<String>,
}

fn default_budget_guard_mode() -> String {
    "off".into()
}

fn default_loop_guard_mode() -> String {
    "warn".into()
}

fn default_auto_checkpoint_mode() -> String {
    "risky".into()
}

fn default_auto_checkpoint_keep() -> usize {
    30
}

fn default_session_cost_warn_usd() -> f64 {
    5.0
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

impl Default for CageConfig {
    fn default() -> Self {
        Self {
            currency: "CNY".into(),
            fx_rate: 7.25,
            group_multiplier: 1.0,
            disable_cache_discount: false,
            monthly_budget_usd: 50.0,
            block_limit_usd: 20.0,
            notify_on_guard_block: true,
            notify_on_budget_alert: true,
            budget_guard_mode: default_budget_guard_mode(),
            session_cost_warn_usd: default_session_cost_warn_usd(),
            rule_overrides: HashMap::new(),
            custom_rules: Vec::new(),
            trusted_dirs: Vec::new(),
            memory_watch_roots: Vec::new(),
            custom_model_pricing: Vec::new(),
            llm: LlmConfig::default(),
            llm_hub: LlmHubConfig::default(),
            preferred_terminal: default_preferred_terminal(),
            interactive_approval: true,
            approval_timeout_secs: default_approval_timeout_secs(),
            notify_filter: default_notify_filter(),
            notify_sound: true,
            launch_presets: Vec::new(),
            loop_guard_mode: default_loop_guard_mode(),
            auto_checkpoint_mode: default_auto_checkpoint_mode(),
            auto_checkpoint_keep: default_auto_checkpoint_keep(),
            mcp_tool_rules: Vec::new(),
        }
    }
}


mod io;
mod llm_secrets;
mod validate;

#[cfg(test)]
mod tests;

pub use io::{
    config_path, load_config, load_config_strict, runtime_policy_snapshot_path, save_config,
    update_config_atomic, update_config_atomic_with, write_private_atomic_file,
    write_runtime_policy_snapshot,
};
pub use validate::{
    delete_launch_preset, delete_model_pricing_override, delete_model_pricing_override_in_config,
    upsert_launch_preset, upsert_model_pricing_override, upsert_model_pricing_override_in_config,
    validate_and_normalize_config, validate_and_normalize_launch_preset,
};
