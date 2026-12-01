use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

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

impl ModelPricingOverride {
    pub fn validate(&self) -> Result<()> {
        if self.model_pattern.trim().is_empty() {
            return Err(crate::CageError::SafetyBlocked(
                "model_pattern cannot be empty".into(),
            ));
        }
        for (label, val) in [
            ("input_per_m", self.input_per_m),
            ("output_per_m", self.output_per_m),
            ("cache_read_per_m", self.cache_read_per_m),
            ("cache_write_per_m", self.cache_write_per_m),
        ] {
            if !val.is_finite() || val < 0.0 {
                return Err(crate::CageError::SafetyBlocked(format!(
                    "{label} must be a finite non-negative number"
                )));
            }
        }
        Ok(())
    }

    pub fn sanitized(&self) -> Self {
        let clamp_rate = |v: f64| if v.is_finite() && v >= 0.0 { v } else { 0.0 };
        Self {
            model_pattern: self.model_pattern.trim().to_string(),
            input_per_m: clamp_rate(self.input_per_m),
            output_per_m: clamp_rate(self.output_per_m),
            cache_read_per_m: clamp_rate(self.cache_read_per_m),
            cache_write_per_m: clamp_rate(self.cache_write_per_m),
        }
    }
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
            rule_overrides: HashMap::new(),
            custom_rules: Vec::new(),
            trusted_dirs: Vec::new(),
            memory_watch_roots: Vec::new(),
            custom_model_pricing: Vec::new(),
            llm: LlmConfig::default(),
            llm_hub: LlmHubConfig::default(),
        }
    }
}

pub fn upsert_model_pricing_override_in_config(
    cfg: &mut CageConfig,
    entry: ModelPricingOverride,
) -> Result<()> {
    entry.validate()?;
    let clean = entry.sanitized();
    if let Some(existing) = cfg
        .custom_model_pricing
        .iter_mut()
        .find(|item| item.model_pattern.trim().eq_ignore_ascii_case(&clean.model_pattern))
    {
        *existing = clean;
    } else {
        cfg.custom_model_pricing.push(clean);
    }
    Ok(())
}

pub fn delete_model_pricing_override_in_config(cfg: &mut CageConfig, pattern: &str) -> bool {
    let target = pattern.trim();
    if target.is_empty() {
        return false;
    }
    let before = cfg.custom_model_pricing.len();
    cfg.custom_model_pricing
        .retain(|item| !item.model_pattern.trim().eq_ignore_ascii_case(target));
    cfg.custom_model_pricing.len() != before
}

pub fn upsert_model_pricing_override(entry: ModelPricingOverride) -> Result<CageConfig> {
    let mut cfg = load_config();
    upsert_model_pricing_override_in_config(&mut cfg, entry)?;
    save_config(&cfg)?;
    Ok(cfg)
}

pub fn delete_model_pricing_override(pattern: &str) -> Result<bool> {
    let mut cfg = load_config();
    let removed = delete_model_pricing_override_in_config(&mut cfg, pattern);
    if removed {
        save_config(&cfg)?;
    }
    Ok(removed)
}

pub fn config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("config.json"))
}

pub fn load_config() -> CageConfig {
    let path = match config_path() {
        Some(p) if p.exists() => p,
        _ => return CageConfig::default(),
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return CageConfig::default(),
    };
    let mut cfg: CageConfig = serde_json::from_str(&text).unwrap_or_default();
    cfg.normalize_llm_hub();
    cfg
}

pub fn save_config(cfg: &CageConfig) -> Result<()> {
    let mut out = cfg.clone();
    out.normalize_llm_hub();
    out.sync_legacy_llm_from_hub();

    let path = match config_path() {
        Some(p) => p,
        None => return Ok(()),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(&out)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, format!("{body}\n"))?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

impl CageConfig {
    /// Convert an official USD amount into display currency using relay multiplier & FX rate.
    pub fn effective_amount(&self, official_usd: f64) -> f64 {
        let adjusted_usd = official_usd * self.group_multiplier.max(0.01);
        if self.currency.eq_ignore_ascii_case("CNY") {
            adjusted_usd * self.fx_rate.max(0.01)
        } else {
            adjusted_usd
        }
    }

    /// Smoothly migrate legacy `llm` fields into `llm_hub` if `llm_hub.providers` is empty
    /// and enforce sane defaults across providers and routing parameters.
    pub fn normalize_llm_hub(&mut self) {
        if self.llm_hub.providers.is_empty() {
            let base = self.llm.base_url.trim();
            let model = self.llm.model.trim();
            let key = self.llm.api_key.trim();
            let is_local = base.contains("127.0.0.1") || base.contains("localhost");
            if (self.llm.enabled || !key.is_empty() || is_local) && !base.is_empty() {
                let (id, name, preset) = if base.contains("11434") {
                    ("ollama", "Ollama 本地", "ollama")
                } else if base.contains("1234") {
                    ("lmstudio", "LM Studio 本地", "lmstudio")
                } else if base.contains("deepseek.com") {
                    ("deepseek", "DeepSeek", "deepseek")
                } else if base.contains("bigmodel.cn") {
                    ("zhipu", "智谱 GLM", "zhipu")
                } else if base.contains("anthropic.com") {
                    ("anthropic", "Anthropic", "anthropic")
                } else if base.contains("openai.com") {
                    ("openai", "OpenAI", "openai")
                } else {
                    ("default-llm", "已迁移服务商", "custom")
                };
                let protocol = if self.llm.provider.eq_ignore_ascii_case("anthropic") {
                    "anthropic"
                } else {
                    "openai_chat"
                };
                let mut models = Vec::new();
                if !model.is_empty() {
                    models.push(crate::llm::make_model_item(model));
                }
                self.llm_hub.providers.push(LlmProviderConfig {
                    id: id.into(),
                    name: name.into(),
                    preset: preset.into(),
                    protocol: protocol.into(),
                    base_url: base.into(),
                    endpoint_override: String::new(),
                    api_key: key.into(),
                    enabled: true,
                    use_proxy: self.llm.use_proxy,
                    timeout_secs: 60,
                    custom_headers: Vec::new(),
                    models,
                    source_tag: "migrated".into(),
                    website: String::new(),
                });
                if !model.is_empty() {
                    self.llm_hub.default_model = Some(LlmModelRef {
                        provider_id: id.into(),
                        model_id: model.into(),
                    });
                }
            }
        }

        for p in &mut self.llm_hub.providers {
            if p.timeout_secs < 5 {
                p.timeout_secs = 60;
            }
            if p.protocol.trim().is_empty() || p.protocol == "openai_compatible" {
                p.protocol = "openai_chat".into();
            }
        }
        if self.llm_hub.max_tokens < 128 {
            self.llm_hub.max_tokens = 2048;
        }
        if self.llm_hub.failover_policy.trim().is_empty() {
            self.llm_hub.failover_policy = "errors_429_5xx".into();
        }
        if self.llm_hub.reasoning_effort.trim().is_empty() {
            self.llm_hub.reasoning_effort = "off".into();
        }

        // Auto-repair default_model if missing or pointing at a deleted provider
        let default_valid = self
            .llm_hub
            .default_model
            .as_ref()
            .map(|r| {
                !r.provider_id.is_empty()
                    && !r.model_id.is_empty()
                    && self
                        .llm_hub
                        .providers
                        .iter()
                        .any(|p| p.id == r.provider_id && p.enabled)
            })
            .unwrap_or(false);
        if !default_valid {
            self.llm_hub.default_model = self
                .llm_hub
                .providers
                .iter()
                .find(|p| p.enabled && p.models.iter().any(|m| m.enabled))
                .and_then(|p| {
                    p.models
                        .iter()
                        .find(|m| m.enabled)
                        .map(|m| LlmModelRef {
                            provider_id: p.id.clone(),
                            model_id: m.id.clone(),
                        })
                });
        }
    }

    /// Keep legacy `self.llm` mirrored to the active `llm_hub.default_model` for backwards compatibility.
    pub fn sync_legacy_llm_from_hub(&mut self) {
        if let Some(ref def) = self.llm_hub.default_model {
            if let Some(p) = self
                .llm_hub
                .providers
                .iter()
                .find(|p| p.id == def.provider_id)
            {
                self.llm.enabled = p.enabled;
                self.llm.provider = if p.protocol == "anthropic" {
                    "anthropic".into()
                } else {
                    "openai_compatible".into()
                };
                self.llm.base_url = p.base_url.clone();
                self.llm.model = def.model_id.clone();
                self.llm.api_key = p.api_key.clone();
                self.llm.use_proxy = p.use_proxy;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_pricing_override_validate_and_sanitize() {
        let valid = ModelPricingOverride {
            model_pattern: " claude-sonnet-4-5 ".into(),
            input_per_m: 3.0,
            output_per_m: 15.0,
            cache_read_per_m: 0.3,
            cache_write_per_m: 3.75,
        };
        assert!(valid.validate().is_ok());
        assert_eq!(valid.sanitized().model_pattern, "claude-sonnet-4-5");

        let empty_pat = ModelPricingOverride {
            model_pattern: "   ".into(),
            ..valid.clone()
        };
        assert!(empty_pat.validate().is_err());

        let neg = ModelPricingOverride {
            model_pattern: "gpt-4o".into(),
            input_per_m: -5.0,
            output_per_m: f64::NAN,
            cache_read_per_m: f64::INFINITY,
            cache_write_per_m: -1.0,
        };
        assert!(neg.validate().is_err());
        let san = neg.sanitized();
        assert_eq!(san.input_per_m, 0.0);
        assert_eq!(san.output_per_m, 0.0);
        assert_eq!(san.cache_read_per_m, 0.0);
        assert_eq!(san.cache_write_per_m, 0.0);
    }

    #[test]
    fn model_pricing_override_crud_in_config_case_insensitive() {
        let mut cfg = CageConfig::default();
        upsert_model_pricing_override_in_config(
            &mut cfg,
            ModelPricingOverride {
                model_pattern: "Claude-Sonnet-4-5".into(),
                input_per_m: 4.0,
                output_per_m: 16.0,
                cache_read_per_m: 0.4,
                cache_write_per_m: 5.0,
            },
        )
        .unwrap();
        assert_eq!(cfg.custom_model_pricing.len(), 1);

        upsert_model_pricing_override_in_config(
            &mut cfg,
            ModelPricingOverride {
                model_pattern: "claude-sonnet-4-5".into(),
                input_per_m: 6.0,
                output_per_m: 18.0,
                cache_read_per_m: 0.6,
                cache_write_per_m: 7.5,
            },
        )
        .unwrap();
        assert_eq!(cfg.custom_model_pricing.len(), 1);
        assert_eq!(cfg.custom_model_pricing[0].input_per_m, 6.0);

        assert!(delete_model_pricing_override_in_config(&mut cfg, "CLAUDE-SONNET-4-5"));
        assert!(cfg.custom_model_pricing.is_empty());
        assert!(!delete_model_pricing_override_in_config(&mut cfg, "missing"));
    }

    #[test]
    fn legacy_config_without_custom_model_pricing_deserializes() {
        let raw = r#"{"currency":"USD","fx_rate":1.0,"monthly_budget_usd":100.0}"#;
        let cfg: CageConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.currency, "USD");
        assert!(cfg.custom_model_pricing.is_empty());
    }
}
