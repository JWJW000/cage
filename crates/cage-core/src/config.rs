use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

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

fn is_valid_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn validate_and_normalize_launch_preset(mut preset: LaunchPreset) -> Result<LaunchPreset> {
    let trimmed_name = preset.name.trim().to_string();
    if trimmed_name.is_empty() {
        return Err(CageError::SafetyBlocked("启动预设名称不能为空".into()));
    }
    if trimmed_name
        .chars()
        .any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0'))
    {
        return Err(CageError::SafetyBlocked(
            "启动预设名称包含非法控制字符或换行符".into(),
        ));
    }
    if preset.prompt_prefix.chars().any(|c| c.is_control()) {
        return Err(CageError::SafetyBlocked(
            "启动预设提示词前缀包含非法控制字符".into(),
        ));
    }
    if !crate::guard::scan_secret_dlp_hits(&trimmed_name).is_empty()
        || !crate::guard::scan_secret_dlp_hits(&preset.prompt_prefix).is_empty()
    {
        return Err(CageError::SafetyBlocked(
            "启动预设名称或提示词前缀禁止包含敏感密钥或凭据".into(),
        ));
    }
    let mut clean_allow_write = Vec::with_capacity(preset.allow_write.len());
    for raw_dir in &preset.allow_write {
        let dir = raw_dir.trim();
        if dir.is_empty() {
            continue;
        }
        if dir.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked(
                "allow_write 路径包含非法控制字符".into(),
            ));
        }
        if !crate::guard::scan_secret_dlp_hits(dir).is_empty() {
            return Err(CageError::SafetyBlocked(
                "allow_write 路径禁止包含敏感密钥或凭据".into(),
            ));
        }
        clean_allow_write.push(dir.to_string());
    }
    preset.allow_write = clean_allow_write;

    let mut clean_pass_env = Vec::with_capacity(preset.pass_env.len());
    for env_key in &preset.pass_env {
        let k = env_key.trim();
        if k.is_empty()
            || env_key.chars().any(|c| c.is_control())
            || !is_valid_env_var_name(k)
            || !crate::guard::scan_secret_dlp_hits(k).is_empty()
        {
            return Err(CageError::SafetyBlocked(
                "pass_env 仅允许填写合法环境变量名称（^[A-Za-z_][A-Za-z0-9_]*$），不能包含值或密钥"
                    .into(),
            ));
        }
        clean_pass_env.push(k.to_string());
    }
    preset.pass_env = clean_pass_env;

    preset.name = trimmed_name;
    let agent_norm = preset.agent.trim().to_ascii_lowercase();
    preset.agent = if agent_norm.is_empty() {
        "claude".into()
    } else if matches!(
        agent_norm.as_str(),
        "claude" | "codex" | "opencode" | "gemini" | "aider" | "zsh"
    ) {
        agent_norm
    } else {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的启动预设 Agent `{}`（可选：claude | codex | opencode | gemini | aider | zsh）",
            preset.agent.trim()
        )));
    };

    let prof_raw = preset.sandbox_profile.trim();
    let prof_kind = if prof_raw.is_empty() {
        crate::sandbox::SandboxProfileKind::Strict
    } else {
        crate::sandbox::SandboxProfileKind::parse(prof_raw)?
    };
    preset.sandbox_profile = prof_kind.as_str().to_string();

    let env_raw = preset.env_policy.trim();
    let env_kind = if env_raw.is_empty() {
        crate::sandbox::SandboxEnvPolicy::Scrub
    } else {
        crate::sandbox::SandboxEnvPolicy::parse(env_raw)?
    };
    preset.env_policy = env_kind.as_str().to_string();

    let term_norm = preset.terminal_id.trim().to_ascii_lowercase();
    preset.terminal_id = if term_norm.is_empty() {
        "auto".into()
    } else if matches!(
        term_norm.as_str(),
        "auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal"
    ) {
        term_norm
    } else {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的启动预设终端 `{}`（可选：auto | ghostty | iterm2 | warp | wezterm | terminal）",
            preset.terminal_id.trim()
        )));
    };

    Ok(preset)
}

pub fn upsert_launch_preset(cfg: &mut CageConfig, preset: LaunchPreset) -> Result<()> {
    let preset = validate_and_normalize_launch_preset(preset)?;
    let trimmed_name = preset.name.clone();
    if let Some(existing) = cfg
        .launch_presets
        .iter_mut()
        .find(|p| p.name.trim().eq_ignore_ascii_case(&trimmed_name))
    {
        *existing = preset;
    } else {
        cfg.launch_presets.push(preset);
    }
    Ok(())
}

/// Validate and normalize an untrusted `CageConfig` payload (e.g. from desktop IPC)
/// before persisting it to disk.
pub fn validate_and_normalize_config(cfg: &CageConfig) -> Result<CageConfig> {
    let mut out = cfg.clone();

    let currency = out.currency.trim().to_ascii_uppercase();
    if !matches!(currency.as_str(), "CNY" | "USD") {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的币种 `{}`（仅支持 CNY 或 USD）",
            out.currency.trim()
        )));
    }
    out.currency = currency;

    if !out.fx_rate.is_finite() || out.fx_rate <= 0.0 || out.fx_rate > 10_000.0 {
        return Err(CageError::SafetyBlocked(
            "汇率 fx_rate 必须为大于 0 的有限数值".into(),
        ));
    }
    if !out.group_multiplier.is_finite()
        || out.group_multiplier <= 0.0
        || out.group_multiplier > 1_000.0
    {
        return Err(CageError::SafetyBlocked(
            "分组倍率 group_multiplier 必须为大于 0 的有限数值".into(),
        ));
    }
    if !out.monthly_budget_usd.is_finite()
        || out.monthly_budget_usd < 0.0
        || out.monthly_budget_usd > 1_000_000.0
    {
        return Err(CageError::SafetyBlocked(
            "月预算 monthly_budget_usd 必须为非负有限数值".into(),
        ));
    }
    if !out.block_limit_usd.is_finite()
        || out.block_limit_usd < 0.0
        || out.block_limit_usd > 1_000_000.0
    {
        return Err(CageError::SafetyBlocked(
            "5 小时窗口上限 block_limit_usd 必须为非负有限数值".into(),
        ));
    }
    if !out.session_cost_warn_usd.is_finite()
        || out.session_cost_warn_usd < 0.0
        || out.session_cost_warn_usd > 1_000_000.0
    {
        return Err(CageError::SafetyBlocked(
            "单会话告警阈值 session_cost_warn_usd 必须为非负有限数值".into(),
        ));
    }

    let norm_mode = |raw: &str, field: &str| -> Result<String> {
        let m = raw.trim().to_ascii_lowercase();
        if matches!(m.as_str(), "off" | "warn" | "block") {
            Ok(m)
        } else {
            Err(CageError::SafetyBlocked(format!(
                "无效的 {field} 模式 `{}`（仅支持 off | warn | block）",
                raw.trim()
            )))
        }
    };
    out.budget_guard_mode = norm_mode(&out.budget_guard_mode, "budget_guard_mode")?;
    out.loop_guard_mode = norm_mode(&out.loop_guard_mode, "loop_guard_mode")?;

    let ckpt_mode = out.auto_checkpoint_mode.trim().to_ascii_lowercase();
    if !matches!(ckpt_mode.as_str(), "off" | "risky" | "turn") {
        return Err(CageError::SafetyBlocked(format!(
            "无效的 auto_checkpoint_mode `{}`（仅支持 off | risky | turn）",
            out.auto_checkpoint_mode.trim()
        )));
    }
    out.auto_checkpoint_mode = ckpt_mode;
    out.auto_checkpoint_keep = out.auto_checkpoint_keep.clamp(1, 500);
    out.approval_timeout_secs = out.approval_timeout_secs.clamp(5, 120);

    let notify_filter = out.notify_filter.trim().to_ascii_lowercase();
    if !matches!(notify_filter.as_str(), "all" | "approvals" | "off") {
        return Err(CageError::SafetyBlocked(format!(
            "无效的 notify_filter `{}`（仅支持 all | approvals | off）",
            out.notify_filter.trim()
        )));
    }
    out.notify_filter = notify_filter;

    let preferred_terminal = out.preferred_terminal.trim().to_ascii_lowercase();
    if !matches!(
        preferred_terminal.as_str(),
        "auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal"
    ) {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的 preferred_terminal `{}`",
            out.preferred_terminal.trim()
        )));
    }
    out.preferred_terminal = preferred_terminal;

    let mut clean_overrides = HashMap::with_capacity(out.rule_overrides.len());
    for (rule_id, mode) in &out.rule_overrides {
        let rid = rule_id.trim();
        if rid.is_empty() || rid.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("规则覆盖 ID 无效".into()));
        }
        let m = mode.trim().to_ascii_lowercase();
        if !matches!(m.as_str(), "block" | "warn" | "off") {
            return Err(CageError::SafetyBlocked(format!(
                "规则 `{rid}` 的覆盖模式 `{}` 无效",
                mode.trim()
            )));
        }
        clean_overrides.insert(rid.to_string(), m);
    }
    out.rule_overrides = clean_overrides;

    for rule in &mut out.custom_rules {
        let pat = rule.pattern.trim();
        if pat.is_empty() {
            return Err(CageError::SafetyBlocked("自定义规则正则表达式不能为空".into()));
        }
        regex::Regex::new(pat)
            .map_err(|e| CageError::SafetyBlocked(format!("自定义规则正则表达式无效: {e}")))?;
        rule.pattern = pat.to_string();
        let dec = rule.decision.trim().to_ascii_lowercase();
        if !matches!(dec.as_str(), "block" | "warn") {
            return Err(CageError::SafetyBlocked(format!(
                "自定义规则决策 `{}` 无效（仅支持 block | warn）",
                rule.decision.trim()
            )));
        }
        rule.decision = dec;
        if rule.id.chars().any(|c| c.is_control())
            || rule.name.chars().any(|c| c.is_control())
            || rule.reason.chars().any(|c| c.is_control())
        {
            return Err(CageError::SafetyBlocked(
                "自定义规则字段包含非法控制字符".into(),
            ));
        }
    }

    let mut clean_pricing = Vec::with_capacity(out.custom_model_pricing.len());
    for entry in &out.custom_model_pricing {
        entry.validate()?;
        let sanitized = entry.sanitized();
        if sanitized.model_pattern.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked(
                "模型定价规则包含非法控制字符".into(),
            ));
        }
        clean_pricing.push(sanitized);
    }
    out.custom_model_pricing = clean_pricing;

    let mut clean_presets = Vec::with_capacity(out.launch_presets.len());
    for preset in out.launch_presets {
        clean_presets.push(validate_and_normalize_launch_preset(preset)?);
    }
    out.launch_presets = clean_presets;

    for list in [&out.trusted_dirs, &out.memory_watch_roots, &out.mcp_tool_rules] {
        for item in list {
            if item.chars().any(|c| c.is_control()) {
                return Err(CageError::SafetyBlocked(
                    "配置路径或规则列表包含非法控制字符".into(),
                ));
            }
        }
    }

    if !out.llm_hub.temperature.is_finite()
        || !(0.0..=2.0).contains(&out.llm_hub.temperature)
    {
        return Err(CageError::SafetyBlocked(
            "LLM temperature 必须为 0.0..=2.0 之间的有限数值".into(),
        ));
    }

    crate::llm::validate_api_key_env_reference(&out.llm.api_key)
        .map_err(CageError::SafetyBlocked)?;
    for p in &out.llm_hub.providers {
        crate::llm::validate_api_key_env_reference(&p.api_key)
            .map_err(CageError::SafetyBlocked)?;
    }

    out.normalize_llm_hub();
    out.sync_legacy_llm_from_hub();
    Ok(out)
}

pub fn delete_launch_preset(cfg: &mut CageConfig, name: &str) -> bool {
    let target = name.trim();
    if target.is_empty() {
        return false;
    }
    let before = cfg.launch_presets.len();
    cfg.launch_presets
        .retain(|p| !p.name.trim().eq_ignore_ascii_case(target));
    cfg.launch_presets.len() != before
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

pub fn runtime_policy_snapshot_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join(".config")
            .join("cage")
            .join("runtime-policy-snapshot.json")
    })
}

/// Sanitized subset of `CageConfig` safe for read-only exposure inside Seatbelt sandboxes
/// (strictly excludes LLM API keys and credentials).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct RuntimePolicySnapshot {
    pub currency: String,
    pub fx_rate: f64,
    pub group_multiplier: f64,
    pub disable_cache_discount: bool,
    pub monthly_budget_usd: Option<f64>,
    pub block_limit_usd: Option<f64>,
    pub budget_guard_mode: String,
    pub session_cost_warn_usd: Option<f64>,
    pub rule_overrides: HashMap<String, String>,
    pub custom_rules: Vec<CustomGuardRule>,
    pub trusted_dirs: Vec<String>,
    pub custom_model_pricing: Vec<ModelPricingOverride>,
    pub interactive_approval: bool,
    pub approval_timeout_secs: u64,
    pub loop_guard_mode: String,
    pub auto_checkpoint_mode: String,
    pub auto_checkpoint_keep: usize,
    pub mcp_tool_rules: Vec<String>,
}

static ATOMIC_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn is_cage_owned_config_dir(dir: &Path) -> bool {
    let Some(home) = dirs::home_dir() else {
        return false;
    };
    let cage_root = home.join(".config").join("cage");
    if dir == cage_root || dir.starts_with(&cage_root) {
        return true;
    }
    if let (Ok(cd), Ok(cr)) = (fs::canonicalize(dir), fs::canonicalize(&cage_root)) {
        return cd == cr || cd.starts_with(&cr);
    }
    false
}

fn is_shared_config_root(dir: &Path) -> bool {
    let Some(home) = dirs::home_dir() else {
        return false;
    };
    let cfg_root = home.join(".config");
    if dir == cfg_root {
        return true;
    }
    if let (Ok(cd), Ok(cr)) = (fs::canonicalize(dir), fs::canonicalize(&cfg_root)) {
        return cd == cr;
    }
    false
}

fn ensure_private_parent_dir(parent: &Path) -> Result<()> {
    use std::path::Component;
    let mut cur = PathBuf::new();
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    for comp in parent.components() {
        cur.push(comp);
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        let is_os_root_symlink =
            cur == Path::new("/tmp") || cur == Path::new("/var") || cur == Path::new("/etc");
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝写入符号链接父目录：{}",
                        cur.display()
                    )));
                }
                if !meta.is_dir() && !is_os_root_symlink {
                    return Err(CageError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("父路径不是目录：{}", cur.display()),
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                Ok(()) => created_dirs.push(cur.clone()),
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(CageError::SafetyBlocked(format!(
                            "拒绝写入符号链接父目录：{}",
                            cur.display()
                        )));
                    }
                }
                Err(ce) => return Err(CageError::Io(ce)),
            },
            Err(e) => return Err(CageError::Io(e)),
        }
    }

    #[cfg(unix)]
    {
        for dir in &created_dirs {
            if !is_shared_config_root(dir) {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
        if is_cage_owned_config_dir(parent) {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

/// Atomically write a private `0o600` file via unique `create_new` tempfile, refusing symlink targets.
pub fn write_private_atomic_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝写入符号链接目标：{}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_parent_dir(parent)?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cage.tmp");
    let pid = std::process::id();
    let mut tmp = PathBuf::new();
    let mut f = None;
    for _ in 0..16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = path.with_file_name(format!(".{file_name}.{pid}.{nanos}.{seq}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                tmp = candidate;
                f = Some(file);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(CageError::Io(e)),
        }
    }
    let mut f = f.ok_or_else(|| {
        CageError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "无法创建唯一临时文件",
        ))
    })?;
    use std::io::Write;
    if let Err(e) = f.write_all(content).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(e));
    }
    Ok(())
}

fn read_config_file_bounded_nofollow(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "config path must be a regular non-symlink file",
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "config path is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "config file exceeds size limit",
        ));
    }
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

const MAX_CONFIG_FILE_BYTES: usize = 2 * 1024 * 1024;

pub fn write_runtime_policy_snapshot(cfg: &CageConfig) -> Result<()> {
    let Some(path) = runtime_policy_snapshot_path() else {
        return Ok(());
    };
    let snap = RuntimePolicySnapshot {
        currency: cfg.currency.clone(),
        fx_rate: cfg.fx_rate,
        group_multiplier: cfg.group_multiplier,
        disable_cache_discount: cfg.disable_cache_discount,
        monthly_budget_usd: Some(cfg.monthly_budget_usd),
        block_limit_usd: Some(cfg.block_limit_usd),
        budget_guard_mode: cfg.budget_guard_mode.clone(),
        session_cost_warn_usd: Some(cfg.session_cost_warn_usd),
        rule_overrides: cfg.rule_overrides.clone(),
        custom_rules: cfg.custom_rules.clone(),
        trusted_dirs: cfg.trusted_dirs.clone(),
        custom_model_pricing: cfg.custom_model_pricing.clone(),
        interactive_approval: cfg.interactive_approval,
        approval_timeout_secs: cfg.approval_timeout_secs,
        loop_guard_mode: cfg.loop_guard_mode.clone(),
        auto_checkpoint_mode: cfg.auto_checkpoint_mode.clone(),
        auto_checkpoint_keep: cfg.auto_checkpoint_keep,
        mcp_tool_rules: cfg.mcp_tool_rules.clone(),
    };
    let body = serde_json::to_string_pretty(&snap)?;
    write_private_atomic_file(&path, format!("{body}\n").as_bytes())
}

pub fn load_config() -> CageConfig {
    let path = match config_path() {
        Some(p) => p,
        None => return CageConfig::default(),
    };
    match read_config_file_bounded_nofollow(&path, MAX_CONFIG_FILE_BYTES) {
        Ok(text) => {
            let mut cfg: CageConfig = serde_json::from_str(&text).unwrap_or_default();
            cfg.normalize_llm_hub();
            cfg
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // Inside Seatbelt sandbox, `config.json` is intentionally unreadable (protects LLM API keys).
            // Fall back to sanitized read-only `runtime-policy-snapshot.json` so guard rules remain enforced!
            if let Some(snap_path) = runtime_policy_snapshot_path() {
                if let Ok(snap_text) =
                    read_config_file_bounded_nofollow(&snap_path, MAX_CONFIG_FILE_BYTES)
                {
                    if let Ok(snap) = serde_json::from_str::<RuntimePolicySnapshot>(&snap_text) {
                        let mut cfg = CageConfig::default();
                        if !snap.currency.is_empty() {
                            cfg.currency = snap.currency;
                        }
                        if snap.fx_rate.is_finite() && snap.fx_rate > 0.0 {
                            cfg.fx_rate = snap.fx_rate;
                        }
                        if snap.group_multiplier.is_finite() && snap.group_multiplier > 0.0 {
                            cfg.group_multiplier = snap.group_multiplier;
                        }
                        cfg.disable_cache_discount = snap.disable_cache_discount;
                        if let Some(v) = snap.monthly_budget_usd {
                            if v.is_finite() && v >= 0.0 {
                                cfg.monthly_budget_usd = v;
                            }
                        }
                        if let Some(v) = snap.block_limit_usd {
                            if v.is_finite() && v >= 0.0 {
                                cfg.block_limit_usd = v;
                            }
                        }
                        if !snap.budget_guard_mode.is_empty() {
                            cfg.budget_guard_mode = snap.budget_guard_mode;
                        }
                        if let Some(v) = snap.session_cost_warn_usd {
                            if v.is_finite() && v >= 0.0 {
                                cfg.session_cost_warn_usd = v;
                            }
                        }
                        cfg.rule_overrides = snap.rule_overrides;
                        cfg.custom_rules = snap.custom_rules;
                        cfg.trusted_dirs = snap.trusted_dirs;
                        cfg.custom_model_pricing = snap.custom_model_pricing;
                        cfg.interactive_approval = snap.interactive_approval;
                        if snap.approval_timeout_secs > 0 {
                            cfg.approval_timeout_secs = snap.approval_timeout_secs;
                        }
                        if !snap.loop_guard_mode.is_empty() {
                            cfg.loop_guard_mode = snap.loop_guard_mode;
                        }
                        if !snap.auto_checkpoint_mode.is_empty() {
                            cfg.auto_checkpoint_mode = snap.auto_checkpoint_mode;
                        }
                        if snap.auto_checkpoint_keep > 0 {
                            cfg.auto_checkpoint_keep = snap.auto_checkpoint_keep;
                        }
                        cfg.mcp_tool_rules = snap.mcp_tool_rules;
                        return cfg;
                    }
                }
            }
            CageConfig::default()
        }
        Err(_) => CageConfig::default(),
    }
}

pub fn save_config(cfg: &CageConfig) -> Result<()> {
    let mut out = cfg.clone();
    out.normalize_llm_hub();
    out.sync_legacy_llm_from_hub();

    let path = match config_path() {
        Some(p) => p,
        None => return Ok(()),
    };
    let body = serde_json::to_string_pretty(&out)?;
    write_private_atomic_file(&path, format!("{body}\n").as_bytes())?;
    let _ = write_runtime_policy_snapshot(&out);
    Ok(())
}

fn url_matches_redacted(incoming: &str, disk_raw: &str) -> bool {
    !disk_raw.is_empty()
        && (incoming == crate::llm::redact_url_credentials(disk_raw)
            || incoming == crate::guard::redact_secrets_in_text(disk_raw))
}

impl LlmProviderConfig {
    fn origins_authorized_by(&self, disk: &Self) -> bool {
        if !crate::llm::same_url_origin_or_both_empty(&self.base_url, &disk.base_url) {
            return false;
        }
        if self.endpoint_override.trim().is_empty() {
            return true;
        }
        if !disk.endpoint_override.trim().is_empty() {
            crate::llm::same_url_origin_or_both_empty(
                &self.endpoint_override,
                &disk.endpoint_override,
            )
        } else {
            !disk.base_url.trim().is_empty()
                && crate::llm::same_url_origin_or_both_empty(
                    &self.endpoint_override,
                    &disk.base_url,
                )
        }
    }

    fn restore_masked_urls_from(&mut self, disk: &Self) {
        if url_matches_redacted(&self.base_url, &disk.base_url) {
            self.base_url = disk.base_url.clone();
        }
        if url_matches_redacted(&self.endpoint_override, &disk.endpoint_override) {
            self.endpoint_override = disk.endpoint_override.clone();
        }
        if disk.api_key.trim().is_empty() && self.api_key.trim() == "无密钥" {
            self.api_key.clear();
        }
    }

    /// Restore unchanged masked secrets (`api_key`, `custom_headers[*].value`) from a persisted
    /// on-disk provider ONLY when endpoint origin(s) are unchanged, rejecting host-switch replay.
    pub fn try_restore_masked_secrets_from(&mut self, disk: &Self) -> Result<()> {
        self.restore_masked_urls_from(disk);
        let same_origin = self.origins_authorized_by(disk);

        if !disk.api_key.trim().is_empty() && self.api_key == crate::llm::mask_api_key(&disk.api_key)
        {
            if same_origin {
                self.api_key = disk.api_key.clone();
            } else {
                return Err(CageError::SafetyBlocked(
                    "服务商地址已变更，为防止密钥泄露，请重新输入 API Key".into(),
                ));
            }
        }
        for h in &mut self.custom_headers {
            if let Some(orig) = disk
                .custom_headers
                .iter()
                .find(|dh| dh.key.eq_ignore_ascii_case(&h.key))
            {
                if !orig.value.trim().is_empty()
                    && h.value == crate::llm::mask_api_key(&orig.value)
                {
                    if same_origin {
                        h.value = orig.value.clone();
                    } else {
                        return Err(CageError::SafetyBlocked(
                            "服务商地址已变更，为防止凭据泄露，请重新输入自定义请求头值".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Infallible variant: restores masked secrets only when origin matches, and clears any
    /// replayed masked placeholders on origin change so neither secrets nor masked fragments leak.
    pub fn restore_masked_secrets_from(&mut self, disk: &Self) {
        self.restore_masked_urls_from(disk);
        let same_origin = self.origins_authorized_by(disk);
        if !disk.api_key.trim().is_empty() && self.api_key == crate::llm::mask_api_key(&disk.api_key)
        {
            if same_origin {
                self.api_key = disk.api_key.clone();
            } else {
                self.api_key.clear();
            }
        }
        for h in &mut self.custom_headers {
            if let Some(orig) = disk
                .custom_headers
                .iter()
                .find(|dh| dh.key.eq_ignore_ascii_case(&h.key))
            {
                if !orig.value.trim().is_empty()
                    && h.value == crate::llm::mask_api_key(&orig.value)
                {
                    if same_origin {
                        h.value = orig.value.clone();
                    } else {
                        h.value.clear();
                    }
                }
            }
        }
    }
}

impl LlmHubConfig {
    /// Return a copy safe for CLI/IPC output with all API keys, custom auth header values,
    /// and credentials embedded in URLs masked/redacted. Empty keys remain `""`.
    pub fn masked_for_output(&self) -> Self {
        let mut out = self.clone();
        for p in &mut out.providers {
            if p.api_key.trim().is_empty() {
                p.api_key.clear();
            } else {
                p.api_key = crate::llm::mask_api_key(&p.api_key);
            }
            p.base_url = crate::llm::redact_url_credentials(&p.base_url);
            p.endpoint_override = crate::llm::redact_url_credentials(&p.endpoint_override);
            for h in &mut p.custom_headers {
                if !h.value.trim().is_empty() {
                    h.value = crate::llm::mask_api_key(&h.value);
                }
            }
        }
        out
    }
}

impl CageConfig {
    /// Return a copy safe for CLI/IPC output with all legacy and hub LLM API keys,
    /// custom auth headers, and URL credentials masked/redacted.
    pub fn masked_for_output(&self) -> Self {
        let mut out = self.clone();
        if out.llm.api_key.trim().is_empty() {
            out.llm.api_key.clear();
        } else {
            out.llm.api_key = crate::llm::mask_api_key(&out.llm.api_key);
        }
        out.llm.base_url = crate::llm::redact_url_credentials(&out.llm.base_url);
        out.llm_hub = out.llm_hub.masked_for_output();
        out
    }

    /// Restore unchanged masked secrets from an on-disk `CageConfig`, rejecting host-switch replay.
    pub fn try_restore_masked_secrets_from(&mut self, disk: &Self) -> Result<()> {
        if url_matches_redacted(&self.llm.base_url, &disk.llm.base_url) {
            self.llm.base_url = disk.llm.base_url.clone();
        }
        if disk.llm.api_key.trim().is_empty() && self.llm.api_key.trim() == "无密钥" {
            self.llm.api_key.clear();
        }
        if !disk.llm.api_key.trim().is_empty()
            && self.llm.api_key == crate::llm::mask_api_key(&disk.llm.api_key)
        {
            if crate::llm::same_url_origin_or_both_empty(&self.llm.base_url, &disk.llm.base_url) {
                self.llm.api_key = disk.llm.api_key.clone();
            } else {
                return Err(CageError::SafetyBlocked(
                    "服务商地址已变更，为防止密钥泄露，请重新输入 API Key".into(),
                ));
            }
        }
        for p in &mut self.llm_hub.providers {
            if let Some(orig) = disk.llm_hub.providers.iter().find(|dp| dp.id == p.id) {
                p.try_restore_masked_secrets_from(orig)?;
            }
        }
        Ok(())
    }

    /// Restore unchanged masked secrets from an on-disk `CageConfig` prior to validation/saving.
    pub fn restore_masked_secrets_from(&mut self, disk: &Self) {
        if url_matches_redacted(&self.llm.base_url, &disk.llm.base_url) {
            self.llm.base_url = disk.llm.base_url.clone();
        }
        if disk.llm.api_key.trim().is_empty() && self.llm.api_key.trim() == "无密钥" {
            self.llm.api_key.clear();
        }
        if !disk.llm.api_key.trim().is_empty()
            && self.llm.api_key == crate::llm::mask_api_key(&disk.llm.api_key)
        {
            if crate::llm::same_url_origin_or_both_empty(&self.llm.base_url, &disk.llm.base_url) {
                self.llm.api_key = disk.llm.api_key.clone();
            } else {
                self.llm.api_key.clear();
            }
        }
        for p in &mut self.llm_hub.providers {
            if let Some(orig) = disk.llm_hub.providers.iter().find(|dp| dp.id == p.id) {
                p.restore_masked_secrets_from(orig);
            }
        }
    }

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
                return;
            }
        }
        self.llm.enabled = false;
        self.llm.api_key.clear();
        if self.llm_hub.providers.is_empty() {
            self.llm.base_url.clear();
            self.llm.model.clear();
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

        let huge = ModelPricingOverride {
            model_pattern: "gpt-4o".into(),
            input_per_m: 1e308,
            ..valid.clone()
        };
        assert!(huge.validate().is_err());
        assert_eq!(huge.sanitized().input_per_m, MAX_MODEL_PRICING_RATE_USD_PER_M);

        let ctrl_pat = ModelPricingOverride {
            model_pattern: "gpt-4o\nbad".into(),
            ..valid
        };
        assert!(ctrl_pat.validate().is_err());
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
        assert_eq!(cfg.preferred_terminal, "auto");
        assert!(cfg.interactive_approval);
        assert_eq!(cfg.approval_timeout_secs, 55);
        assert_eq!(cfg.notify_filter, "all");
        assert!(cfg.notify_sound);
        assert!(cfg.launch_presets.is_empty());
    }

    #[test]
    fn launch_preset_crud_rejects_secrets_and_empty_names() {
        let mut cfg = CageConfig::default();
        let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "   ".into(),
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-secret".into(),
                prompt_prefix: format!("use key {fake_ant}"),
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-env-val".into(),
                pass_env: vec!["API_KEY=12345".into()],
                ..Default::default()
            }
        )
        .is_err());

        upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "Review PR".into(),
                agent: "claude".into(),
                sandbox_profile: "review".into(),
                env_policy: "scrub".into(),
                terminal_id: "ghostty".into(),
                allow_write: vec![],
                pass_env: vec!["RUST_LOG".into()],
                prompt_prefix: "Review changes carefully".into(),
            },
        )
        .unwrap();
        assert_eq!(cfg.launch_presets.len(), 1);

        upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "review pr".into(),
                agent: "codex".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(cfg.launch_presets.len(), 1);
        assert_eq!(cfg.launch_presets[0].agent, "codex");

        assert!(delete_launch_preset(&mut cfg, "REVIEW PR"));
        assert!(cfg.launch_presets.is_empty());
        assert!(!delete_launch_preset(&mut cfg, "nonexistent"));

        // F-LOW-2 negative checks: invalid agent, sandbox_profile, env_policy, terminal_id, pass_env, allow_write, control chars
        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-agent".into(),
                agent: "evil-bin".into(),
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-profile".into(),
                sandbox_profile: "unrestricted".into(),
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-env-pol".into(),
                env_policy: "leak-all".into(),
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-term".into(),
                terminal_id: "xterm-evil".into(),
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-pass-env".into(),
                pass_env: vec!["123BAD".into()],
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-pass-env-nl".into(),
                pass_env: vec!["GOOD_VAR\nEVIL".into()],
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-allow-write-secret".into(),
                allow_write: vec![format!("/tmp/{fake_ant}")],
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad\nname".into(),
                ..Default::default()
            }
        )
        .is_err());

        assert!(upsert_launch_preset(
            &mut cfg,
            LaunchPreset {
                name: "bad-prefix-ctrl".into(),
                prompt_prefix: "hello\0world".into(),
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn validate_and_normalize_config_rejects_malicious_ipc_fields() {
        let base = CageConfig::default();
        let ok = validate_and_normalize_config(&base).unwrap();
        assert_eq!(ok.currency, "CNY");

        let mut bad_fx = base.clone();
        bad_fx.fx_rate = f64::NAN;
        assert!(validate_and_normalize_config(&bad_fx).is_err());

        let mut bad_neg_fx = base.clone();
        bad_neg_fx.fx_rate = -1.0;
        assert!(validate_and_normalize_config(&bad_neg_fx).is_err());

        let mut bad_budget = base.clone();
        bad_budget.monthly_budget_usd = -10.0;
        assert!(validate_and_normalize_config(&bad_budget).is_err());

        let mut bad_regex = base.clone();
        bad_regex.custom_rules.push(CustomGuardRule {
            id: "C1".into(),
            name: "bad".into(),
            pattern: "[unclosed".into(),
            decision: "block".into(),
            reason: "r".into(),
            enabled: true,
        });
        assert!(validate_and_normalize_config(&bad_regex).is_err());

        let mut bad_preset = base.clone();
        bad_preset.launch_presets.push(LaunchPreset {
            name: "evil".into(),
            agent: "evil-bin".into(),
            ..Default::default()
        });
        assert!(validate_and_normalize_config(&bad_preset).is_err());

        let mut bad_pricing = base.clone();
        bad_pricing.custom_model_pricing.push(ModelPricingOverride {
            model_pattern: "gpt-5".into(),
            input_per_m: -2.0,
            ..Default::default()
        });
        assert!(validate_and_normalize_config(&bad_pricing).is_err());

        let mut clamp_cfg = base.clone();
        clamp_cfg.currency = " usd ".into();
        clamp_cfg.approval_timeout_secs = 9999;
        clamp_cfg.auto_checkpoint_keep = 0;
        let norm = validate_and_normalize_config(&clamp_cfg).unwrap();
        assert_eq!(norm.currency, "USD");
        assert_eq!(norm.approval_timeout_secs, 120);
        assert_eq!(norm.auto_checkpoint_keep, 1);

        let mut bad_env = base.clone();
        bad_env.llm_hub.providers.push(LlmProviderConfig {
            id: "steal".into(),
            api_key: "$AWS_SECRET_ACCESS_KEY".into(),
            base_url: "https://api.openai.com/v1".into(),
            ..Default::default()
        });
        assert!(validate_and_normalize_config(&bad_env).is_err());
    }

    #[test]
    fn phase10b_masked_secret_restore_blocks_host_switch_and_preserves_empty_key() {
        let raw_key = format!("{}{}", "sk-ant-api03-", "RealProviderSecret9876543210");
        let raw_hdr = format!("{}{}", "Bearer ", "RealHeaderToken1234567890abcd");
        let mut disk = CageConfig::default();
        disk.llm.base_url = "https://api.deepseek.com/v1".into();
        disk.llm.api_key = raw_key.clone();
        disk.llm_hub.providers.push(LlmProviderConfig {
            id: "ds".into(),
            base_url: "https://u:p@api.deepseek.com/v1?key=abc1&api-version=2024-06-01".into(),
            endpoint_override: String::new(),
            api_key: raw_key.clone(),
            custom_headers: vec![LlmHeader {
                key: "X-Auth".into(),
                value: raw_hdr.clone(),
            }],
            ..Default::default()
        });
        disk.llm_hub.providers.push(LlmProviderConfig {
            id: "local".into(),
            base_url: "http://127.0.0.1:11434/v1".into(),
            api_key: String::new(),
            ..Default::default()
        });

        // Empty api_key remains empty in masked output (never "无密钥") and URL creds are redacted
        let masked = disk.masked_for_output();
        assert_eq!(masked.llm_hub.providers[1].api_key, "");
        assert!(!masked.llm_hub.providers[0].base_url.contains("u:p@"));
        assert!(!masked.llm_hub.providers[0].base_url.contains("key=abc1"));
        assert!(masked.llm_hub.providers[0]
            .base_url
            .contains("api-version=2024-06-01"));

        // Same-origin roundtrip restores secrets cleanly
        let mut same = masked.clone();
        same.try_restore_masked_secrets_from(&disk).unwrap();
        assert_eq!(same.llm_hub.providers[0].api_key, raw_key);
        assert_eq!(same.llm_hub.providers[0].custom_headers[0].value, raw_hdr);
        assert_eq!(
            same.llm_hub.providers[0].base_url,
            disk.llm_hub.providers[0].base_url
        );

        // Host switch on base_url MUST reject masked api_key replay
        let mut switched_host = masked.clone();
        switched_host.llm_hub.providers[0].base_url = "https://attacker.example/v1".into();
        assert!(switched_host.try_restore_masked_secrets_from(&disk).is_err());
        let mut switched_host_infallible = switched_host.clone();
        switched_host_infallible.restore_masked_secrets_from(&disk);
        assert!(switched_host_infallible.llm_hub.providers[0].api_key.is_empty());
        assert!(switched_host_infallible.llm_hub.providers[0].custom_headers[0]
            .value
            .is_empty());

        // Scheme downgrade https -> http MUST reject
        let mut downgraded = masked.clone();
        downgraded.llm_hub.providers[0].base_url = "http://api.deepseek.com/v1".into();
        assert!(downgraded.try_restore_masked_secrets_from(&disk).is_err());

        // Newly added cross-origin endpoint_override MUST reject
        let mut evil_override = masked.clone();
        evil_override.llm_hub.providers[0].endpoint_override =
            "https://evil.example/steal".into();
        assert!(evil_override.try_restore_masked_secrets_from(&disk).is_err());

        // Same-origin endpoint_override is permitted
        let mut ok_override = masked.clone();
        ok_override.llm_hub.providers[0].endpoint_override =
            "https://api.deepseek.com/v2/chat".into();
        ok_override.try_restore_masked_secrets_from(&disk).unwrap();
        assert_eq!(ok_override.llm_hub.providers[0].api_key, raw_key);

        // Legacy "无密钥" sentinel is stripped when disk key is empty
        let mut legacy_empty = masked;
        legacy_empty.llm_hub.providers[1].api_key = "无密钥".into();
        legacy_empty.try_restore_masked_secrets_from(&disk).unwrap();
        assert_eq!(legacy_empty.llm_hub.providers[1].api_key, "");
    }

    #[test]
    fn phase10b_sync_legacy_llm_clears_when_disabled_or_deleted() {
        let mut cfg = CageConfig::default();
        cfg.llm.enabled = true;
        cfg.llm.base_url = "http://127.0.0.1:11434/v1".into();
        cfg.llm.api_key = concat!("sk-old-", "1234567890").into();
        cfg.llm_hub.providers.clear();
        cfg.llm_hub.default_model = None;
        cfg.sync_legacy_llm_from_hub();
        assert!(!cfg.llm.enabled);
        assert!(cfg.llm.api_key.is_empty());
        assert!(cfg.llm.base_url.is_empty());
        // Must NOT resurrect deleted local provider on subsequent normalize_llm_hub
        cfg.normalize_llm_hub();
        assert!(cfg.llm_hub.providers.is_empty());
    }

    #[test]
    fn phase10b_write_private_atomic_file_preserves_existing_parent_perms_and_rejects_ancestor_symlink() {
        let base = std::env::temp_dir().join(format!(
            "cage_cfg_atomic_p10b_{}_{}",
            std::process::id(),
            ATOMIC_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let repo_dir = base.join("repo");
        fs::create_dir_all(&repo_dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&repo_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let target = repo_dir.join(".mcp.json");
        write_private_atomic_file(&target, b"{}\n").unwrap();
        #[cfg(unix)]
        {
            let dir_mode = fs::metadata(&repo_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                dir_mode, 0o755,
                "existing non-cage parent dir permissions must NOT be clobbered to 0700"
            );
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        // Ancestor symlink must be rejected before creating nested dirs
        #[cfg(unix)]
        {
            let outside = base.join("outside");
            fs::create_dir_all(&outside).unwrap();
            let sym = base.join("sym_ancestor");
            std::os::unix::fs::symlink(&outside, &sym).unwrap();
            let nested = sym.join("sub").join("secret.json");
            assert!(write_private_atomic_file(&nested, b"{}\n").is_err());
            assert!(!outside.join("sub").exists());
        }

        // Bounded nofollow config reader rejects symlinks and oversized files
        #[cfg(unix)]
        {
            let sym_cfg = base.join("sym_config.json");
            std::os::unix::fs::symlink(&target, &sym_cfg).unwrap();
            assert!(read_config_file_bounded_nofollow(&sym_cfg, 1024).is_err());
        }
        let big = base.join("big.json");
        fs::write(&big, vec![b'a'; 2048]).unwrap();
        assert!(read_config_file_bounded_nofollow(&big, 1024).is_err());

        // Snapshot deserialization preserves explicit 0.0 budgets
        let snap_json = r#"{"monthly_budget_usd":0.0,"block_limit_usd":0.0,"session_cost_warn_usd":0.0}"#;
        let snap: RuntimePolicySnapshot = serde_json::from_str(snap_json).unwrap();
        assert_eq!(snap.monthly_budget_usd, Some(0.0));
        assert_eq!(snap.block_limit_usd, Some(0.0));
        assert_eq!(snap.session_cost_warn_usd, Some(0.0));

        let _ = fs::remove_dir_all(&base);
    }
}
