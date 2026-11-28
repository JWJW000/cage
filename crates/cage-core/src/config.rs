use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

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
        }
    }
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
    serde_json::from_str(&text).unwrap_or_default()
}

pub fn save_config(cfg: &CageConfig) -> Result<()> {
    let path = match config_path() {
        Some(p) => p,
        None => return Ok(()),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(cfg)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, format!("{body}\n"))?;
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
}
