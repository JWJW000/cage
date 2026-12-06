mod aggregate;
mod parsers_cli;
mod parsers_ide;
mod pricing;
mod scan;

#[cfg(test)]
mod tests;

pub use aggregate::{analyze_cache_waste, CacheWasteReport, SessionWasteRow};
pub(crate) use aggregate::{aggregate_events, compute_active_5h_block, event_cost_usd_with_config};
pub(crate) use parsers_cli::{
    build_hardened_sqlite_readonly_cmd, parse_any_timestamp_utc,
    parse_optional_timestamp_value_utc, run_sqlite_json, run_sqlite_json_checked,
};
pub use pricing::{
    default_cache_rates_for_pattern, export_cost_csv, export_cost_json,
    lookup_model_rates_with_config,
};
pub(crate) use pricing::parse_timestamp_utc;
pub use scan::CostScanPaths;
pub(crate) use scan::load_events_from_scan_with_cache;

use crate::config::CageConfig;
use chrono::{DateTime, Local, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenBucket {
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
    pub cache_savings_usd: f64,
    pub no_cache_penalty_usd: f64,
    pub turns: u64,
}

impl TokenBucket {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_write_tokens)
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.output_tokens)
    }

    fn add(&mut self, other: &TokenBucket) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.cache_write_tokens = self.cache_write_tokens.saturating_add(other.cache_write_tokens);
        self.cache_read_tokens = self.cache_read_tokens.saturating_add(other.cache_read_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        if other.cost_usd.is_finite() {
            self.cost_usd += other.cost_usd;
        }
        if other.cache_savings_usd.is_finite() {
            self.cache_savings_usd += other.cache_savings_usd;
        }
        if other.no_cache_penalty_usd.is_finite() {
            self.no_cache_penalty_usd += other.no_cache_penalty_usd;
        }
        self.turns = self.turns.saturating_add(other.turns);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceCostRow {
    pub source: String,
    pub sessions: usize,
    pub usage: TokenBucket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelCostRow {
    pub source: String,
    pub model: String,
    pub estimated_pricing: bool,
    pub usage: TokenBucket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectCostRow {
    pub project: String,
    pub usage: TokenBucket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyCostRow {
    pub date: String,
    pub usage: TokenBucket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCostRow {
    pub session_id: String,
    pub source: String,
    pub project: String,
    pub model: String,
    pub last_active: DateTime<Utc>,
    pub turns: u64,
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
    pub output_tokens: u64,
    pub latest_context_tokens: u64,
    pub cost_usd: f64,
    pub cache_hit_pct: u8,
    pub bloat_level: String,    // "ok" | "warn" | "critical"
    pub diagnosis_code: String, // "healthy" | "high_context" | "context_bloat" | "cache_thrash"
    pub per_turn_extra_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveBlock5h {
    pub active: bool,
    pub block_start: Option<DateTime<Utc>>,
    pub block_end: Option<DateTime<Utc>>,
    pub reset_in_minutes: i64,
    pub cost_usd: f64,
    pub usd_per_hour: f64,
    pub projected_usd: f64,
    pub tokens: u64,
    pub turns: u64,
    pub limit_usd: f64,
    pub status: String, // "ok" | "warning" | "exceeds"
    pub sparkline: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostReport {
    pub days_window: Option<u32>,
    pub files_scanned: usize,
    pub total: TokenBucket,
    #[serde(default)]
    pub by_source: Vec<SourceCostRow>,
    pub by_model: Vec<ModelCostRow>,
    pub by_project: Vec<ProjectCostRow>,
    pub by_day: Vec<DailyCostRow>,
    pub top_sessions: Vec<SessionCostRow>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct ModelRates {
    pub input: f64,
    pub cache_write: f64,
    pub cache_read: f64,
    pub output: f64,
    pub estimated: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct UsageEvent {
    pub(crate) session_id: String,
    pub(crate) source: String,
    pub(crate) model: String,
    pub(crate) raw_model: Option<String>,
    pub(crate) project: String,
    pub(crate) timestamp: DateTime<Utc>,
    pub(crate) date: NaiveDate,
    pub(crate) input_tokens: u64,
    pub(crate) cache_write_tokens: u64,
    pub(crate) cache_read_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) dedup_id: Option<String>,
}

pub(crate) struct SharedUsageSnapshot {
    home: PathBuf,
    roots_key: (Vec<String>, Vec<String>, Option<PathBuf>),
    pub(crate) events: Vec<UsageEvent>,
    pub(crate) files_scanned: usize,
}

static SHARED_USAGE_EVENTS: crate::cache::SingleFlightTtlCache<SharedUsageSnapshot> =
    crate::cache::SingleFlightTtlCache::new();

pub fn invalidate_cost_events_cache() {
    SHARED_USAGE_EVENTS.invalidate();
    scan::clear_jsonl_event_cache();
}

pub(crate) fn load_usage_events_shared(
    cfg: &CageConfig,
    force: bool,
) -> std::sync::Arc<SharedUsageSnapshot> {
    let Some(home) = dirs::home_dir() else {
        return std::sync::Arc::new(SharedUsageSnapshot {
            home: PathBuf::new(),
            roots_key: (Vec::new(), Vec::new(), None),
            events: Vec::new(),
            files_scanned: 0,
        });
    };
    let cwd_opt = std::env::current_dir().ok();
    let roots_key = (
        cfg.memory_watch_roots.clone(),
        cfg.trusted_dirs.clone(),
        cwd_opt.clone(),
    );
    let ttl = std::time::Duration::from_secs(5);
    let load_snapshot = || {
        let extra_roots: Vec<PathBuf> = cwd_opt.iter().cloned().collect();
        let scan = CostScanPaths::from_home_with_config(&home, cfg, &extra_roots);
        let (events, files_scanned) = load_events_from_scan_with_cache(&scan, true);
        SharedUsageSnapshot {
            home: home.clone(),
            roots_key: roots_key.clone(),
            events,
            files_scanned,
        }
    };
    let snap = SHARED_USAGE_EVENTS.get_or_load(ttl, force, load_snapshot);
    if snap.home != home || snap.roots_key != roots_key {
        return SHARED_USAGE_EVENTS.get_or_load(ttl, true, load_snapshot);
    }
    snap
}

pub fn analyze_costs(days: Option<u32>) -> CostReport {
    let cfg = crate::config::load_config();
    collect_cost_report(&cfg, days)
}

pub fn collect_cost_report(cfg: &CageConfig, days: Option<u32>) -> CostReport {
    let snap = load_usage_events_shared(cfg, false);
    aggregate_events(&snap.events, snap.files_scanned, days, cfg)
}

pub fn collect_cost_report_in(
    home: &Path,
    cfg: &CageConfig,
    extra_roots: &[PathBuf],
    days: Option<u32>,
) -> CostReport {
    let scan = CostScanPaths::from_home_with_config(home, cfg, extra_roots);
    let (events, files_scanned) = load_events_from_scan_with_cache(&scan, false);
    aggregate_events(&events, files_scanned, days, cfg)
}

/// Single-pass offline scan returning (today, 7d, 30d, active 5h rolling session block).
pub fn analyze_cost_windows(cfg: &CageConfig) -> (CostReport, CostReport, CostReport, ActiveBlock5h) {
    let snap = load_usage_events_shared(cfg, false);
    let today = aggregate_events(&snap.events, snap.files_scanned, Some(1), cfg);
    let d7 = aggregate_events(&snap.events, snap.files_scanned, Some(7), cfg);
    let d30 = aggregate_events(&snap.events, snap.files_scanned, Some(30), cfg);
    let block_5h = compute_active_5h_block(&snap.events, Utc::now(), cfg);
    (today, d7, d30, block_5h)
}

pub fn analyze_cost_windows_in(
    home: &Path,
    cfg: &CageConfig,
    extra_roots: &[PathBuf],
) -> (CostReport, CostReport, CostReport, ActiveBlock5h) {
    let scan = CostScanPaths::from_home_with_config(home, cfg, extra_roots);
    let (events, files_scanned) = load_events_from_scan_with_cache(&scan, false);
    let today = aggregate_events(&events, files_scanned, Some(1), cfg);
    let d7 = aggregate_events(&events, files_scanned, Some(7), cfg);
    let d30 = aggregate_events(&events, files_scanned, Some(30), cfg);
    let block_5h = compute_active_5h_block(&events, Utc::now(), cfg);
    (today, d7, d30, block_5h)
}

/// Lightweight tray helper: avoids building unused 7d/30d breakdowns on every 30s ticker.
pub fn analyze_today_and_5h_block(cfg: &CageConfig) -> (f64, String) {
    let (today_usd, block) = analyze_today_and_5h_block_full(cfg);
    (today_usd, block.status)
}

/// Lightweight tray popover helper returning today's USD total and the full active 5h rolling block
/// without allocating unused 7d/30d breakdowns.
pub fn analyze_today_and_5h_block_full(cfg: &CageConfig) -> (f64, ActiveBlock5h) {
    let snap = load_usage_events_shared(cfg, false);
    compute_today_and_5h_block_from_events(&snap.events, Utc::now(), cfg)
}

pub fn analyze_today_and_5h_block_in(
    home: &Path,
    cfg: &CageConfig,
    extra_roots: &[PathBuf],
) -> (f64, String) {
    let scan = CostScanPaths::from_home_with_config(home, cfg, extra_roots);
    let (events, _) = load_events_from_scan_with_cache(&scan, false);
    let (today_usd, block) = compute_today_and_5h_block_from_events(&events, Utc::now(), cfg);
    (today_usd, block.status)
}

fn compute_today_and_5h_block_from_events(
    events: &[UsageEvent],
    now: DateTime<Utc>,
    cfg: &CageConfig,
) -> (f64, ActiveBlock5h) {
    let today_date = now.with_timezone(&Local).date_naive();
    let mut today_usd = 0.0f64;
    for ev in events {
        if ev.date == today_date {
            let (c, _, _, _) = event_cost_usd_with_config(ev, cfg);
            today_usd += c;
        }
    }
    let block = compute_active_5h_block(events, now, cfg);
    (today_usd, block)
}


pub fn analyze_costs_from_paths(
    claude_dir: Option<&Path>,
    codex_dir: Option<&Path>,
    days: Option<u32>,
) -> CostReport {
    let cfg = CageConfig::default();
    let scan = CostScanPaths {
        claude_dir: claude_dir.map(|p| p.to_path_buf()),
        codex_dir: codex_dir.map(|p| p.to_path_buf()),
        ..Default::default()
    };
    let (events, files_scanned) = load_events_from_scan_with_cache(&scan, true);
    aggregate_events(&events, files_scanned, days, &cfg)
}

