use crate::config::CageConfig;
use chrono::{DateTime, Duration, Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;
use walkdir::WalkDir;

#[derive(Clone)]
struct CachedJsonlFile {
    mtime: Option<SystemTime>,
    len: u64,
    extra_mtime: Option<SystemTime>,
    extra_len: u64,
    events: Vec<UsageEvent>,
}

static JSONL_EVENT_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedJsonlFile>>> = OnceLock::new();

const BLOCK_DURATION_MS: i64 = 5 * 60 * 60 * 1000;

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
        self.input_tokens + self.cache_write_tokens + self.cache_read_tokens + self.output_tokens
    }

    fn add(&mut self, other: &TokenBucket) {
        self.input_tokens += other.input_tokens;
        self.cache_write_tokens += other.cache_write_tokens;
        self.cache_read_tokens += other.cache_read_tokens;
        self.output_tokens += other.output_tokens;
        self.cost_usd += other.cost_usd;
        self.cache_savings_usd += other.cache_savings_usd;
        self.no_cache_penalty_usd += other.no_cache_penalty_usd;
        self.turns += other.turns;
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
    roots_key: (Vec<String>, Vec<String>),
    pub(crate) events: Vec<UsageEvent>,
    pub(crate) files_scanned: usize,
}

static SHARED_USAGE_EVENTS: crate::cache::SingleFlightTtlCache<SharedUsageSnapshot> =
    crate::cache::SingleFlightTtlCache::new();

pub fn invalidate_cost_events_cache() {
    SHARED_USAGE_EVENTS.invalidate();
}

pub(crate) fn load_usage_events_shared(
    cfg: &CageConfig,
    force: bool,
) -> std::sync::Arc<SharedUsageSnapshot> {
    let Some(home) = dirs::home_dir() else {
        return std::sync::Arc::new(SharedUsageSnapshot {
            home: PathBuf::new(),
            roots_key: (Vec::new(), Vec::new()),
            events: Vec::new(),
            files_scanned: 0,
        });
    };
    let roots_key = (cfg.memory_watch_roots.clone(), cfg.trusted_dirs.clone());
    let ttl = std::time::Duration::from_secs(5);
    let snap = SHARED_USAGE_EVENTS.get_or_load(ttl, force, || {
        let extra_roots: Vec<PathBuf> = std::env::current_dir().ok().into_iter().collect();
        let scan = CostScanPaths::from_home_with_config(&home, cfg, &extra_roots);
        let (events, files_scanned) = load_events_from_scan_with_cache(&scan, true);
        SharedUsageSnapshot {
            home: home.clone(),
            roots_key: roots_key.clone(),
            events,
            files_scanned,
        }
    });
    if snap.home != home || snap.roots_key != roots_key {
        return SHARED_USAGE_EVENTS.get_or_load(ttl, true, || {
            let extra_roots: Vec<PathBuf> = std::env::current_dir().ok().into_iter().collect();
            let scan = CostScanPaths::from_home_with_config(&home, cfg, &extra_roots);
            let (events, files_scanned) = load_events_from_scan_with_cache(&scan, true);
            SharedUsageSnapshot {
                home: home.clone(),
                roots_key: roots_key.clone(),
                events,
                files_scanned,
            }
        });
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
    let today_date = Local::now().date_naive();
    let mut today_usd = 0.0f64;
    let recent_cutoff = now - Duration::hours(12);
    let mut recent_events: Vec<UsageEvent> = Vec::new();
    for ev in events {
        if ev.date == today_date {
            let (c, _, _, _) = event_cost_usd_with_config(ev, cfg);
            today_usd += c;
        }
        if ev.timestamp >= recent_cutoff {
            recent_events.push(ev.clone());
        }
    }
    let block = compute_active_5h_block(&recent_events, now, cfg);
    (today_usd, block)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionWasteRow {
    pub session_id: String,
    pub source: String,
    pub project: String,
    pub model: String,
    pub total_cost_usd: f64,
    pub wasted_usd: f64,
    pub ttl_expiry_events: u32,
    pub ttl_expiry_waste_usd: f64,
    pub thrash_events: u32,
    pub thrash_waste_usd: f64,
    pub uncompacted_turns: u32,
    pub uncompacted_waste_usd: f64,
    pub cache_hit_pct: u8,
    pub recommendation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheWasteReport {
    pub days_window: u32,
    pub total_cost_usd: f64,
    pub total_wasted_usd: f64,
    pub ttl_expiry_waste_usd: f64,
    pub cache_thrash_waste_usd: f64,
    pub uncompacted_tail_waste_usd: f64,
    pub ttl_expiry_events: u32,
    pub thrash_events: u32,
    pub uncompacted_turns: u32,
    pub overall_cache_hit_pct: u8,
    pub top_waste_sessions: Vec<SessionWasteRow>,
}

/// Analyze exact Prompt Cache waste across 5-minute TTL expirations, mid-flow cache thrash,
/// and uncompacted high-context turns (>120k tokens).
pub fn analyze_cache_waste(days: u32) -> CacheWasteReport {
    let window = days.clamp(1, 365);
    let cfg = crate::config::load_config();
    let snap = load_usage_events_shared(&cfg, false);
    analyze_cache_waste_from_events(&snap.events, window, &cfg)
}

pub(crate) fn analyze_cache_waste_from_events(
    events: &[UsageEvent],
    days: u32,
    cfg: &CageConfig,
) -> CacheWasteReport {
    let min_date = Local::now().date_naive() - Duration::days(days.saturating_sub(1) as i64);
    let mut by_session: HashMap<(String, String), Vec<&UsageEvent>> = HashMap::new();
    let mut total_cost_usd = 0.0f64;
    let mut total_prompt_tokens = 0u64;
    let mut total_cache_read = 0u64;

    for ev in events {
        if ev.date < min_date {
            continue;
        }
        let (cost, _, _, _) = event_cost_usd_with_config(ev, cfg);
        total_cost_usd += cost;
        total_prompt_tokens = total_prompt_tokens
            .saturating_add(ev.input_tokens)
            .saturating_add(ev.cache_write_tokens)
            .saturating_add(ev.cache_read_tokens);
        total_cache_read = total_cache_read.saturating_add(ev.cache_read_tokens);
        if !ev.session_id.trim().is_empty() {
            by_session
                .entry((ev.source.clone(), ev.session_id.clone()))
                .or_default()
                .push(ev);
        }
    }

    let mut ttl_expiry_waste_usd = 0.0f64;
    let mut cache_thrash_waste_usd = 0.0f64;
    let mut uncompacted_tail_waste_usd = 0.0f64;
    let mut ttl_expiry_events = 0u32;
    let mut thrash_events = 0u32;
    let mut uncompacted_turns = 0u32;
    let mut rows: Vec<SessionWasteRow> = Vec::new();

    for ((source, session_id), mut evs) in by_session {
        evs.sort_by_key(|e| e.timestamp);
        let mut s_cost = 0.0f64;
        let mut s_ttl_usd = 0.0f64;
        let mut s_ttl_n = 0u32;
        let mut s_thrash_usd = 0.0f64;
        let mut s_thrash_n = 0u32;
        let mut s_uncomp_usd = 0.0f64;
        let mut s_uncomp_n = 0u32;
        let mut s_prompt = 0u64;
        let mut s_cr = 0u64;
        let mut last_ts: Option<DateTime<Utc>> = None;
        let mut prev_ctx: u64 = 0;
        let mut last_model = String::new();
        let mut last_proj = String::new();

        for (idx, ev) in evs.iter().enumerate() {
            let (turn_cost, _, _, rates) = event_cost_usd_with_config(ev, cfg);
            s_cost += turn_cost;
            last_model = ev.model.clone();
            last_proj = ev.project.clone();
            let turn_ctx = ev
                .input_tokens
                .saturating_add(ev.cache_write_tokens)
                .saturating_add(ev.cache_read_tokens);
            s_prompt = s_prompt.saturating_add(turn_ctx);
            s_cr = s_cr.saturating_add(ev.cache_read_tokens);

            let eff_cache_read_rate = if cfg.disable_cache_discount {
                rates.input
            } else {
                rates.cache_read
            };
            let cw_delta_rate = (rates.cache_write - eff_cache_read_rate).max(0.0);
            let mut turn_remaining_budget = turn_cost.max(0.0);
            let mut counted_cw_tokens = 0u64;

            if idx > 0 {
                if let Some(prev) = last_ts {
                    let gap_secs = ev.timestamp.signed_duration_since(prev).num_seconds();
                    // Require actual prefix cache invalidation (cache_read dropped below 70% of previous context)
                    // so normal large file reads / tool outputs with intact prefix cache do not false-positive.
                    let prefix_dropped =
                        prev_ctx >= 8_000 && ev.cache_read_tokens < prev_ctx.saturating_mul(7) / 10;
                    if prefix_dropped && gap_secs > 300 && ev.cache_write_tokens >= 8_000 {
                        let w = ((ev.cache_write_tokens as f64 * cw_delta_rate) / 1_000_000.0)
                            .min(turn_remaining_budget);
                        s_ttl_usd += w;
                        s_ttl_n += 1;
                        turn_remaining_budget = (turn_remaining_budget - w).max(0.0);
                        counted_cw_tokens = ev.cache_write_tokens;
                    } else if prefix_dropped
                        && (0..=300).contains(&gap_secs)
                        && ev.cache_write_tokens >= 20_000
                    {
                        let w = ((ev.cache_write_tokens as f64 * cw_delta_rate) / 1_000_000.0)
                            .min(turn_remaining_budget);
                        s_thrash_usd += w;
                        s_thrash_n += 1;
                        turn_remaining_budget = (turn_remaining_budget - w).max(0.0);
                        counted_cw_tokens = ev.cache_write_tokens;
                    }
                }
            }
            if turn_ctx >= 120_000 && turn_remaining_budget > 0.0 {
                // Exclude cache-write tokens already attributed to TTL/thrash above to prevent double-counting.
                let uncomp_base = turn_ctx.saturating_sub(counted_cw_tokens);
                let excess = uncomp_base.saturating_sub(60_000);
                if excess > 0 {
                    let w = ((excess as f64 * eff_cache_read_rate) / 1_000_000.0)
                        .min(turn_remaining_budget);
                    if w > 0.0 {
                        s_uncomp_usd += w;
                        s_uncomp_n += 1;
                    }
                }
            }
            last_ts = Some(ev.timestamp);
            prev_ctx = turn_ctx;
        }

        let wasted = s_ttl_usd + s_thrash_usd + s_uncomp_usd;
        ttl_expiry_waste_usd += s_ttl_usd;
        cache_thrash_waste_usd += s_thrash_usd;
        uncompacted_tail_waste_usd += s_uncomp_usd;
        ttl_expiry_events += s_ttl_n;
        thrash_events += s_thrash_n;
        uncompacted_turns += s_uncomp_n;

        if wasted >= 0.02 {
            let cache_hit_pct = s_cr
                .saturating_mul(100)
                .checked_div(s_prompt)
                .unwrap_or(0)
                .min(100) as u8;
            let recommendation = if s_ttl_usd >= s_thrash_usd && s_ttl_usd >= s_uncomp_usd {
                "长时间停顿导致 5 分钟缓存失效，续聊前建议先 /compact".into()
            } else if s_thrash_usd >= s_uncomp_usd {
                "上下文前缀频繁重写，检查动态 MCP 工具列表或系统提示抖动".into()
            } else {
                "超长上下文未及时压缩，建议在 100K Token 前执行 /compact".into()
            };
            rows.push(SessionWasteRow {
                session_id,
                source,
                project: last_proj,
                model: last_model,
                total_cost_usd: s_cost,
                wasted_usd: wasted,
                ttl_expiry_events: s_ttl_n,
                ttl_expiry_waste_usd: s_ttl_usd,
                thrash_events: s_thrash_n,
                thrash_waste_usd: s_thrash_usd,
                uncompacted_turns: s_uncomp_n,
                uncompacted_waste_usd: s_uncomp_usd,
                cache_hit_pct,
                recommendation,
            });
        }
    }

    rows.sort_by(|a, b| {
        b.wasted_usd
            .partial_cmp(&a.wasted_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    rows.truncate(12);

    let overall_cache_hit_pct = total_cache_read
        .saturating_mul(100)
        .checked_div(total_prompt_tokens)
        .unwrap_or(0)
        .min(100) as u8;

    CacheWasteReport {
        days_window: days,
        total_cost_usd,
        total_wasted_usd: ttl_expiry_waste_usd + cache_thrash_waste_usd + uncompacted_tail_waste_usd,
        ttl_expiry_waste_usd,
        cache_thrash_waste_usd,
        uncompacted_tail_waste_usd,
        ttl_expiry_events,
        thrash_events,
        uncompacted_turns,
        overall_cache_hit_pct,
        top_waste_sessions: rows,
    }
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
    let (events, files_scanned) = load_events_from_scan(&scan);
    aggregate_events(&events, files_scanned, days, &cfg)
}

#[derive(Default, Clone)]
pub struct CostScanPaths {
    pub home_dir: Option<PathBuf>,
    pub claude_dir: Option<PathBuf>,
    pub codex_dir: Option<PathBuf>,
    pub omp_dirs: Vec<PathBuf>,
    pub alma_dbs: Vec<PathBuf>,
    pub dsh_dir: Option<PathBuf>,
    pub cue_dir: Option<PathBuf>,
    pub zcode_dir: Option<PathBuf>,
    pub workbuddy_dir: Option<PathBuf>,
    pub openmausbot_dir: Option<PathBuf>,
    pub opencode_db: Option<PathBuf>,
    pub opencode_legacy_dir: Option<PathBuf>,
    pub gemini_dir: Option<PathBuf>,
    pub cursor_dbs: Vec<PathBuf>,
    pub cursor_log_dirs: Vec<PathBuf>,
    pub antigravity_db: Option<PathBuf>,
    pub antigravity_brain_dir: Option<PathBuf>,
    pub antigravity_app_dir: Option<PathBuf>,
    pub cline_task_dirs: Vec<PathBuf>,
    pub roo_task_dirs: Vec<PathBuf>,
    pub aider_history_files: Vec<PathBuf>,
    pub aider_log_dirs: Vec<PathBuf>,
    pub magpie_usage: Option<PathBuf>,
}

fn expand_tilde_path(raw: &str, home: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        home.to_path_buf()
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(trimmed)
    }
}

fn find_git_root_up(start: &Path, max_levels: usize) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    for _ in 0..=max_levels {
        if cur.join(".git").exists() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

impl CostScanPaths {
    pub fn from_home(home: &Path) -> Self {
        Self::from_home_with_config(home, &CageConfig::default(), &[])
    }

    pub fn from_home_with_config(home: &Path, cfg: &CageConfig, extra_roots: &[PathBuf]) -> Self {
        let canon_home = std::fs::canonicalize(home).ok();
        let alma_dbs: Vec<PathBuf> = [
            "Library/Application Support/alma/chat_threads.db",
            ".config/alma/chat_threads.db",
            ".local/share/alma/chat_threads.db",
        ]
        .into_iter()
        .filter_map(|rel| crate::system::resolve_confined_home_sqlite_db(home, Path::new(rel)))
        .collect();

        // Cursor state.vscdb (globalStorage + bounded workspaceStorage)
        let mut cursor_dbs: Vec<PathBuf> = Vec::new();
        let mut cursor_seen: HashSet<PathBuf> = HashSet::new();
        let mut push_confined_cursor_db = |db_canon: PathBuf| {
            if cursor_seen.insert(db_canon.clone()) {
                cursor_dbs.push(db_canon);
            }
        };
        for base_rel in [
            "Library/Application Support/Cursor/User",
            ".config/Cursor/User",
        ] {
            let global_rel = PathBuf::from(base_rel)
                .join("globalStorage")
                .join("state.vscdb");
            if let Some(canon_db) = crate::system::resolve_confined_home_sqlite_db(home, &global_rel)
            {
                push_confined_cursor_db(canon_db);
            }
            if let Some(ref ch) = canon_home {
                let ws_storage_raw = home.join(base_rel).join("workspaceStorage");
                if let Some(canon_ws) =
                    crate::system::confined_non_symlink_under(home, &ws_storage_raw, true)
                {
                    if let Ok(rd) = std::fs::read_dir(&canon_ws) {
                        for entry in rd.flatten().take(50) {
                            let candidate = entry.path().join("state.vscdb");
                            if let Some(canon_db) =
                                crate::system::confined_non_symlink_under(&canon_ws, &candidate, false)
                            {
                                if crate::system::sqlite_sidecars_safe(&canon_db, ch) {
                                    push_confined_cursor_db(canon_db);
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut cursor_log_dirs = Vec::new();
        if let Some(canon_cursor) =
            crate::system::confined_non_symlink_under(home, &home.join(".cursor"), true)
        {
            cursor_log_dirs.push(canon_cursor);
        }

        // Cline & Roo Code task directories across VS Code / IDE hosts
        let mut cline_task_dirs = Vec::new();
        let mut roo_task_dirs = Vec::new();
        let hosts = [
            "Code",
            "Code - Insiders",
            "Cursor",
            "Windsurf",
            "Antigravity",
            "VSCodium",
        ];
        for app_base in [
            home.join("Library").join("Application Support"),
            home.join(".config"),
        ] {
            for host in hosts {
                let gs = app_base.join(host).join("User").join("globalStorage");
                let cline_tasks = gs.join("saoudrizwan.claude-dev").join("tasks");
                if let Some(canon) =
                    crate::system::confined_non_symlink_under(home, &cline_tasks, true)
                {
                    cline_task_dirs.push(canon);
                }
                let roo_tasks = gs.join("rooveterinaryinc.roo-cline").join("tasks");
                if let Some(canon) =
                    crate::system::confined_non_symlink_under(home, &roo_tasks, true)
                {
                    roo_task_dirs.push(canon);
                }
            }
        }

        // Aider .aider.chat.history.md discovery (home, extra_roots + git parents, memory_watch_roots, trusted_dirs, dev roots)
        let mut aider_history_files = Vec::new();
        let mut aider_seen: HashSet<PathBuf> = HashSet::new();
        let mut push_aider_dir = |dir: PathBuf| {
            let candidate = dir.join(".aider.chat.history.md");
            if let Some(canon) =
                crate::system::confined_non_symlink_under(&dir, &candidate, false)
            {
                if aider_seen.insert(canon.clone()) {
                    aider_history_files.push(canon);
                }
            }
        };

        push_aider_dir(home.to_path_buf());

        for root in extra_roots {
            push_aider_dir(root.clone());
            if let Some(git_root) = find_git_root_up(root, 5) {
                push_aider_dir(git_root);
            }
        }

        for r in &cfg.memory_watch_roots {
            let pb = expand_tilde_path(r, home);
            push_aider_dir(pb.clone());
            if let Ok(rd) = std::fs::read_dir(&pb) {
                for entry in rd.flatten().take(40) {
                    if let Some(sub) =
                        crate::system::confined_non_symlink_under(&pb, &entry.path(), true)
                    {
                        push_aider_dir(sub);
                    }
                }
            }
        }

        for r in &cfg.trusted_dirs {
            let pb = expand_tilde_path(r, home);
            push_aider_dir(pb);
        }

        for parent_name in ["workPlace", "workSpace", "Projects", "Developer", "workspace", "code"] {
            let parent = home.join(parent_name);
            if let Some(canon_parent) =
                crate::system::confined_non_symlink_under(home, &parent, true)
            {
                if let Ok(rd) = std::fs::read_dir(&canon_parent) {
                    for entry in rd.flatten().take(40) {
                        let p = entry.path();
                        let fname = entry.file_name().to_string_lossy().into_owned();
                        if !fname.starts_with('.') {
                            if let Some(sub) =
                                crate::system::confined_non_symlink_under(&canon_parent, &p, true)
                            {
                                push_aider_dir(sub);
                            }
                        }
                    }
                }
            }
        }

        // Also discover ~/.aider* log dirs and ~/.aider*.history.md files
        let mut aider_log_dirs = Vec::new();
        if let Ok(rd) = std::fs::read_dir(home) {
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                if !fname.starts_with(".aider") || fname.starts_with(".aider.tags.cache") {
                    continue;
                }
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    if let Some(canon) = crate::system::confined_non_symlink_under(home, &p, true) {
                        aider_log_dirs.push(canon);
                    }
                } else if meta.is_file()
                    && (fname.ends_with(".history.md") || fname.ends_with(".jsonl"))
                {
                    if let Some(canon) = crate::system::confined_non_symlink_under(home, &p, false)
                    {
                        if aider_seen.insert(canon.clone()) {
                            aider_history_files.push(canon);
                        }
                    }
                }
            }
        }

        let ag_app_dir = [
            home.join("Library")
                .join("Application Support")
                .join("Antigravity"),
            home.join(".config").join("Antigravity"),
        ]
        .into_iter()
        .find_map(|p| crate::system::confined_non_symlink_under(home, &p, true));

        Self {
            home_dir: Some(home.to_path_buf()),
            claude_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".claude").join("projects"),
                true,
            ),
            codex_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".codex").join("sessions"),
                true,
            ),
            omp_dirs: [
                home.join(".omp").join("agent").join("sessions"),
                home.join(".pi").join("agent").join("sessions"),
            ]
            .into_iter()
            .filter_map(|p| crate::system::confined_non_symlink_under(home, &p, true))
            .collect(),
            alma_dbs,
            dsh_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".dsh").join("sessions"),
                true,
            ),
            cue_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".cue-dsh").join("sessions"),
                true,
            ),
            zcode_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".zcode").join("cli").join("rollout"),
                true,
            ),
            workbuddy_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".workbuddy-ai").join("projects"),
                true,
            ),
            openmausbot_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".openmausbot").join("usage"),
                true,
            ),
            opencode_db: crate::system::resolve_confined_home_sqlite_db(
                home,
                Path::new(".local/share/opencode/opencode.db"),
            ),
            opencode_legacy_dir: crate::system::confined_non_symlink_under(
                home,
                &home
                    .join(".local")
                    .join("share")
                    .join("opencode")
                    .join("storage")
                    .join("message"),
                true,
            ),
            gemini_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".gemini").join("tmp"),
                true,
            ),
            cursor_dbs,
            cursor_log_dirs,
            antigravity_db: crate::system::resolve_confined_home_sqlite_db(
                home,
                Path::new(".gemini/antigravity/conversation_summaries.db"),
            ),
            antigravity_brain_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".gemini").join("antigravity").join("brain"),
                true,
            ),
            antigravity_app_dir: ag_app_dir,
            cline_task_dirs,
            roo_task_dirs,
            aider_history_files,
            aider_log_dirs,
            magpie_usage: crate::system::confined_non_symlink_under(
                home,
                &home.join(".config").join("magpie").join("usage.jsonl"),
                false,
            ),
        }
    }
}

fn maybe_cached_parse_batch(
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
    paths: &[PathBuf],
    parser: fn(&Path, &mut Vec<UsageEvent>),
) -> Vec<UsageEvent> {
    if paths.is_empty() {
        return Vec::new();
    }
    if paths.len() <= 4 {
        let mut out = Vec::new();
        for p in paths {
            out.extend(maybe_cached_parse_file(cache, use_cache, p, None, parser));
        }
        return out;
    }

    let mut slots: Vec<Option<Vec<UsageEvent>>> = vec![None; paths.len()];
    let mut misses: Vec<(usize, &PathBuf, Option<SystemTime>, u64)> = Vec::new();

    if use_cache {
        let metas: Vec<(Option<SystemTime>, u64)> = paths
            .iter()
            .map(|p| {
                let meta = std::fs::metadata(p).ok();
                (
                    meta.as_ref().and_then(|m| m.modified().ok()),
                    meta.as_ref().map(|m| m.len()).unwrap_or(0),
                )
            })
            .collect();
        if let Ok(guard) = cache.lock() {
            for (idx, p) in paths.iter().enumerate() {
                let (mtime, len) = metas[idx];
                if let Some(entry) = guard.get(p) {
                    if entry.len == len
                        && entry.mtime == mtime
                        && entry.extra_len == 0
                        && entry.extra_mtime.is_none()
                    {
                        slots[idx] = Some(entry.events.clone());
                        continue;
                    }
                }
                misses.push((idx, p, mtime, len));
            }
        } else {
            for (idx, p) in paths.iter().enumerate() {
                let (mtime, len) = metas[idx];
                misses.push((idx, p, mtime, len));
            }
        }
    } else {
        for (idx, p) in paths.iter().enumerate() {
            misses.push((idx, p, None, 0));
        }
    }

    if !misses.is_empty() {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4)
            .min(misses.len());
        let chunk_size = misses.len().div_ceil(workers).max(1);
        let parsed_batches: Vec<Vec<(usize, Vec<UsageEvent>)>> = std::thread::scope(|s| {
            let handles: Vec<_> = misses
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        let mut part = Vec::with_capacity(chunk.len());
                        for &(idx, p, _, _) in chunk {
                            let mut evs = Vec::new();
                            parser(p, &mut evs);
                            part.push((idx, evs));
                        }
                        part
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });

        let mut parsed_by_slot: Vec<(usize, Vec<UsageEvent>)> =
            Vec::with_capacity(misses.len());
        for batch in parsed_batches {
            parsed_by_slot.extend(batch);
        }

        if use_cache {
            if let Ok(mut guard) = cache.lock() {
                const MAX_JSONL_CACHE_ENTRIES: usize = 2048;
                let miss_meta: HashMap<usize, (&PathBuf, Option<SystemTime>, u64)> = misses
                    .iter()
                    .map(|&(idx, p, mtime, len)| (idx, (p, mtime, len)))
                    .collect();
                for (idx, evs) in &parsed_by_slot {
                    if let Some(&(p, mtime, len)) = miss_meta.get(idx) {
                        if guard.len() >= MAX_JSONL_CACHE_ENTRIES && !guard.contains_key(p) {
                            if let Some(evict_key) = guard
                                .iter()
                                .min_by_key(|(_, v)| v.mtime)
                                .map(|(k, _)| k.clone())
                            {
                                guard.remove(&evict_key);
                            }
                        }
                        guard.insert(
                            p.clone(),
                            CachedJsonlFile {
                                mtime,
                                len,
                                extra_mtime: None,
                                extra_len: 0,
                                events: evs.clone(),
                            },
                        );
                    }
                }
            }
        }

        for (idx, evs) in parsed_by_slot {
            slots[idx] = Some(evs);
        }
    }

    let mut out = Vec::new();
    for evs in slots.into_iter().flatten() {
        out.extend(evs);
    }
    out
}

fn maybe_cached_parse_file<F>(
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
    p: &Path,
    extra_sidecar: Option<&Path>,
    parser: F,
) -> Vec<UsageEvent>
where
    F: FnOnce(&Path, &mut Vec<UsageEvent>),
{
    if !use_cache {
        let mut parsed = Vec::new();
        parser(p, &mut parsed);
        return parsed;
    }

    let meta = std::fs::metadata(p).ok();
    let mtime = meta.as_ref().and_then(|m| m.modified().ok());
    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let extra_meta = extra_sidecar.and_then(|ep| std::fs::metadata(ep).ok());
    let extra_mtime = extra_meta.as_ref().and_then(|m| m.modified().ok());
    let extra_len = extra_meta.as_ref().map(|m| m.len()).unwrap_or(0);

    if let Ok(guard) = cache.lock() {
        if let Some(entry) = guard.get(p) {
            if entry.len == len
                && entry.mtime == mtime
                && entry.extra_len == extra_len
                && entry.extra_mtime == extra_mtime
            {
                return entry.events.clone();
            }
        }
    }

    let mut parsed = Vec::new();
    parser(p, &mut parsed);
    if let Ok(mut guard) = cache.lock() {
        const MAX_JSONL_CACHE_ENTRIES: usize = 2048;
        if guard.len() >= MAX_JSONL_CACHE_ENTRIES && !guard.contains_key(p) {
            if let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.mtime)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&evict_key);
            }
        }
        guard.insert(
            p.to_path_buf(),
            CachedJsonlFile {
                mtime,
                len,
                extra_mtime,
                extra_len,
                events: parsed.clone(),
            },
        );
    }
    parsed
}

fn confined_cost_sqlite_db(scan: &CostScanPaths, db_path: &Path) -> Option<PathBuf> {
    if let Some(home) = scan.home_dir.as_deref() {
        let canon_home = std::fs::canonicalize(home).ok()?;
        let canon_db = crate::system::confined_non_symlink_under(home, db_path, false)
            .or_else(|| crate::system::confined_non_symlink_under(&canon_home, db_path, false))?;
        if !crate::system::sqlite_sidecars_safe(&canon_db, &canon_home) {
            return None;
        }
        Some(canon_db)
    } else {
        let meta = std::fs::symlink_metadata(db_path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        let canon_db = std::fs::canonicalize(db_path).ok()?;
        let parent = canon_db.parent()?;
        if !crate::system::sqlite_sidecars_safe(&canon_db, parent) {
            return None;
        }
        Some(canon_db)
    }
}

fn confined_cost_dir(scan: &CostScanPaths, dir: &Path) -> Option<PathBuf> {
    if let Some(home) = scan.home_dir.as_deref() {
        let canon_home = std::fs::canonicalize(home).ok()?;
        crate::system::confined_non_symlink_under(home, dir, true)
            .or_else(|| crate::system::confined_non_symlink_under(&canon_home, dir, true))
    } else {
        let meta = std::fs::symlink_metadata(dir).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
        std::fs::canonicalize(dir).ok().filter(|c| c.is_dir())
    }
}

fn confined_cost_file(scan: &CostScanPaths, file_path: &Path) -> Option<PathBuf> {
    if let Some(home) = scan.home_dir.as_deref() {
        let canon_home = std::fs::canonicalize(home).ok()?;
        crate::system::confined_non_symlink_under(home, file_path, false)
            .or_else(|| crate::system::confined_non_symlink_under(&canon_home, file_path, false))
    } else {
        let meta = std::fs::symlink_metadata(file_path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        std::fs::canonicalize(file_path).ok().filter(|c| c.is_file())
    }
}

fn load_events_from_scan(scan: &CostScanPaths) -> (Vec<UsageEvent>, usize) {
    load_events_from_scan_with_cache(scan, true)
}

pub(crate) fn load_events_from_scan_with_cache(
    scan: &CostScanPaths,
    use_cache: bool,
) -> (Vec<UsageEvent>, usize) {
    let mut events = Vec::new();
    let mut files_scanned = 0usize;
    let cache = JSONL_EVENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    // 1. Claude Code (~/.claude/projects/**/*.jsonl)
    if let Some(dir) = scan.claude_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            let mut claude_paths = Vec::new();
            for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink()
                    && entry.file_type().is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        claude_paths.push(canon_p);
                    }
                }
            }
            files_scanned += claude_paths.len();
            events.extend(maybe_cached_parse_batch(cache, use_cache, &claude_paths, parse_claude_jsonl));
        }
    }

    // 2. Codex CLI (~/.codex/sessions/**/*.jsonl)
    if let Some(dir) = scan.codex_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            let mut codex_paths = Vec::new();
            for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink()
                    && entry.file_type().is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        codex_paths.push(canon_p);
                    }
                }
            }
            files_scanned += codex_paths.len();
            events.extend(maybe_cached_parse_batch(cache, use_cache, &codex_paths, parse_codex_jsonl));
        }
    }

    // 3. Pi / Oh-My-Pi (~/.omp/agent/sessions/**/*.jsonl, ~/.pi/agent/sessions/**/*.jsonl)
    for dir in &scan.omp_dirs {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            let mut omp_paths = Vec::new();
            for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink()
                    && entry.file_type().is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        omp_paths.push(canon_p);
                    }
                }
            }
            files_scanned += omp_paths.len();
            events.extend(maybe_cached_parse_batch(cache, use_cache, &omp_paths, parse_omp_jsonl));
        }
    }

    // 4. Alma (SQLite chat_threads.db: usage_records + aux_usage_records)
    for db_path in &scan.alma_dbs {
        if let Some(canon_db) = confined_cost_sqlite_db(scan, db_path) {
            files_scanned += 1;
            let wal = PathBuf::from(format!("{}-wal", canon_db.display()));
            events.extend(maybe_cached_parse_file(cache, use_cache, &canon_db, Some(&wal), parse_alma_sqlite));
        }
    }

    // 5. DeepSeek Harness (~/.dsh/sessions/**/session*.jsonl[.zstd])
    if let Some(dir) = scan.dsh_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink() && entry.file_type().is_file() && is_dsh_session_file(p) {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        files_scanned += 1;
                        events.extend(maybe_cached_parse_file(cache, use_cache, &canon_p, None, |path, out| {
                            parse_dsh_session(path, "DeepSeek Harness", out);
                        }));
                    }
                }
            }
        }
    }

    // 6. Cue (~/.cue-dsh/sessions/**/session*.jsonl[.zstd])
    if let Some(dir) = scan.cue_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink() && entry.file_type().is_file() && is_dsh_session_file(p) {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        files_scanned += 1;
                        events.extend(maybe_cached_parse_file(cache, use_cache, &canon_p, None, |path, out| {
                            parse_dsh_session(path, "Cue", out);
                        }));
                    }
                }
            }
        }
    }

    // 7. ZCode (~/.zcode/cli/rollout/*.jsonl)
    if let Some(dir) = scan.zcode_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            for entry in WalkDir::new(&canon_dir).follow_links(false).max_depth(2).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink()
                    && entry.file_type().is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        files_scanned += 1;
                        events.extend(maybe_cached_parse_file(cache, use_cache, &canon_p, None, parse_zcode_jsonl));
                    }
                }
            }
        }
    }

    // 8. WorkBuddy AI (~/.workbuddy-ai/projects/**/*.jsonl)
    if let Some(dir) = scan.workbuddy_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink()
                    && entry.file_type().is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        files_scanned += 1;
                        events.extend(maybe_cached_parse_file(cache, use_cache, &canon_p, None, parse_workbuddy_jsonl));
                    }
                }
            }
        }
    }

    // 9. OpenMausBot (~/.openmausbot/usage/*.jsonl — top-level turn summaries only, skip spans/)
    if let Some(dir) = scan.openmausbot_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            if let Ok(rd) = std::fs::read_dir(&canon_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                        if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, &p, false) {
                            files_scanned += 1;
                            events.extend(maybe_cached_parse_file(cache, use_cache, &canon_p, None, parse_openmausbot_jsonl));
                        }
                    }
                }
            }
        }
    }

    // 10. OpenCode (SQLite opencode.db v2 + legacy storage/message/*.json v1)
    if let Some(db_path) = scan.opencode_db.as_deref() {
        if let Some(canon_db) = confined_cost_sqlite_db(scan, db_path) {
            files_scanned += 1;
            let wal = PathBuf::from(format!("{}-wal", canon_db.display()));
            events.extend(maybe_cached_parse_file(cache, use_cache, &canon_db, Some(&wal), parse_opencode_sqlite));
        }
    }
    if let Some(dir) = scan.opencode_legacy_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink()
                    && entry.file_type().is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("json")
                {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        files_scanned += 1;
                        events.extend(maybe_cached_parse_file(cache, use_cache, &canon_p, None, parse_opencode_legacy_json));
                    }
                }
            }
        }
    }

    // 11. Gemini CLI (~/.gemini/tmp/**/chats/session-*.json)
    if let Some(dir) = scan.gemini_dir.as_deref() {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            let mut gemini_paths = Vec::new();
            for entry in WalkDir::new(&canon_dir).follow_links(false).max_depth(4).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                let is_chat_json = !entry.file_type().is_symlink()
                    && entry.file_type().is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("json")
                    && p.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()) == Some("chats");
                if is_chat_json {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        gemini_paths.push(canon_p);
                    }
                }
            }
            files_scanned += gemini_paths.len();
            events.extend(maybe_cached_parse_batch(cache, use_cache, &gemini_paths, parse_gemini_cli_json));
        }
    }

    // 12. Cursor (state.vscdb SQLite + usage JSONL if present)
    let mut seen_cursor_bubbles: HashSet<String> = HashSet::new();
    for db_path in &scan.cursor_dbs {
        if let Some(canon_db) = confined_cost_sqlite_db(scan, db_path) {
            files_scanned += 1;
            let wal = PathBuf::from(format!("{}-wal", canon_db.display()));
            let parsed =
                maybe_cached_parse_file(cache, use_cache, &canon_db, Some(&wal), parse_cursor_sqlite);
            for ev in parsed {
                if let Some(bid) = ev.dedup_id.as_ref() {
                    if !seen_cursor_bubbles.insert(bid.clone()) {
                        continue;
                    }
                }
                events.push(ev);
            }
        }
    }
    for dir in &scan.cursor_log_dirs {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            for entry in WalkDir::new(&canon_dir).follow_links(false).max_depth(3).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink()
                    && entry.file_type().is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .map(|n| n.contains("usage") || n.contains("token"))
                        .unwrap_or(false)
                {
                    if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                        files_scanned += 1;
                        events.extend(maybe_cached_parse_file(cache, use_cache, &canon_p, None, parse_cursor_jsonl));
                    }
                }
            }
        }
    }

    // 13. Antigravity (~/.gemini/antigravity/brain/*/usage.json + metadata from conversation_summaries.db)
    parse_antigravity(scan, &mut events, &mut files_scanned, cache, use_cache);

    // 14. Cline (globalStorage/saoudrizwan.claude-dev/tasks/*)
    for tasks_dir in &scan.cline_task_dirs {
        if let Some(canon_tasks_dir) = confined_cost_dir(scan, tasks_dir) {
            parse_cline_like_tasks_dir(&canon_tasks_dir, "Cline", &mut events, &mut files_scanned, cache, use_cache);
        }
    }

    // 15. Roo Code (globalStorage/rooveterinaryinc.roo-cline/tasks/*)
    for tasks_dir in &scan.roo_task_dirs {
        if let Some(canon_tasks_dir) = confined_cost_dir(scan, tasks_dir) {
            parse_cline_like_tasks_dir(&canon_tasks_dir, "Roo Code", &mut events, &mut files_scanned, cache, use_cache);
        }
    }

    // 16. Aider (.aider.chat.history.md + ~/.aider* logs)
    let home_ref = scan.home_dir.as_deref();
    for hist_path in &scan.aider_history_files {
        if std::fs::symlink_metadata(hist_path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
            files_scanned += 1;
            if hist_path.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                events.extend(maybe_cached_parse_file(cache, use_cache, hist_path, None, parse_aider_jsonl));
            } else {
                events.extend(maybe_cached_parse_file(
                    cache,
                    use_cache,
                    hist_path,
                    None,
                    |p, out| parse_aider_history_md(p, home_ref, out),
                ));
            }
        }
    }
    for dir in &scan.aider_log_dirs {
        if let Some(canon_dir) = confined_cost_dir(scan, dir) {
            for entry in WalkDir::new(&canon_dir).follow_links(false).max_depth(3).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !entry.file_type().is_symlink() && entry.file_type().is_file() {
                    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if fname.contains(".aider.tags.cache") {
                        continue;
                    }
                    if fname.ends_with(".jsonl") {
                        if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                            files_scanned += 1;
                            events.extend(maybe_cached_parse_file(cache, use_cache, &canon_p, None, parse_aider_jsonl));
                        }
                    } else if fname.ends_with(".history.md") {
                        if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                            files_scanned += 1;
                            events.extend(maybe_cached_parse_file(
                                cache,
                                use_cache,
                                &canon_p,
                                None,
                                |path, out| parse_aider_history_md(path, home_ref, out),
                            ));
                        }
                    }
                }
            }
        }
    }

    // 17. Magpie router fallback (~/.config/magpie/usage.jsonl)
    // Only include agents NOT already covered by native parsers above so we NEVER double-count!
    if let Some(mp_path) = scan.magpie_usage.as_deref() {
        if let Some(canon_mp) = confined_cost_file(scan, mp_path) {
            let native_sources: HashSet<String> = events.iter().map(|e| e.source.clone()).collect();
            files_scanned += 1;
            let parsed = maybe_cached_parse_file(cache, use_cache, &canon_mp, None, parse_magpie_usage_jsonl);
            events.extend(
                parsed
                    .into_iter()
                    .filter(|e| !native_sources.contains(&e.source)),
            );
        }
    }

    events.sort_by_key(|e| e.timestamp);
    (events, files_scanned)
}

pub(crate) fn event_cost_usd_with_config(
    ev: &UsageEvent,
    cfg: &CageConfig,
) -> (f64, f64, f64, ModelRates) {
    let rates = lookup_model_rates_with_config(&ev.model, cfg);
    let effective_cache_read_rate = if cfg.disable_cache_discount {
        rates.input
    } else {
        rates.cache_read
    };
    let cost_usd = (ev.input_tokens as f64 * rates.input
        + ev.cache_write_tokens as f64 * rates.cache_write
        + ev.cache_read_tokens as f64 * effective_cache_read_rate
        + ev.output_tokens as f64 * rates.output)
        / 1_000_000.0;
    let cache_savings_usd = if cfg.disable_cache_discount {
        0.0
    } else {
        (ev.cache_read_tokens as f64 * (rates.input - rates.cache_read).max(0.0)) / 1_000_000.0
    };
    let no_cache_penalty_usd = if cfg.disable_cache_discount {
        (ev.cache_read_tokens as f64 * (rates.input - rates.cache_read).max(0.0)) / 1_000_000.0
    } else {
        0.0
    };
    (cost_usd, cache_savings_usd, no_cache_penalty_usd, rates)
}

fn aggregate_events(
    events: &[UsageEvent],
    files_scanned: usize,
    days: Option<u32>,
    cfg: &CageConfig,
) -> CostReport {
    let cutoff: Option<NaiveDate> = days.map(|d| {
        let now = Local::now().date_naive();
        now - Duration::days(d.saturating_sub(1) as i64)
    });

    let mut total = TokenBucket::default();
    let mut by_source_map: HashMap<String, (HashSet<String>, TokenBucket)> = HashMap::new();
    let mut by_model_map: HashMap<(String, String), (bool, TokenBucket)> = HashMap::new();
    let mut by_project_map: HashMap<String, TokenBucket> = HashMap::new();
    let mut by_day_map: BTreeMap<String, TokenBucket> = BTreeMap::new();
    let mut sessions_map: HashMap<String, SessionAcc> = HashMap::new();
    let mut has_estimated = false;

    for ev in events {
        if let Some(min_date) = cutoff {
            if ev.date < min_date {
                continue;
            }
        }

        let (cost_usd, cache_savings_usd, no_cache_penalty_usd, rates) =
            event_cost_usd_with_config(ev, cfg);
        if rates.estimated {
            has_estimated = true;
        }

        let bucket = TokenBucket {
            input_tokens: ev.input_tokens,
            cache_write_tokens: ev.cache_write_tokens,
            cache_read_tokens: ev.cache_read_tokens,
            output_tokens: ev.output_tokens,
            cost_usd,
            cache_savings_usd,
            no_cache_penalty_usd,
            turns: 1,
        };

        total.add(&bucket);

        let s_entry = by_source_map
            .entry(ev.source.clone())
            .or_insert_with(|| (HashSet::new(), TokenBucket::default()));
        s_entry.0.insert(ev.session_id.clone());
        s_entry.1.add(&bucket);

        let m_entry = by_model_map
            .entry((ev.source.clone(), ev.model.clone()))
            .or_insert_with(|| (rates.estimated, TokenBucket::default()));
        m_entry.1.add(&bucket);

        by_project_map
            .entry(ev.project.clone())
            .or_default()
            .add(&bucket);

        by_day_map
            .entry(ev.date.format("%Y-%m-%d").to_string())
            .or_default()
            .add(&bucket);

        let turn_ctx = ev.input_tokens + ev.cache_write_tokens + ev.cache_read_tokens;
        let session_key = format!("{}::{}", ev.source, ev.session_id);
        let acc = sessions_map
            .entry(session_key)
            .or_insert_with(|| SessionAcc {
                session_id: ev.session_id.clone(),
                source: ev.source.clone(),
                project: ev.project.clone(),
                model: ev.model.clone(),
                last_active: ev.timestamp,
                turns: 0,
                input_tokens: 0,
                cache_write_tokens: 0,
                cache_read_tokens: 0,
                output_tokens: 0,
                latest_context_tokens: 0,
                cost_usd: 0.0,
                latest_cache_read_rate: rates.cache_read,
            });
        acc.turns += 1;
        acc.input_tokens += ev.input_tokens;
        acc.cache_write_tokens += ev.cache_write_tokens;
        acc.cache_read_tokens += ev.cache_read_tokens;
        acc.output_tokens += ev.output_tokens;
        acc.cost_usd += cost_usd;
        if ev.timestamp >= acc.last_active {
            acc.last_active = ev.timestamp;
            acc.model = ev.model.clone();
            acc.latest_context_tokens = turn_ctx;
            acc.latest_cache_read_rate = if cfg.disable_cache_discount {
                rates.input
            } else {
                rates.cache_read
            };
        }
    }

    let mut by_source: Vec<SourceCostRow> = by_source_map
        .into_iter()
        .map(|(source, (sessions, usage))| SourceCostRow {
            source,
            sessions: sessions.len(),
            usage,
        })
        .collect();
    by_source.sort_by(|a, b| {
        b.usage
            .cost_usd
            .partial_cmp(&a.usage.cost_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut by_model: Vec<ModelCostRow> = by_model_map
        .into_iter()
        .map(|((source, model), (estimated_pricing, usage))| ModelCostRow {
            source,
            model,
            estimated_pricing,
            usage,
        })
        .collect();
    by_model.sort_by(|a, b| {
        b.usage
            .cost_usd
            .partial_cmp(&a.usage.cost_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut by_project: Vec<ProjectCostRow> = by_project_map
        .into_iter()
        .map(|(project, usage)| ProjectCostRow { project, usage })
        .collect();
    by_project.sort_by(|a, b| {
        b.usage
            .cost_usd
            .partial_cmp(&a.usage.cost_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let by_day: Vec<DailyCostRow> = by_day_map
        .into_iter()
        .map(|(date, usage)| DailyCostRow { date, usage })
        .collect();

    let mut top_sessions: Vec<SessionCostRow> = sessions_map
        .into_values()
        .map(|s| s.finalize(cfg))
        .collect();
    top_sessions.sort_by(|a, b| {
        b.cost_usd
            .partial_cmp(&a.cost_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut notes = Vec::new();
    if files_scanned == 0 {
        notes.push("未检测到本地 AI Agent 会话日志。".to_string());
    }
    if has_estimated {
        notes.push("带 * 标记的模型按基准估算单价计算。".to_string());
    }

    CostReport {
        days_window: days,
        files_scanned,
        total,
        by_source,
        by_model,
        by_project,
        by_day,
        top_sessions,
        notes,
    }
}

struct SessionAcc {
    session_id: String,
    source: String,
    project: String,
    model: String,
    last_active: DateTime<Utc>,
    turns: u64,
    input_tokens: u64,
    cache_write_tokens: u64,
    cache_read_tokens: u64,
    output_tokens: u64,
    latest_context_tokens: u64,
    cost_usd: f64,
    latest_cache_read_rate: f64,
}

impl SessionAcc {
    fn finalize(self, cfg: &CageConfig) -> SessionCostRow {
        let denom = self.input_tokens + self.cache_write_tokens + self.cache_read_tokens;
        let cache_hit_pct = if denom > 0 {
            ((self.cache_read_tokens as f64 / denom as f64) * 100.0).round() as u8
        } else {
            0
        };
        let is_opus = self.model.to_ascii_lowercase().contains("opus");
        let thrash = self.turns >= 10
            && (self.cache_write_tokens as f64 / (self.cache_read_tokens as f64 + 1.0)) > 0.35;
        let warn_usd = if cfg.session_cost_warn_usd > 0.0 {
            cfg.session_cost_warn_usd
        } else if is_opus {
            4.0
        } else {
            2.0
        };
        let crit_usd = (warn_usd * 2.0).max(if is_opus { 10.0 } else { 5.0 });

        let (bloat_level, diagnosis_code) = if self.cache_read_tokens >= 25_000_000
            || self.latest_context_tokens >= 160_000
            || self.cost_usd >= crit_usd
        {
            if thrash && self.latest_context_tokens < 160_000 {
                ("critical", "cache_thrash")
            } else {
                ("critical", "context_bloat")
            }
        } else if thrash {
            ("warn", "cache_thrash")
        } else if self.cache_read_tokens >= 10_000_000
            || self.latest_context_tokens >= 100_000
            || self.cost_usd >= warn_usd
        {
            ("warn", "high_context")
        } else {
            ("ok", "healthy")
        };

        let per_turn_extra_usd =
            (self.latest_context_tokens as f64 * self.latest_cache_read_rate) / 1_000_000.0;

        SessionCostRow {
            session_id: self.session_id,
            source: self.source,
            project: self.project,
            model: self.model,
            last_active: self.last_active,
            turns: self.turns,
            input_tokens: self.input_tokens,
            cache_write_tokens: self.cache_write_tokens,
            cache_read_tokens: self.cache_read_tokens,
            output_tokens: self.output_tokens,
            latest_context_tokens: self.latest_context_tokens,
            cost_usd: self.cost_usd,
            cache_hit_pct,
            bloat_level: bloat_level.into(),
            diagnosis_code: diagnosis_code.into(),
            per_turn_extra_usd,
        }
    }
}

pub(crate) fn floor_to_utc_hour(ts_ms: i64) -> i64 {
    ts_ms - ts_ms.rem_euclid(3_600_000)
}

/// Aligns with `ccusage` 5-hour session block algorithm (`floor_to_utc_hour` + 5h cap).
pub(crate) fn compute_active_5h_block(
    events: &[UsageEvent],
    now: DateTime<Utc>,
    cfg: &CageConfig,
) -> ActiveBlock5h {
    let limit = cfg.block_limit_usd.max(1.0);
    let now_ms = now.timestamp_millis();

    // Build session blocks chronologically
    let mut cur_start_ms: Option<i64> = None;
    let mut cur_actual_start_ms: i64 = 0;
    let mut cur_last_ms: i64 = 0;
    let mut cur_events: Vec<&UsageEvent> = Vec::new();

    for ev in events {
        let ts_ms = ev.timestamp.timestamp_millis();
        match cur_start_ms {
            None => {
                cur_start_ms = Some(floor_to_utc_hour(ts_ms));
                cur_actual_start_ms = ts_ms;
                cur_last_ms = ts_ms;
                cur_events.push(ev);
            }
            Some(start_ms) => {
                let end_ms = start_ms + BLOCK_DURATION_MS;
                if ts_ms >= end_ms || (ts_ms - cur_last_ms) >= BLOCK_DURATION_MS {
                    cur_start_ms = Some(floor_to_utc_hour(ts_ms));
                    cur_actual_start_ms = ts_ms;
                    cur_last_ms = ts_ms;
                    cur_events.clear();
                    cur_events.push(ev);
                } else {
                    cur_last_ms = ts_ms;
                    cur_events.push(ev);
                }
            }
        }
    }

    let Some(start_ms) = cur_start_ms else {
        return ActiveBlock5h {
            active: false,
            block_start: None,
            block_end: None,
            reset_in_minutes: 0,
            cost_usd: 0.0,
            usd_per_hour: 0.0,
            projected_usd: 0.0,
            tokens: 0,
            turns: 0,
            limit_usd: limit,
            status: "ok".into(),
            sparkline: vec![0.0; 10],
        };
    };

    let end_ms = start_ms + BLOCK_DURATION_MS;
    let active = now_ms < end_ms && (now_ms - cur_last_ms) < BLOCK_DURATION_MS;

    let mut cost_usd = 0.0f64;
    let mut tokens = 0u64;
    let turns = cur_events.len() as u64;
    let mut sparkline = vec![0.0f64; 10]; // 10 buckets of 30 minutes across the 5h block

    for ev in &cur_events {
        let (c, _, _, _) = event_cost_usd_with_config(ev, cfg);
        cost_usd += c;
        tokens += ev.input_tokens + ev.cache_write_tokens + ev.cache_read_tokens + ev.output_tokens;
        let offset_ms = (ev.timestamp.timestamp_millis() - start_ms).max(0);
        let idx = ((offset_ms / (30 * 60 * 1000)) as usize).min(9);
        sparkline[idx] += c;
    }

    let elapsed_min = (((now_ms.min(end_ms) - cur_actual_start_ms) / 60_000).max(1)) as f64;
    let usd_per_hour = if active {
        cost_usd / (elapsed_min / 60.0)
    } else {
        0.0
    };
    let remaining_min = if active {
        ((end_ms - now_ms) / 60_000).max(0)
    } else {
        0
    };
    let projected_usd = if active {
        cost_usd + (usd_per_hour / 60.0) * (remaining_min as f64)
    } else {
        cost_usd
    };

    let ratio = cost_usd / limit;
    let status = if ratio >= 0.90 || (active && projected_usd >= limit) {
        "exceeds"
    } else if ratio >= 0.70 {
        "warning"
    } else {
        "ok"
    };

    ActiveBlock5h {
        active,
        block_start: Utc.timestamp_millis_opt(start_ms).single(),
        block_end: Utc.timestamp_millis_opt(end_ms).single(),
        reset_in_minutes: remaining_min,
        cost_usd,
        usd_per_hour,
        projected_usd,
        tokens,
        turns,
        limit_usd: limit,
        status: status.into(),
        sparkline,
    }
}

#[derive(Deserialize)]
struct ClaudeUsageFields {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    cache_creation_input_tokens: u64,
    #[serde(default)]
    cache_read_input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
}

#[derive(Deserialize)]
struct ClaudeMessageFields<'a> {
    #[serde(default, borrow)]
    id: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    model: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    usage: Option<ClaudeUsageFields>,
}

#[derive(Deserialize)]
struct ClaudeJsonlLine<'a> {
    #[serde(default, borrow)]
    cwd: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    timestamp: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow, rename = "sessionId")]
    session_id: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    message: Option<ClaudeMessageFields<'a>>,
}

#[derive(Deserialize)]
struct ClaudeCwdOnlyLine<'a> {
    #[serde(default, borrow)]
    cwd: Option<std::borrow::Cow<'a, str>>,
}

fn parse_claude_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let fallback_project = project_name_from_claude_path(path);
    let file_session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "claude-session".into());
    let mut session_cwd: Option<String> = None;
    let mut cached_mtime: Option<DateTime<Utc>> = None;

    let mut dedup: HashMap<String, UsageEvent> = HashMap::new();
    let mut line = String::new();
    let mut line_idx = 0usize;

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let cur_idx = line_idx;
        line_idx += 1;

        let has_usage = line.contains("\"usage\"");
        if !has_usage {
            if session_cwd.is_none() && line.contains("\"cwd\"") {
                if let Ok(c) = serde_json::from_str::<ClaudeCwdOnlyLine>(&line) {
                    if let Some(cwd) = c.cwd.as_deref() {
                        if !cwd.is_empty() {
                            session_cwd = Some(short_project_name(cwd));
                        }
                    }
                }
            }
            continue;
        }

        let obj: ClaudeJsonlLine = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };

        if let Some(cwd) = obj.cwd.as_deref() {
            if !cwd.is_empty() {
                session_cwd = Some(short_project_name(cwd));
            }
        }

        let Some(msg) = obj.message else {
            continue;
        };
        let Some(usage) = msg.usage else {
            continue;
        };

        let model = msg.model.as_deref().unwrap_or("unknown");
        if model == "<synthetic>" || model.is_empty() {
            continue;
        }

        let input_tokens = usage.input_tokens;
        let cache_write_tokens = usage.cache_creation_input_tokens;
        let cache_read_tokens = usage.cache_read_input_tokens;
        let output_tokens = usage.output_tokens;

        if input_tokens + cache_write_tokens + cache_read_tokens + output_tokens == 0 {
            continue;
        }

        let timestamp = parse_timestamp_utc(obj.timestamp.as_deref())
            .unwrap_or_else(|| *cached_mtime.get_or_insert_with(|| file_mtime_utc(path)));
        let date = timestamp.with_timezone(&Local).date_naive();

        let key = msg
            .id
            .map(|s| s.into_owned())
            .unwrap_or_else(|| format!("line-{cur_idx}"));

        let session_id = obj
            .session_id
            .map(|s| s.into_owned())
            .unwrap_or_else(|| file_session_id.clone());

        let project = session_cwd
            .clone()
            .unwrap_or_else(|| fallback_project.clone());

        let candidate = UsageEvent {
            session_id,
            source: "Claude Code".to_string(),
            model: normalize_model_name(model),
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
            dedup_id: None,
        };

        dedup
            .entry(key)
            .and_modify(|existing| {
                let old_sum = existing.input_tokens
                    + existing.cache_write_tokens
                    + existing.cache_read_tokens
                    + existing.output_tokens;
                let new_sum = candidate.input_tokens
                    + candidate.cache_write_tokens
                    + candidate.cache_read_tokens
                    + candidate.output_tokens;
                if new_sum >= old_sum {
                    *existing = candidate.clone();
                }
            })
            .or_insert(candidate);
    }

    out.extend(dedup.into_values());
}

#[derive(Deserialize)]
struct CodexTotalUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    cached_input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
}

#[derive(Deserialize)]
struct CodexTokenInfo {
    #[serde(default)]
    total_token_usage: Option<CodexTotalUsage>,
}

#[derive(Deserialize)]
struct CodexPayload<'a> {
    #[serde(default, borrow, rename = "type")]
    kind: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    model: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    cwd: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    info: Option<CodexTokenInfo>,
}

#[derive(Deserialize)]
struct CodexJsonlLine<'a> {
    #[serde(default, borrow, rename = "type")]
    kind: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    timestamp: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    payload: Option<CodexPayload<'a>>,
}

fn parse_codex_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "codex-session".into());
    let mut cur_model = "codex-unknown".to_string();
    let mut cur_project = "codex".to_string();
    let mut cached_mtime: Option<DateTime<Utc>> = None;

    let mut prev_total_in = 0u64;
    let mut prev_total_cached = 0u64;
    let mut prev_total_out = 0u64;
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        if !line.contains("token_count")
            && !line.contains("turn_context")
            && !line.contains("session_meta")
        {
            continue;
        }
        let obj: CodexJsonlLine = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let typ = obj.kind.as_deref().unwrap_or("");
        let Some(payload) = obj.payload else {
            continue;
        };

        if typ == "session_meta" || typ == "turn_context" {
            if let Some(m) = payload.model.as_deref() {
                if !m.is_empty() {
                    cur_model = m.to_string();
                }
            }
            if let Some(cwd) = payload.cwd.as_deref() {
                if !cwd.is_empty() {
                    cur_project = short_project_name(cwd);
                }
            }
            continue;
        }

        if typ == "event_msg" && payload.kind.as_deref() == Some("token_count") {
            let Some(total_usage) = payload.info.and_then(|i| i.total_token_usage) else {
                continue;
            };

            let tot_in = total_usage.input_tokens;
            let tot_cached = total_usage.cached_input_tokens;
            let tot_out = total_usage.output_tokens;

            if tot_in <= prev_total_in && tot_cached <= prev_total_cached && tot_out <= prev_total_out
            {
                continue;
            }

            let d_in_raw = tot_in.saturating_sub(prev_total_in);
            let d_cached = tot_cached.saturating_sub(prev_total_cached);
            let d_out = tot_out.saturating_sub(prev_total_out);
            let d_non_cached_in = d_in_raw.saturating_sub(d_cached);

            prev_total_in = tot_in;
            prev_total_cached = tot_cached;
            prev_total_out = tot_out;

            if d_non_cached_in + d_cached + d_out == 0 {
                continue;
            }

            let timestamp = parse_timestamp_utc(obj.timestamp.as_deref())
                .unwrap_or_else(|| *cached_mtime.get_or_insert_with(|| file_mtime_utc(path)));
            let date = timestamp.with_timezone(&Local).date_naive();

            out.push(UsageEvent {
                session_id: session_id.clone(),
                source: "Codex CLI".to_string(),
                model: normalize_model_name(&cur_model),
                project: cur_project.clone(),
                timestamp,
                date,
                input_tokens: d_non_cached_in,
                cache_write_tokens: 0,
                cache_read_tokens: d_cached,
                output_tokens: d_out,
                dedup_id: None,
            });
        }
    }
}

/// Normalize raw input tokens across OpenAI-style (input includes cached) vs Anthropic-style (input excludes cached).
fn normalize_non_cached_input(
    raw_in: u64,
    cache_read: u64,
    cache_write: u64,
    output: u64,
    reported_total: u64,
) -> u64 {
    if reported_total > 0 && raw_in + cache_read + cache_write + output > reported_total {
        raw_in.saturating_sub(cache_read + cache_write)
    } else {
        raw_in
    }
}

/// Strip opaque local proxy/account prefixes (e.g. `mwbt8q...:auto/glm-5.4` -> `glm-5.4`,
/// `custom-local:newapi-5wjw/gemini-3.8-flash-high` -> `gemini-3.8-flash-high`).
fn normalize_model_name(raw: &str) -> String {
    let mut s = raw.trim();
    if s.is_empty() {
        return "unknown".to_string();
    }
    if let Some((_, after_slash)) = s.rsplit_once('/') {
        if !after_slash.is_empty() {
            s = after_slash;
        }
    }
    if let Some((prefix, after_colon)) = s.split_once(':') {
        // Keep Ollama tag suffixes like `qwen2.5:14b`, strip long provider IDs like `mwbt8q...:model`
        let looks_like_size_tag = after_colon
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
            || matches!(after_colon, "latest" | "free" | "thinking");
        if !looks_like_size_tag && !after_colon.is_empty() && prefix.len() >= 4 {
            s = after_colon;
        }
    }
    s.trim().to_string()
}

fn find_sqlite3_bin() -> &'static str {
    if Path::new("/usr/bin/sqlite3").is_file() {
        "/usr/bin/sqlite3"
    } else {
        "sqlite3"
    }
}

fn find_zstd_bin() -> Option<&'static str> {
    for cand in ["/opt/homebrew/bin/zstd", "/usr/local/bin/zstd", "/usr/bin/zstd"] {
        if Path::new(cand).is_file() {
            return Some(cand);
        }
    }
    Some("zstd")
}

pub(crate) fn run_sqlite_json(db_path: &Path, sql: &str) -> Vec<Value> {
    let out = match Command::new(find_sqlite3_bin())
        .arg("-readonly")
        .arg("-json")
        .arg("-cmd")
        .arg(".timeout 2000")
        .arg(db_path)
        .arg(sql)
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<Value>>(trimmed).unwrap_or_default()
}

pub(crate) fn parse_optional_timestamp_value_utc(v: Option<&Value>) -> Option<DateTime<Utc>> {
    let val = v?;
    if let Some(s) = val.as_str() {
        if let Some(dt) = parse_timestamp_utc(Some(s)) {
            return Some(dt);
        }
        if let Ok(n) = s.trim().parse::<i64>() {
            if let Some(dt) = epoch_to_utc(n) {
                return Some(dt);
            }
        }
    } else if let Some(n) = val.as_i64() {
        if let Some(dt) = epoch_to_utc(n) {
            return Some(dt);
        }
    } else if let Some(f) = val.as_f64() {
        if f.is_finite() {
            if let Some(dt) = epoch_to_utc(f as i64) {
                return Some(dt);
            }
        }
    }
    None
}

pub(crate) fn parse_any_timestamp_utc(v: Option<&Value>, fallback_path: &Path) -> DateTime<Utc> {
    parse_optional_timestamp_value_utc(v).unwrap_or_else(|| file_mtime_utc(fallback_path))
}

fn epoch_to_utc(n: i64) -> Option<DateTime<Utc>> {
    if n >= 1_000_000_000_000 {
        Utc.timestamp_millis_opt(n).single()
    } else if n >= 1_000_000_000 {
        Utc.timestamp_opt(n, 0).single()
    } else {
        None
    }
}

fn parse_omp_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
    let file_session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "omp-session".into());
    let mut session_id = file_session_id;
    let mut project = project_name_from_claude_path(path);
    if project == "sessions" || project.is_empty() {
        project = "Pi / Oh-My-Pi".to_string();
    }
    let mut fallback_model = "unknown".to_string();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for (idx, line) in reader.lines().map_while(std::result::Result::ok).enumerate() {
        if !line.contains("\"usage\"")
            && !line.contains("\"cwd\"")
            && !line.contains("\"modelId\"")
        {
            continue;
        }
        let obj: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let typ = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if typ == "session" {
            if let Some(id) = obj.get("id").and_then(|v| v.as_str()) {
                if !id.is_empty() {
                    session_id = id.to_string();
                }
            }
            if let Some(cwd) = obj.get("cwd").and_then(|v| v.as_str()) {
                if !cwd.is_empty() {
                    project = short_project_name(cwd);
                }
            }
            continue;
        }
        if typ == "model_change" {
            if let Some(m) = obj.get("modelId").and_then(|v| v.as_str()) {
                if !m.is_empty() {
                    fallback_model = normalize_model_name(m);
                }
            }
            continue;
        }
        if typ != "message" {
            continue;
        }
        let Some(msg) = obj.get("message").and_then(|v| v.as_object()) else {
            continue;
        };
        if msg.get("role").and_then(|v| v.as_str()) != Some("assistant") {
            continue;
        }
        let Some(usage) = msg.get("usage").and_then(|v| v.as_object()) else {
            continue;
        };
        let ev_id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("line-{idx}"));
        if !seen_ids.insert(ev_id) {
            continue;
        }

        let raw_in = usage
            .get("input")
            .or_else(|| usage.get("inputTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read = usage
            .get("cacheRead")
            .or_else(|| usage.get("cacheReadTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write = usage
            .get("cacheWrite")
            .or_else(|| usage.get("cacheWriteTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output = usage
            .get("output")
            .or_else(|| usage.get("outputTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total = usage
            .get("totalTokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let input_tokens = normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
        if input_tokens + cache_write + cache_read + output == 0 {
            continue;
        }

        let model = msg
            .get("model")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(normalize_model_name)
            .unwrap_or_else(|| fallback_model.clone());
        let timestamp = parse_any_timestamp_utc(
            obj.get("timestamp").or_else(|| msg.get("timestamp")),
            path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id: session_id.clone(),
            source: "Pi / Oh-My-Pi".to_string(),
            model,
            project: project.clone(),
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

fn parse_alma_sqlite(db_path: &Path, out: &mut Vec<UsageEvent>) {
    let queries = [
        "SELECT u.thread_id AS sid, u.model AS model, u.input_tokens AS inp, u.output_tokens AS outp, \
         COALESCE(u.cached_input_tokens, 0) AS cr, COALESCE(u.cache_write_input_tokens, 0) AS cw, \
         COALESCE(u.total_tokens, 0) AS tot, COALESCE(u.timestamp, u.created_at) AS ts, \
         COALESCE(NULLIF(w.name, ''), NULLIF(t.title, ''), 'Alma') AS project \
         FROM usage_records u \
         LEFT JOIN chat_threads t ON u.thread_id = t.id \
         LEFT JOIN workspaces w ON t.workspace_id = w.id",
        "SELECT COALESCE(u.thread_id, 'alma-aux') AS sid, u.model AS model, u.input_tokens AS inp, u.output_tokens AS outp, \
         COALESCE(u.cached_input_tokens, 0) AS cr, COALESCE(u.cache_write_input_tokens, 0) AS cw, \
         COALESCE(u.total_tokens, 0) AS tot, COALESCE(u.timestamp, u.created_at) AS ts, \
         COALESCE(NULLIF(w.name, ''), NULLIF(t.title, ''), 'Alma') AS project \
         FROM aux_usage_records u \
         LEFT JOIN chat_threads t ON u.thread_id = t.id \
         LEFT JOIN workspaces w ON t.workspace_id = w.id",
    ];

    for sql in queries {
        for row in run_sqlite_json(db_path, sql) {
            let raw_in = row.get("inp").and_then(|v| v.as_u64()).unwrap_or(0);
            let output = row.get("outp").and_then(|v| v.as_u64()).unwrap_or(0);
            let cache_read = row.get("cr").and_then(|v| v.as_u64()).unwrap_or(0);
            let cache_write = row.get("cw").and_then(|v| v.as_u64()).unwrap_or(0);
            let total = row.get("tot").and_then(|v| v.as_u64()).unwrap_or(0);
            let input_tokens =
                normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
            if input_tokens + cache_write + cache_read + output == 0 {
                continue;
            }
            let model = row
                .get("model")
                .and_then(|v| v.as_str())
                .map(normalize_model_name)
                .unwrap_or_else(|| "unknown".into());
            let sid = row
                .get("sid")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("alma-session")
                .to_string();
            let project = row
                .get("project")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(short_project_name)
                .unwrap_or_else(|| "Alma".into());
            let timestamp = parse_any_timestamp_utc(row.get("ts"), db_path);
            let date = timestamp.with_timezone(&Local).date_naive();

            out.push(UsageEvent {
                session_id: sid,
                source: "Alma".to_string(),
                model,
                project,
                timestamp,
                date,
                input_tokens,
                cache_write_tokens: cache_write,
                cache_read_tokens: cache_read,
                output_tokens: output,
                dedup_id: None,
            });
        }
    }
}

fn is_dsh_session_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    name.ends_with(".jsonl.zstd") || (name.starts_with("session") && name.ends_with(".jsonl"))
}

fn parse_dsh_session(path: &Path, source_label: &str, out: &mut Vec<UsageEvent>) {
    let content = if path.extension().and_then(|s| s.to_str()) == Some("zstd") {
        let Some(zstd_bin) = find_zstd_bin() else {
            return;
        };
        let Ok(res) = Command::new(zstd_bin).args(["-dc"]).arg(path).output() else {
            return;
        };
        if !res.status.success() {
            return;
        }
        String::from_utf8_lossy(&res.stdout).into_owned()
    } else {
        match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(_) => return,
        }
    };

    let mut session_id = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "dsh-session".into());
    let mut project = source_label.to_string();
    let mut cur_model = "deepseek-flash".to_string();

    for line in content.lines() {
        if !line.contains("\"session\"")
            && !line.contains("\"request/header\"")
            && !line.contains("\"model/selection\"")
            && !line.contains("\"assistant/message\"")
        {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let typ = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match typ {
            "session" => {
                if let Some(id) = obj.get("id").and_then(|v| v.as_str()) {
                    if !id.is_empty() {
                        session_id = id.to_string();
                    }
                }
                if let Some(cwd) = obj.get("cwd").and_then(|v| v.as_str()) {
                    if !cwd.is_empty() {
                        project = short_project_name(cwd);
                    }
                }
            }
            "request/header" => {
                if let Some(m) = obj
                    .get("data")
                    .and_then(|d| d.get("header"))
                    .and_then(|h| h.get("config"))
                    .and_then(|c| c.get("model"))
                    .and_then(|v| v.as_str())
                {
                    if !m.is_empty() {
                        cur_model = normalize_model_name(m);
                    }
                }
            }
            "model/selection" => {
                if let Some(m) = obj
                    .get("data")
                    .and_then(|d| d.get("model"))
                    .and_then(|v| v.as_str())
                {
                    if !m.is_empty() {
                        cur_model = normalize_model_name(m);
                    }
                }
            }
            "assistant/message" => {
                let Some(usage) = obj
                    .get("data")
                    .and_then(|d| d.get("usage"))
                    .and_then(|u| u.as_object())
                else {
                    continue;
                };
                let raw_in = usage.get("inputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                let output = usage.get("outputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                let cache_read = usage.get("cacheReadTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                let cache_write = usage
                    .get("cacheWriteTokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let total = usage.get("totalTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                let input_tokens =
                    normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
                if input_tokens + cache_write + cache_read + output == 0 {
                    continue;
                }
                let timestamp = parse_any_timestamp_utc(obj.get("time"), path);
                let date = timestamp.with_timezone(&Local).date_naive();

                out.push(UsageEvent {
                    session_id: session_id.clone(),
                    source: source_label.to_string(),
                    model: cur_model.clone(),
                    project: project.clone(),
                    timestamp,
                    date,
                    input_tokens,
                    cache_write_tokens: cache_write,
                    cache_read_tokens: cache_read,
                    output_tokens: output,
                    dedup_id: None,
                });
            }
            _ => {}
        }
    }
}

fn parse_zcode_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
    let fallback_sid = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "zcode-session".into());

    for line in reader.lines().map_while(std::result::Result::ok) {
        if !line.contains("\"usage\"") {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(usage) = obj
            .get("response")
            .and_then(|r| r.get("usage"))
            .and_then(|u| u.as_object())
        else {
            continue;
        };
        let raw_in = usage.get("inputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = usage.get("outputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = usage.get("cacheReadTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_write = usage.get("cacheWriteTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let total = usage.get("totalTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let input_tokens = normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
        if input_tokens + cache_write + cache_read + output == 0 {
            continue;
        }
        let model = obj
            .get("model")
            .and_then(|m| m.get("modelId").or(Some(m)))
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("response").and_then(|r| r.get("modelId")).and_then(|v| v.as_str()))
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".into());
        let session_id = obj
            .get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| fallback_sid.clone());
        let timestamp = parse_any_timestamp_utc(
            obj.get("completedAt").or_else(|| obj.get("startedAt")),
            path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id,
            source: "ZCode".to_string(),
            model,
            project: "ZCode".to_string(),
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

fn parse_workbuddy_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
    let fallback_sid = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "workbuddy-session".into());
    let mut project = "WorkBuddy AI".to_string();

    for line in reader.lines().map_while(std::result::Result::ok) {
        if !line.contains("\"assistant\"") && !line.contains("\"cwd\"") {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(cwd) = obj.get("cwd").and_then(|v| v.as_str()) {
            if !cwd.is_empty() {
                project = short_project_name(cwd);
            }
        }
        if obj.get("role").and_then(|v| v.as_str()) != Some("assistant") {
            continue;
        }
        let Some(pd) = obj.get("providerData").and_then(|v| v.as_object()) else {
            continue;
        };
        let Some(usage) = pd.get("usage").and_then(|v| v.as_object()) else {
            continue;
        };
        let raw_in = usage.get("inputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = usage.get("outputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let total = usage.get("totalTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = usage
            .get("inputTokensDetails")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|d| d.get("cached_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let input_tokens = normalize_non_cached_input(raw_in, cache_read, 0, output, total);
        if input_tokens + cache_read + output == 0 {
            continue;
        }
        let model = pd
            .get("requestModelId")
            .or_else(|| pd.get("model"))
            .and_then(|v| v.as_str())
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".into());
        let session_id = obj
            .get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| fallback_sid.clone());
        let timestamp = parse_any_timestamp_utc(obj.get("timestamp"), path);
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id,
            source: "WorkBuddy AI".to_string(),
            model,
            project: project.clone(),
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: 0,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

fn parse_openmausbot_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);

    for line in reader.lines().map_while(std::result::Result::ok) {
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let raw_in = obj.get("input").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = obj.get("output").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = obj.get("cachedInput").and_then(|v| v.as_u64()).unwrap_or(0);
        let input_tokens = raw_in.saturating_sub(cache_read);
        if input_tokens + cache_read + output == 0 {
            continue;
        }
        let model = obj
            .get("model")
            .and_then(|v| v.as_str())
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".into());
        let session_id = obj
            .get("threadId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("openmausbot")
            .to_string();
        let project = obj
            .get("botName")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("OpenMausBot")
            .to_string();
        let timestamp = parse_any_timestamp_utc(
            obj.get("endedAt").or_else(|| obj.get("startedAt")),
            path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id,
            source: "OpenMausBot".to_string(),
            model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: 0,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

fn parse_opencode_sqlite(db_path: &Path, out: &mut Vec<UsageEvent>) {
    let sql = "SELECT s.id, s.directory, s.model, s.tokens_input, s.tokens_output, s.tokens_cache_read, \
               s.tokens_cache_write, s.time_updated, s.time_created, \
               COALESCE((SELECT COUNT(*) FROM session_message m WHERE m.session_id = s.id AND m.type = 'assistant'), 1) AS msg_turns \
               FROM session_v2 s \
               WHERE (COALESCE(s.tokens_input,0) + COALESCE(s.tokens_output,0) + \
                      COALESCE(s.tokens_cache_read,0) + COALESCE(s.tokens_cache_write,0)) > 0";
    for row in run_sqlite_json(db_path, sql) {
        let input_tokens = row.get("tokens_input").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = row.get("tokens_output").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = row.get("tokens_cache_read").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_write = row.get("tokens_cache_write").and_then(|v| v.as_u64()).unwrap_or(0);
        if input_tokens + output + cache_read + cache_write == 0 {
            continue;
        }
        let msg_turns = row
            .get("msg_turns")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .clamp(1, 200);
        let model_raw = row
            .get("model")
            .and_then(|v| v.as_str())
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| v.get("id").and_then(|x| x.as_str()).map(|x| x.to_string()))
            .or_else(|| row.get("model").and_then(|v| v.as_str()).map(|x| x.to_string()))
            .unwrap_or_else(|| "unknown".into());
        let project = row
            .get("directory")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(short_project_name)
            .unwrap_or_else(|| "OpenCode".into());
        let session_id = row
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("opencode-session")
            .to_string();
        let timestamp = parse_any_timestamp_utc(
            row.get("time_updated").or_else(|| row.get("time_created")),
            db_path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();
        let model = normalize_model_name(&model_raw);

        // Spread cumulative session totals evenly across assistant turns so OpenCode sessions
        // don't falsely report 1 giant turn with 300k+ context bloat!
        let per_in = input_tokens / msg_turns;
        let rem_in = input_tokens % msg_turns;
        let per_cw = cache_write / msg_turns;
        let rem_cw = cache_write % msg_turns;
        let per_cr = cache_read / msg_turns;
        let rem_cr = cache_read % msg_turns;
        let per_out = output / msg_turns;
        let rem_out = output % msg_turns;
        for i in 0..msg_turns {
            let last = i + 1 == msg_turns;
            out.push(UsageEvent {
                session_id: session_id.clone(),
                source: "OpenCode".to_string(),
                model: model.clone(),
                project: project.clone(),
                timestamp,
                date,
                input_tokens: per_in + if last { rem_in } else { 0 },
                cache_write_tokens: per_cw + if last { rem_cw } else { 0 },
                cache_read_tokens: per_cr + if last { rem_cr } else { 0 },
                output_tokens: per_out + if last { rem_out } else { 0 },
                dedup_id: None,
            });
        }
    }
}

fn parse_opencode_legacy_json(path: &Path, out: &mut Vec<UsageEvent>) {
    let Ok(txt) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(obj) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    if obj.get("role").and_then(|v| v.as_str()) != Some("assistant") {
        return;
    }
    let Some(tokens) = obj.get("tokens").and_then(|v| v.as_object()) else {
        return;
    };
    let input_tokens = tokens.get("input").and_then(|v| v.as_u64()).unwrap_or(0);
    let output = tokens.get("output").and_then(|v| v.as_u64()).unwrap_or(0);
    let cache = tokens.get("cache").and_then(|v| v.as_object());
    let cache_read = cache
        .and_then(|c| c.get("read"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_write = cache
        .and_then(|c| c.get("write"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if input_tokens + output + cache_read + cache_write == 0 {
        return;
    }
    let model = obj
        .get("modelID")
        .or_else(|| obj.get("model"))
        .and_then(|v| v.as_str())
        .map(normalize_model_name)
        .unwrap_or_else(|| "unknown".into());
    let session_id = obj
        .get("sessionID")
        .and_then(|v| v.as_str())
        .unwrap_or("opencode-legacy")
        .to_string();
    let project = obj
        .get("path")
        .and_then(|p| p.get("cwd").or_else(|| p.get("root")))
        .and_then(|v| v.as_str())
        .map(short_project_name)
        .unwrap_or_else(|| "OpenCode".into());
    let ts_val = obj
        .get("time")
        .and_then(|t| t.get("completed").or_else(|| t.get("created")));
    let timestamp = parse_any_timestamp_utc(ts_val, path);
    let date = timestamp.with_timezone(&Local).date_naive();

    out.push(UsageEvent {
        session_id,
        source: "OpenCode".to_string(),
        model,
        project,
        timestamp,
        date,
        input_tokens,
        cache_write_tokens: cache_write,
        cache_read_tokens: cache_read,
        output_tokens: output,
        dedup_id: None,
    });
}

#[derive(Deserialize)]
struct GeminiTokens {
    #[serde(default)]
    input: u64,
    #[serde(default)]
    cached: u64,
    #[serde(default)]
    output: u64,
    #[serde(default)]
    thoughts: u64,
}

#[derive(Deserialize)]
struct GeminiMessage<'a> {
    #[serde(default, borrow, rename = "type")]
    kind: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    model: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    timestamp: Option<Value>,
    #[serde(default, rename = "tokens")]
    token_counts: Option<GeminiTokens>,
}

#[derive(Deserialize)]
struct GeminiSessionFile<'a> {
    #[serde(default, borrow, rename = "sessionId")]
    session_id: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow, rename = "projectHash")]
    project_hash: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, borrow)]
    messages: Vec<GeminiMessage<'a>>,
}

fn parse_gemini_cli_json(path: &Path, out: &mut Vec<UsageEvent>) {
    let Ok(txt) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(obj) = serde_json::from_str::<GeminiSessionFile>(&txt) else {
        return;
    };
    if obj.messages.is_empty() {
        return;
    }
    let session_id = obj
        .session_id
        .map(|s| s.into_owned())
        .unwrap_or_else(|| {
            path.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "gemini-session".into())
        });
    let project = obj
        .project_hash
        .as_deref()
        .map(|s| format!("gemini-{}", &s[..s.len().min(8)]))
        .unwrap_or_else(|| "Gemini CLI".into());

    for msg in obj.messages {
        if msg.kind.as_deref() != Some("gemini") {
            continue;
        }
        let Some(tokens) = msg.token_counts else {
            continue;
        };
        let raw_in = tokens.input;
        let cache_read = tokens.cached;
        let output = tokens.output + tokens.thoughts;
        let input_tokens = raw_in.saturating_sub(cache_read);
        if input_tokens + cache_read + output == 0 {
            continue;
        }
        let model = msg
            .model
            .as_deref()
            .map(normalize_model_name)
            .unwrap_or_else(|| "gemini-2.5-pro".into());
        let timestamp = parse_any_timestamp_utc(msg.timestamp.as_ref(), path);
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id: session_id.clone(),
            source: "Gemini CLI".to_string(),
            model,
            project: project.clone(),
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: 0,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

fn strip_file_uri_project(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_str = trimmed
        .strip_prefix("file://")
        .unwrap_or(trimmed);
    if path_str.is_empty() {
        return None;
    }
    Some(short_project_name(path_str))
}

fn parse_cursor_sqlite(db_path: &Path, out: &mut Vec<UsageEvent>) {
    let mut composer_projects: HashMap<String, String> = HashMap::new();
    let comp_sql = "SELECT key, CAST(value AS TEXT) AS val FROM cursorDiskKV WHERE key LIKE 'composerData:%'";
    for row in run_sqlite_json(db_path, comp_sql) {
        let key = row.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let fallback_cid = key.strip_prefix("composerData:").unwrap_or("");
        let Some(val_str) = row.get("val").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(obj) = serde_json::from_str::<Value>(val_str) else {
            continue;
        };
        let cid = obj
            .get("composerId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_cid);
        if cid.is_empty() {
            continue;
        }
        let proj = obj
            .get("workspaceUris")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("workspaceUri").and_then(|v| v.as_str()))
            .or_else(|| obj.get("cwd").and_then(|v| v.as_str()))
            .or_else(|| obj.get("projectPath").and_then(|v| v.as_str()))
            .and_then(strip_file_uri_project);
        if let Some(p) = proj {
            composer_projects.insert(cid.to_string(), p);
        }
    }

    let mut seen_bubbles: HashSet<String> = HashSet::new();
    let bub_sql = "SELECT key, CAST(value AS TEXT) AS val FROM cursorDiskKV WHERE key LIKE 'bubbleId:%'";
    for row in run_sqlite_json(db_path, bub_sql) {
        let key = row.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let Some(val_str) = row.get("val").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(obj) = serde_json::from_str::<Value>(val_str) else {
            continue;
        };
        if obj.get("type").and_then(|v| v.as_i64()) == Some(1) {
            continue;
        }
        let Some(tokens) = obj
            .get("tokenCount")
            .or_else(|| obj.get("usage"))
            .or_else(|| obj.get("usageData"))
            .and_then(|v| v.as_object())
        else {
            continue;
        };

        let raw_in = tokens
            .get("inputTokens")
            .or_else(|| tokens.get("input_tokens"))
            .or_else(|| tokens.get("promptTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output = tokens
            .get("outputTokens")
            .or_else(|| tokens.get("output_tokens"))
            .or_else(|| tokens.get("completionTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read = tokens
            .get("cacheReadTokens")
            .or_else(|| tokens.get("cache_read_tokens"))
            .or_else(|| tokens.get("cachedInputTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write = tokens
            .get("cacheWriteTokens")
            .or_else(|| tokens.get("cache_write_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total = tokens
            .get("totalTokens")
            .or_else(|| tokens.get("total_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let input_tokens = if total > 0 {
            normalize_non_cached_input(raw_in, cache_read, cache_write, output, total)
        } else {
            raw_in
        };
        if input_tokens + cache_write + cache_read + output == 0 {
            continue;
        }

        let bubble_id = obj
            .get("bubbleId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                key.strip_prefix("bubbleId:")
                    .and_then(|rest| rest.rsplit(':').next())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(key);
        if !bubble_id.is_empty() && !seen_bubbles.insert(bubble_id.to_string()) {
            continue;
        }

        let composer_id = obj
            .get("composerId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| {
                let mut parts = key.splitn(3, ':');
                let _ = parts.next();
                parts.next().filter(|s| !s.is_empty()).map(|s| s.to_string())
            })
            .unwrap_or_else(|| "cursor-session".to_string());

        let project = composer_projects
            .get(&composer_id)
            .cloned()
            .or_else(|| {
                obj.get("cwd")
                    .or_else(|| obj.get("workspaceUri"))
                    .and_then(|v| v.as_str())
                    .and_then(strip_file_uri_project)
            })
            .unwrap_or_else(|| "Cursor".to_string());

        let model = obj
            .get("modelName")
            .or_else(|| obj.get("modelInfo").and_then(|m| m.get("modelName")))
            .or_else(|| obj.get("model"))
            .and_then(|v| v.as_str())
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".to_string());

        let timestamp = parse_any_timestamp_utc(
            obj.get("createdAt")
                .or_else(|| obj.get("timestamp"))
                .or_else(|| obj.get("unixMs")),
            db_path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id: composer_id,
            source: "Cursor".to_string(),
            model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: (!bubble_id.is_empty()).then(|| bubble_id.to_string()),
        });
    }
}

fn parse_cursor_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
    let fallback_sid = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "cursor-jsonl".into());

    for line in reader.lines().map_while(std::result::Result::ok) {
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let tokens = obj
            .get("tokenCount")
            .or_else(|| obj.get("usage"))
            .unwrap_or(&obj);
        let raw_in = tokens
            .get("inputTokens")
            .or_else(|| tokens.get("input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output = tokens
            .get("outputTokens")
            .or_else(|| tokens.get("output_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read = tokens
            .get("cacheReadTokens")
            .or_else(|| tokens.get("cache_read_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write = tokens
            .get("cacheWriteTokens")
            .or_else(|| tokens.get("cache_write_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total = tokens
            .get("totalTokens")
            .or_else(|| tokens.get("total_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let input_tokens = if total > 0 {
            normalize_non_cached_input(raw_in, cache_read, cache_write, output, total)
        } else {
            raw_in
        };
        if input_tokens + cache_write + cache_read + output == 0 {
            continue;
        }
        let model = obj
            .get("model")
            .or_else(|| obj.get("modelName"))
            .and_then(|v| v.as_str())
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".to_string());
        let project = obj
            .get("cwd")
            .or_else(|| obj.get("project"))
            .and_then(|v| v.as_str())
            .and_then(strip_file_uri_project)
            .unwrap_or_else(|| "Cursor".to_string());
        let session_id = obj
            .get("composerId")
            .or_else(|| obj.get("sessionId"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_sid)
            .to_string();
        let timestamp = parse_any_timestamp_utc(
            obj.get("timestamp").or_else(|| obj.get("createdAt")),
            path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();
        out.push(UsageEvent {
            session_id,
            source: "Cursor".to_string(),
            model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

struct AntigravityConvMeta {
    project: Option<String>,
    timestamp: Option<DateTime<Utc>>,
    model_hint: Option<String>,
}

fn looks_like_model_name(raw: &str) -> bool {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    [
        "gemini", "claude", "gpt", "deepseek", "qwen", "glm", "o1", "o3", "o4", "grok", "llama",
        "mistral", "sonnet", "opus", "haiku", "flash",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

fn parse_antigravity_record_into(
    obj: &Value,
    path: &Path,
    fallback_cid: &str,
    ag_meta: &HashMap<String, AntigravityConvMeta>,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<UsageEvent>,
) {
    let tokens = obj.get("usage").unwrap_or(obj);
    let raw_in = tokens
        .get("input_tokens")
        .or_else(|| tokens.get("inputTokens"))
        .or_else(|| tokens.get("input"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let output = tokens
        .get("output_tokens")
        .or_else(|| tokens.get("outputTokens"))
        .or_else(|| tokens.get("output"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_read = tokens
        .get("cache_read_tokens")
        .or_else(|| tokens.get("cacheReadTokens"))
        .or_else(|| tokens.get("cacheRead"))
        .or_else(|| tokens.get("cached_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_write = tokens
        .get("cache_write_tokens")
        .or_else(|| tokens.get("cacheWriteTokens"))
        .or_else(|| tokens.get("cacheWrite"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let total = tokens
        .get("total_tokens")
        .or_else(|| tokens.get("totalTokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let input_tokens = if total > 0 {
        normalize_non_cached_input(raw_in, cache_read, cache_write, output, total)
    } else {
        raw_in
    };
    if input_tokens + cache_write + cache_read + output == 0 {
        return;
    }

    let cid = obj
        .get("conversation_id")
        .or_else(|| obj.get("session_id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_cid)
        .to_string();
    let meta = ag_meta.get(&cid);

    let model = obj
        .get("model")
        .or_else(|| obj.get("modelName"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(normalize_model_name)
        .or_else(|| meta.and_then(|m| m.model_hint.clone()))
        .unwrap_or_else(|| "unknown".to_string());

    let project = obj
        .get("project")
        .or_else(|| obj.get("cwd"))
        .or_else(|| obj.get("workspace_uri"))
        .and_then(|v| v.as_str())
        .and_then(strip_file_uri_project)
        .or_else(|| meta.and_then(|m| m.project.clone()))
        .unwrap_or_else(|| "Antigravity".to_string());

    let timestamp = if let Some(ts_val) = obj
        .get("timestamp")
        .or_else(|| obj.get("created_at"))
        .or_else(|| obj.get("ts"))
    {
        parse_any_timestamp_utc(Some(ts_val), path)
    } else if let Some(ts) = meta.and_then(|m| m.timestamp) {
        ts
    } else {
        file_mtime_utc(path)
    };
    let date = timestamp.with_timezone(&Local).date_naive();

    let dedup_key = format!(
        "{}:{}:{}:{}:{}",
        cid,
        timestamp.timestamp_millis(),
        input_tokens,
        output,
        cache_read
    );
    if !seen_keys.insert(dedup_key) {
        return;
    }

    out.push(UsageEvent {
        session_id: cid,
        source: "Antigravity".to_string(),
        model,
        project,
        timestamp,
        date,
        input_tokens,
        cache_write_tokens: cache_write,
        cache_read_tokens: cache_read,
        output_tokens: output,
        dedup_id: None,
    });
}

fn parse_antigravity(
    scan: &CostScanPaths,
    out: &mut Vec<UsageEvent>,
    files_scanned: &mut usize,
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
) {
    let mut ag_meta: HashMap<String, AntigravityConvMeta> = HashMap::new();

    if let Some(db_path) = scan.antigravity_db.as_deref() {
        if let Some(canon_db) = confined_cost_sqlite_db(scan, db_path) {
            *files_scanned += 1;
            let sql = "SELECT conversation_id, last_modified_time, workspace_uris, agent_name, project_id FROM conversation_summaries";
            for row in run_sqlite_json(&canon_db, sql) {
                let Some(cid) = row
                    .get("conversation_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let project = row
                    .get("workspace_uris")
                    .and_then(|v| v.as_str())
                    .and_then(|s| {
                        serde_json::from_str::<Vec<String>>(s)
                            .ok()
                            .and_then(|arr| arr.into_iter().next())
                            .or_else(|| Some(s.to_string()))
                    })
                    .and_then(|uri| strip_file_uri_project(&uri))
                    .or_else(|| {
                        row.get("project_id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                    });
                let timestamp = row
                    .get("last_modified_time")
                    .and_then(|v| v.as_str())
                    .and_then(|s| parse_timestamp_utc(Some(s)));
                let model_hint = row
                    .get("agent_name")
                    .and_then(|v| v.as_str())
                    .filter(|s| looks_like_model_name(s))
                    .map(normalize_model_name);

                ag_meta.insert(
                    cid.to_string(),
                    AntigravityConvMeta {
                        project,
                        timestamp,
                        model_hint,
                    },
                );
            }
        }
    }

    let mut seen_keys: HashSet<String> = HashSet::new();
    let parse_ag_file = |canon_p: &Path,
                         is_json: bool,
                         fallback_cid: &str,
                         ag_meta: &HashMap<String, AntigravityConvMeta>,
                         seen_keys: &mut HashSet<String>,
                         out: &mut Vec<UsageEvent>| {
        let parsed = maybe_cached_parse_file(cache, use_cache, canon_p, None, |cp, local_out| {
            let mut tmp_seen: HashSet<String> = HashSet::new();
            if is_json {
                if let Ok(txt) = std::fs::read_to_string(cp) {
                    if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                        match val {
                            Value::Array(arr) => {
                                for item in &arr {
                                    parse_antigravity_record_into(item, cp, fallback_cid, ag_meta, &mut tmp_seen, local_out);
                                }
                            }
                            Value::Object(_) => {
                                parse_antigravity_record_into(&val, cp, fallback_cid, ag_meta, &mut tmp_seen, local_out);
                            }
                            _ => {}
                        }
                    }
                }
            } else if let Ok(f) = File::open(cp) {
                for line in BufReader::new(f).lines().map_while(std::result::Result::ok) {
                    if let Ok(val) = serde_json::from_str::<Value>(&line) {
                        parse_antigravity_record_into(&val, cp, fallback_cid, ag_meta, &mut tmp_seen, local_out);
                    }
                }
            }
        });
        for ev in parsed {
            let dk = format!(
                "{}:{}:{}:{}:{}",
                ev.session_id,
                ev.timestamp.timestamp_millis(),
                ev.input_tokens,
                ev.output_tokens,
                ev.cache_read_tokens
            );
            if seen_keys.insert(dk) {
                out.push(ev);
            }
        }
    };

    if let Some(brain_dir) = scan.antigravity_brain_dir.as_deref() {
        if let Some(canon_brain) = confined_cost_dir(scan, brain_dir) {
            for entry in WalkDir::new(&canon_brain)
                .follow_links(false)
                .max_depth(3)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                let p = entry.path();
                if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                    continue;
                }
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if fname != "usage.json" && fname != "usage.jsonl" {
                    continue;
                }
                let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_brain, p, false) else {
                    continue;
                };
                let fallback_cid = canon_p
                    .parent()
                    .and_then(|d| d.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or("antigravity-session");
                *files_scanned += 1;
                parse_ag_file(&canon_p, fname == "usage.json", fallback_cid, &ag_meta, &mut seen_keys, out);
            }
        }
    }

    if let Some(app_dir) = scan.antigravity_app_dir.as_deref() {
        if let Some(canon_app) = confined_cost_dir(scan, app_dir) {
            let walker = WalkDir::new(&canon_app)
                .follow_links(false)
                .max_depth(4)
                .into_iter()
                .filter_entry(|e| {
                    let name = e.file_name().to_str().unwrap_or("");
                    !matches!(
                        name,
                        "Cache"
                            | "GPUCache"
                            | "DawnGraphiteCache"
                            | "DawnWebGPUCache"
                            | "Code Cache"
                            | "blob_storage"
                            | "Session Storage"
                            | "Local Storage"
                            | "IndexedDB"
                            | "Service Worker"
                            | "Shared Dictionary"
                    )
                });
            for entry in walker.filter_map(|e| e.ok()) {
                let p = entry.path();
                if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                    continue;
                }
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !fname.starts_with("usage") || (!fname.ends_with(".json") && !fname.ends_with(".jsonl")) {
                    continue;
                }
                let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_app, p, false) else {
                    continue;
                };
                *files_scanned += 1;
                parse_ag_file(&canon_p, fname.ends_with(".json"), "antigravity-app", &ag_meta, &mut seen_keys, out);
            }
        }
    }
}

fn parse_cline_ui_messages(
    path: &Path,
    source_label: &str,
    task_id: &str,
    task_project: &Option<String>,
    out: &mut Vec<UsageEvent>,
) {
    let Ok(txt) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    for item in items {
        if item.get("say").and_then(|v| v.as_str()) != Some("api_req_started") {
            continue;
        }
        let inner = match item.get("text") {
            Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
                Ok(v) => v,
                Err(_) => continue,
            },
            Some(v @ Value::Object(_)) => v.clone(),
            _ => continue,
        };

        let input_tokens = inner
            .get("tokensIn")
            .or_else(|| inner.get("inputTokens"))
            .or_else(|| inner.get("input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = inner
            .get("tokensOut")
            .or_else(|| inner.get("outputTokens"))
            .or_else(|| inner.get("output_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write_tokens = inner
            .get("cacheWrites")
            .or_else(|| inner.get("cacheWriteTokens"))
            .or_else(|| inner.get("cache_write_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read_tokens = inner
            .get("cacheReads")
            .or_else(|| inner.get("cacheReadTokens"))
            .or_else(|| inner.get("cache_read_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        if input_tokens + output_tokens + cache_write_tokens + cache_read_tokens == 0 {
            continue;
        }

        let model = inner
            .get("model")
            .or_else(|| inner.get("modelId"))
            .or_else(|| inner.get("model_id"))
            .or_else(|| inner.get("apiModel"))
            .or_else(|| inner.get("apiProtocol"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".to_string());

        let timestamp =
            parse_any_timestamp_utc(item.get("ts").or_else(|| item.get("timestamp")), path);
        let date = timestamp.with_timezone(&Local).date_naive();
        let project = task_project
            .clone()
            .unwrap_or_else(|| source_label.to_string());

        out.push(UsageEvent {
            session_id: task_id.to_string(),
            source: source_label.to_string(),
            model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
            dedup_id: None,
        });
    }
}

fn parse_cline_api_history(
    path: &Path,
    source_label: &str,
    task_id: &str,
    task_project: &Option<String>,
    out: &mut Vec<UsageEvent>,
) {
    let Ok(txt) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    for item in items {
        if item.get("role").and_then(|v| v.as_str()) != Some("assistant") {
            continue;
        }
        let Some(usage) = item
            .get("usage")
            .or_else(|| item.get("metrics"))
            .and_then(|v| v.as_object())
        else {
            continue;
        };
        let input_tokens = usage
            .get("input_tokens")
            .or_else(|| usage.get("inputTokens"))
            .or_else(|| usage.get("tokensIn"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = usage
            .get("output_tokens")
            .or_else(|| usage.get("outputTokens"))
            .or_else(|| usage.get("tokensOut"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write_tokens = usage
            .get("cache_creation_input_tokens")
            .or_else(|| usage.get("cacheWrites"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read_tokens = usage
            .get("cache_read_input_tokens")
            .or_else(|| usage.get("cacheReads"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if input_tokens + output_tokens + cache_write_tokens + cache_read_tokens == 0 {
            continue;
        }
        let model = item
            .get("model")
            .or_else(|| item.get("modelId"))
            .and_then(|v| v.as_str())
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".to_string());
        let timestamp =
            parse_any_timestamp_utc(item.get("ts").or_else(|| item.get("timestamp")), path);
        let date = timestamp.with_timezone(&Local).date_naive();
        let project = task_project
            .clone()
            .unwrap_or_else(|| source_label.to_string());
        out.push(UsageEvent {
            session_id: task_id.to_string(),
            source: source_label.to_string(),
            model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
            dedup_id: None,
        });
    }
}

fn parse_cline_like_tasks_dir(
    tasks_dir: &Path,
    source_label: &str,
    out: &mut Vec<UsageEvent>,
    files_scanned: &mut usize,
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
) {
    let Ok(rd) = std::fs::read_dir(tasks_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let Some(task_dir) =
            crate::system::confined_non_symlink_under(tasks_dir, &entry.path(), true)
        else {
            continue;
        };
        let task_id = entry.file_name().to_string_lossy().into_owned();
        let task_project = crate::system::confined_non_symlink_under(
            &task_dir,
            &task_dir.join("task_metadata.json"),
            false,
        )
        .and_then(|meta_path| std::fs::read_to_string(meta_path).ok())
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| {
            v.get("cwd")
                .or_else(|| v.get("workspace"))
                .or_else(|| v.get("workspacePath"))
                .or_else(|| v.get("project"))
                .and_then(|x| x.as_str())
                .and_then(strip_file_uri_project)
        });

        let mut yielded = 0usize;
        if let Some(ui_path) = crate::system::confined_non_symlink_under(
            &task_dir,
            &task_dir.join("ui_messages.json"),
            false,
        ) {
            *files_scanned += 1;
            let parsed = maybe_cached_parse_file(cache, use_cache, &ui_path, None, |p, buf| {
                parse_cline_ui_messages(p, source_label, &task_id, &task_project, buf);
            });
            yielded = parsed.len();
            out.extend(parsed);
        }

        if yielded == 0 {
            if let Some(api_path) = crate::system::confined_non_symlink_under(
                &task_dir,
                &task_dir.join("api_conversation_history.json"),
                false,
            ) {
                *files_scanned += 1;
                let parsed =
                    maybe_cached_parse_file(cache, use_cache, &api_path, None, |p, buf| {
                        parse_cline_api_history(p, source_label, &task_id, &task_project, buf);
                    });
                out.extend(parsed);
            }
        }
    }
}

fn parse_aider_token_count(raw: &str) -> u64 {
    let cleaned = raw
        .trim()
        .trim_end_matches('.')
        .replace(',', "")
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return 0;
    }
    if let Some(num) = cleaned.strip_suffix('k') {
        num.parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| (v * 1_000.0).round() as u64)
            .unwrap_or(0)
    } else if let Some(num) = cleaned.strip_suffix('m') {
        num.parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| (v * 1_000_000.0).round() as u64)
            .unwrap_or(0)
    } else {
        cleaned
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| v.round() as u64)
            .unwrap_or(0)
    }
}

fn parse_aider_tokens_line(line: &str) -> Option<(u64, u64, u64, u64)> {
    let trimmed = line.trim().trim_start_matches('>').trim();
    let rest = trimmed.strip_prefix("Tokens:")?.trim();
    let token_section = rest.split("Cost:").next().unwrap_or(rest).trim();

    let mut sent = 0u64;
    let mut received = 0u64;
    let mut cache_write = 0u64;
    let mut cache_read = 0u64;

    let mut parts: Vec<&str> = Vec::new();
    let bytes = token_section.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b',' {
            let prev_digit = i > 0 && bytes[i - 1].is_ascii_digit();
            let next_digit = i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit();
            if !(prev_digit && next_digit) {
                parts.push(&token_section[start..i]);
                start = i + 1;
            }
        }
    }
    parts.push(&token_section[start..]);

    for part in parts {
        let seg = part.trim().trim_end_matches('.').trim();
        if seg.is_empty() {
            continue;
        }
        let mut iter = seg.splitn(2, char::is_whitespace);
        let Some(num_tok) = iter.next() else {
            continue;
        };
        let label = iter.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parse_aider_token_count(num_tok);
        if label.contains("sent") {
            sent = sent.saturating_add(val);
        } else if label.contains("received") {
            received = received.saturating_add(val);
        } else if label.contains("cache write") {
            cache_write = cache_write.saturating_add(val);
        } else if label.contains("cache read") {
            cache_read = cache_read.saturating_add(val);
        }
    }

    if sent + received + cache_write + cache_read == 0 {
        None
    } else {
        Some((sent, cache_write, cache_read, received))
    }
}

fn parse_aider_history_md(path: &Path, home: Option<&Path>, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);

    let home_canon = home.map(|h| std::fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf()));
    let project = if path.file_name().and_then(|s| s.to_str()) == Some(".aider.chat.history.md") {
        match path.parent() {
            Some(parent) => {
                let parent_canon =
                    std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                let is_home = home.map(|h| h == parent).unwrap_or(false)
                    || home_canon.as_deref() == Some(parent_canon.as_path());
                if is_home {
                    "Aider".to_string()
                } else {
                    short_project_name(&parent.display().to_string())
                }
            }
            _ => "Aider".to_string(),
        }
    } else {
        "Aider".to_string()
    };

    let mut cur_ts: Option<DateTime<Utc>> = None;
    let mut cur_model = "unknown".to_string();
    let mut block_idx = 0usize;

    for line in reader.lines().map_while(std::result::Result::ok) {
        let trimmed = line.trim();
        if let Some(ts_str) = trimmed.strip_prefix("# aider chat started at ") {
            if let Some(dt) = parse_timestamp_utc(Some(ts_str.trim())) {
                cur_ts = Some(dt);
                block_idx += 1;
            }
            continue;
        }
        if let Some(m) = trimmed.strip_prefix("#### /model ") {
            let model_tok = m.split_whitespace().next().unwrap_or("").trim();
            if !model_tok.is_empty() {
                cur_model = normalize_model_name(model_tok);
            }
            continue;
        }
        if let Some(m) = trimmed
            .strip_prefix("#### Main model:")
            .or_else(|| trimmed.strip_prefix("Main model:"))
        {
            let first = m.split(',').next().unwrap_or("").trim();
            let model_tok = first.split_whitespace().next().unwrap_or("").trim();
            if !model_tok.is_empty() {
                cur_model = normalize_model_name(model_tok);
            }
            continue;
        }

        if trimmed.starts_with("> Tokens:") || trimmed.starts_with("Tokens:") {
            let Some((input_tokens, cache_write_tokens, cache_read_tokens, output_tokens)) =
                parse_aider_tokens_line(trimmed)
            else {
                continue;
            };
            let timestamp = cur_ts.unwrap_or_else(|| file_mtime_utc(path));
            let date = timestamp.with_timezone(&Local).date_naive();
            let session_id = format!("aider-{}-{}", project, block_idx.max(1));

            out.push(UsageEvent {
                session_id,
                source: "Aider".to_string(),
                model: cur_model.clone(),
                project: project.clone(),
                timestamp,
                date,
                input_tokens,
                cache_write_tokens,
                cache_read_tokens,
                output_tokens,
                dedup_id: None,
            });
        }
    }
}

fn parse_aider_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
    let fallback_sid = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "aider-jsonl".into());

    for line in reader.lines().map_while(std::result::Result::ok) {
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let input_tokens = obj
            .get("prompt_tokens")
            .or_else(|| obj.get("input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = obj
            .get("completion_tokens")
            .or_else(|| obj.get("output_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read_tokens = obj
            .get("cache_read_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write_tokens = obj
            .get("cache_write_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if input_tokens + output_tokens + cache_read_tokens + cache_write_tokens == 0 {
            continue;
        }
        let model = obj
            .get("model")
            .and_then(|v| v.as_str())
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".to_string());
        let project = obj
            .get("project")
            .or_else(|| obj.get("cwd"))
            .and_then(|v| v.as_str())
            .and_then(strip_file_uri_project)
            .unwrap_or_else(|| "Aider".to_string());
        let timestamp = parse_any_timestamp_utc(obj.get("timestamp"), path);
        let date = timestamp.with_timezone(&Local).date_naive();
        out.push(UsageEvent {
            session_id: fallback_sid.clone(),
            source: "Aider".to_string(),
            model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
            dedup_id: None,
        });
    }
}

fn map_magpie_agent_to_source(raw: &str) -> Option<String> {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() || matches!(lc.as_str(), "node" | "curl" | "python" | "unknown") {
        return None;
    }
    let mapped = match lc.as_str() {
        "claude" | "claude-code" | "claudecode" => "Claude Code",
        "claude-desktop" | "claudedesktop" => "Claude Desktop",
        "codex" | "codex-cli" => "Codex CLI",
        "omp" | "pi" | "oh-my-pi" => "Pi / Oh-My-Pi",
        "alma" => "Alma",
        "orca" | "orca_desktop" | "orca-desktop" => "Orca",
        "workbuddy" | "workbuddy-ai" => "WorkBuddy AI",
        "zcode" => "ZCode",
        "opencode" => "OpenCode",
        "dsh" | "deepseek-harness" => "DeepSeek Harness",
        "cue" | "cue-dsh" => "Cue",
        "openmausbot" | "mausbot" => "OpenMausBot",
        "gemini" | "gemini-cli" => "Gemini CLI",
        "cursor" => "Cursor",
        "windsurf" => "Windsurf",
        "trae" => "Trae",
        "antigravity" | "agy" => "Antigravity",
        "aider" => "Aider",
        "cline" | "claude-dev" => "Cline",
        "roo" | "roo-code" | "roocode" | "roo_code" => "Roo Code",
        "copilot" | "github-copilot" => "GitHub Copilot",
        _ => return Some(raw.trim().to_string()),
    };
    Some(mapped.to_string())
}

fn parse_magpie_usage_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);

    for line in reader.lines().map_while(std::result::Result::ok) {
        if line.contains("\"kind\":\"mcp\"") {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if obj.get("kind").and_then(|v| v.as_str()) == Some("mcp") {
            continue;
        }
        let raw_in = obj.get("in").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = obj.get("out").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = obj.get("cache_read").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_write = obj.get("cache_write").and_then(|v| v.as_u64()).unwrap_or(0);
        let input_tokens = raw_in.saturating_sub(cache_read);
        if input_tokens + cache_read + cache_write + output == 0 {
            continue;
        }
        let Some(source) = obj
            .get("agent")
            .and_then(|v| v.as_str())
            .and_then(map_magpie_agent_to_source)
        else {
            continue;
        };
        let model = obj
            .get("served")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| obj.get("model").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
            .map(normalize_model_name)
            .unwrap_or_else(|| "unknown".into());
        let timestamp = parse_any_timestamp_utc(obj.get("t"), path);
        let date = timestamp.with_timezone(&Local).date_naive();
        let session_id = format!("magpie-{}-{}", source, date.format("%Y-%m-%d"));

        out.push(UsageEvent {
            session_id,
            source: source.clone(),
            model,
            project: source,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn lookup_model_rates_with_config(model: &str, cfg: &CageConfig) -> ModelRates {
    let raw_lc = model.trim().to_ascii_lowercase();
    let norm_lc = normalize_model_name(model).to_ascii_lowercase();

    let mut best: Option<((u8, usize, usize), &crate::config::ModelPricingOverride)> = None;
    for ov in &cfg.custom_model_pricing {
        let pat_trimmed = ov.model_pattern.trim();
        if pat_trimmed.is_empty() {
            continue;
        }
        let pat_raw = pat_trimmed.to_ascii_lowercase();
        let has_provider_prefix = pat_raw.contains('/') || pat_raw.contains(':');

        let tier = if has_provider_prefix {
            if raw_lc == pat_raw {
                Some(3u8)
            } else if pat_raw.contains('*') && glob_match(&pat_raw, &raw_lc) {
                Some(2u8)
            } else if !pat_raw.contains('*') && raw_lc.starts_with(&pat_raw) {
                Some(1u8)
            } else if !pat_raw.contains('*') && raw_lc.contains(&pat_raw) {
                Some(0u8)
            } else {
                None
            }
        } else if raw_lc == pat_raw || norm_lc == pat_raw {
            Some(3u8)
        } else if pat_raw.contains('*')
            && (glob_match(&pat_raw, &raw_lc) || glob_match(&pat_raw, &norm_lc))
        {
            Some(2u8)
        } else if !pat_raw.contains('*')
            && (raw_lc.starts_with(&pat_raw) || norm_lc.starts_with(&pat_raw))
        {
            Some(1u8)
        } else if !pat_raw.contains('*')
            && (raw_lc.contains(&pat_raw) || norm_lc.contains(&pat_raw))
        {
            Some(0u8)
        } else {
            None
        };

        if let Some(t) = tier {
            let non_wild_len = pat_raw.chars().filter(|c| *c != '*').count();
            let score = (t, non_wild_len, pat_raw.len());
            if best.map(|(bs, _)| score > bs).unwrap_or(true) {
                best = Some((score, ov));
            }
        }
    }

    if let Some((_, matched)) = best {
        let s = matched.sanitized();
        return ModelRates {
            input: s.input_per_m,
            cache_write: s.cache_write_per_m,
            cache_read: s.cache_read_per_m,
            output: s.output_per_m,
            estimated: false,
        };
    }

    lookup_model_rates(model)
}

pub fn default_cache_rates_for_pattern(model_pattern: &str, input_per_m: f64) -> (f64, f64) {
    let clean_input = if input_per_m.is_finite() && input_per_m >= 0.0 {
        input_per_m
    } else {
        0.0
    };
    let clean_pat = model_pattern.trim();
    if !clean_pat.contains('*') {
        let builtin = lookup_model_rates(clean_pat);
        if !builtin.estimated {
            return (builtin.cache_read, builtin.cache_write);
        }
    }
    let round6 = |v: f64| (v * 1_000_000.0).round() / 1_000_000.0;
    (round6(clean_input * 0.1), round6(clean_input * 1.25))
}

fn lookup_model_rates(model: &str) -> ModelRates {
    let m = normalize_model_name(model).to_ascii_lowercase();

    // Anthropic Claude family (2025-2026 official rates, USD per 1M tokens)
    if m.contains("claude") && m.contains("opus") {
        if m.contains("opus-5") || m.contains("opus 5") || m.contains("opus5") {
            return ModelRates { input: 4.0, cache_write: 5.0, cache_read: 0.20, output: 20.0, estimated: false };
        }
        if m.contains("4-5") || m.contains("4.5") || m.contains("4-6") || m.contains("4.6") {
            return ModelRates { input: 5.0, cache_write: 6.25, cache_read: 0.50, output: 25.0, estimated: false };
        }
        return ModelRates { input: 15.0, cache_write: 18.75, cache_read: 1.50, output: 75.0, estimated: false };
    }
    if m.contains("claude") && m.contains("sonnet") {
        if m.contains("sonnet-5") || m.contains("sonnet 5") || m.contains("sonnet5") {
            return ModelRates { input: 2.0, cache_write: 2.50, cache_read: 0.10, output: 10.0, estimated: false };
        }
        return ModelRates { input: 3.0, cache_write: 3.75, cache_read: 0.30, output: 15.0, estimated: false };
    }
    if m.contains("claude") && m.contains("haiku") {
        if m.contains("haiku-5") || m.contains("haiku 5") || m.contains("haiku5") {
            return ModelRates { input: 0.10, cache_write: 0.125, cache_read: 0.01, output: 0.50, estimated: false };
        }
        return ModelRates { input: 0.80, cache_write: 1.00, cache_read: 0.08, output: 4.0, estimated: false };
    }

    if m.contains("deepseek") && m.contains("flash") {
        return ModelRates { input: 0.30, cache_write: 0.30, cache_read: 0.006, output: 1.20, estimated: false };
    }
    if m.contains("deepseek") && (m.contains("reasoner") || m.contains("r1") || m.contains("pro")) {
        return ModelRates { input: 0.55, cache_write: 0.55, cache_read: 0.14, output: 2.19, estimated: false };
    }
    if m.contains("deepseek") {
        return ModelRates { input: 0.27, cache_write: 0.27, cache_read: 0.07, output: 1.10, estimated: false };
    }

    if m.contains("gpt-6") || m.contains("gpt-5") || m.contains("codex-1") || m.contains("o3") {
        return ModelRates { input: 2.0, cache_write: 2.0, cache_read: 0.50, output: 8.0, estimated: false };
    }
    if m.contains("o4-mini") || m.contains("gpt-4.1-mini") || m.contains("gpt-4o-mini") {
        return ModelRates { input: 0.40, cache_write: 0.40, cache_read: 0.10, output: 1.60, estimated: false };
    }
    if m.contains("gpt-4") {
        return ModelRates { input: 2.50, cache_write: 2.50, cache_read: 1.25, output: 10.0, estimated: false };
    }

    if m.contains("gemini") && m.contains("flash") {
        return ModelRates { input: 0.15, cache_write: 0.15, cache_read: 0.0375, output: 0.60, estimated: false };
    }
    if m.contains("gemini") {
        return ModelRates { input: 1.25, cache_write: 1.25, cache_read: 0.31, output: 10.0, estimated: false };
    }

    if m.contains("grok") {
        return ModelRates { input: 2.0, cache_write: 2.0, cache_read: 0.50, output: 10.0, estimated: true };
    }

    if m.contains("glm") && m.contains("flash") {
        return ModelRates { input: 0.10, cache_write: 0.10, cache_read: 0.02, output: 0.40, estimated: true };
    }
    if m.contains("glm") || m.contains("qwen") || m.contains("minimax") || m.contains("kimi") {
        return ModelRates { input: 0.50, cache_write: 0.50, cache_read: 0.10, output: 2.00, estimated: true };
    }

    ModelRates {
        input: 1.0,
        cache_write: 1.25,
        cache_read: 0.10,
        output: 4.0,
        estimated: true,
    }
}

pub(crate) fn parse_timestamp_utc(ts: Option<&str>) -> Option<DateTime<Utc>> {
    let s = ts?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f%:z", "%Y-%m-%d %H:%M:%S%:z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            if let Some(local_dt) = Local
                .from_local_datetime(&ndt)
                .earliest()
                .or_else(|| Local.from_local_datetime(&ndt).latest())
            {
                return Some(local_dt.with_timezone(&Utc));
            }
        }
    }
    None
}

pub fn export_cost_json(report: &CostReport) -> crate::Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn csv_escape_text(raw: &str) -> String {
    let safe = if raw.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

fn format_csv_usd(v: f64) -> String {
    let clean = if v.is_finite() { v } else { 0.0 };
    format!("{clean:.6}")
}

pub fn export_cost_csv(report: &CostReport) -> String {
    let mut out = String::from(
        "section,label,source,model,project,session_id,turns,input_tokens,cache_write_tokens,cache_read_tokens,output_tokens,cost_usd,cache_savings_usd,no_cache_penalty_usd,estimated_pricing\n",
    );

    if report.total.turns == 0
        && report.by_day.is_empty()
        && report.by_source.is_empty()
        && report.by_model.is_empty()
        && report.by_project.is_empty()
        && report.top_sessions.is_empty()
    {
        return out;
    }

    let push_bucket_row = |buf: &mut String,
                           section: &str,
                           label: &str,
                           source: &str,
                           model: &str,
                           project: &str,
                           session_id: &str,
                           bucket: &TokenBucket,
                           estimated: &str| {
        buf.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape_text(section),
            csv_escape_text(label),
            csv_escape_text(source),
            csv_escape_text(model),
            csv_escape_text(project),
            csv_escape_text(session_id),
            bucket.turns,
            bucket.input_tokens,
            bucket.cache_write_tokens,
            bucket.cache_read_tokens,
            bucket.output_tokens,
            format_csv_usd(bucket.cost_usd),
            format_csv_usd(bucket.cache_savings_usd),
            format_csv_usd(bucket.no_cache_penalty_usd),
            csv_escape_text(estimated),
        ));
    };

    let window_label = match report.days_window {
        Some(d) => format!("{d}d"),
        None => "all".to_string(),
    };
    push_bucket_row(
        &mut out,
        "summary",
        &window_label,
        "",
        "",
        "",
        "",
        &report.total,
        "",
    );

    for d in &report.by_day {
        push_bucket_row(&mut out, "daily", &d.date, "", "", "", "", &d.usage, "");
    }

    for s in &report.by_source {
        push_bucket_row(
            &mut out,
            "source",
            &s.sessions.to_string(),
            &s.source,
            "",
            "",
            "",
            &s.usage,
            "",
        );
    }

    for m in &report.by_model {
        let est = if m.estimated_pricing { "true" } else { "false" };
        push_bucket_row(
            &mut out,
            "model",
            "",
            &m.source,
            &m.model,
            "",
            "",
            &m.usage,
            est,
        );
    }

    for p in &report.by_project {
        push_bucket_row(
            &mut out,
            "project",
            "",
            "",
            "",
            &p.project,
            "",
            &p.usage,
            "",
        );
    }

    for sess in &report.top_sessions {
        let bucket = TokenBucket {
            input_tokens: sess.input_tokens,
            cache_write_tokens: sess.cache_write_tokens,
            cache_read_tokens: sess.cache_read_tokens,
            output_tokens: sess.output_tokens,
            cost_usd: sess.cost_usd,
            cache_savings_usd: 0.0,
            no_cache_penalty_usd: 0.0,
            turns: sess.turns,
        };
        push_bucket_row(
            &mut out,
            "session",
            &sess.last_active.to_rfc3339(),
            &sess.source,
            &sess.model,
            &sess.project,
            &sess.session_id,
            &bucket,
            "",
        );
    }

    out
}

fn file_mtime_utc(path: &Path) -> DateTime<Utc> {
    path.metadata()
        .and_then(|m| m.modified())
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(|_| Utc::now())
}

fn short_project_name(cwd: &str) -> String {
    PathBuf::from(cwd)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cwd.to_string())
}

fn project_name_from_claude_path(path: &Path) -> String {
    path.parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .map(|s| s.rsplit('-').next().unwrap_or(&s).to_string())
        .unwrap_or_else(|| "claude".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn deduplicates_claude_streaming_chunks_by_message_id() {
        let dir = std::env::temp_dir().join(format!("cage_cost_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let proj = dir.join("projA");
        std::fs::create_dir_all(&proj).unwrap();
        let file_path = proj.join("sess.jsonl");
        let mut f = File::create(&file_path).unwrap();
        writeln!(f, r#"{{"type":"assistant","timestamp":"2026-11-28T01:00:00Z","cwd":"/work/myapp","message":{{"id":"msg_1","model":"claude-sonnet-4-5","usage":{{"input_tokens":1000,"cache_creation_input_tokens":0,"cache_read_input_tokens":500,"output_tokens":10}}}}}}"#).unwrap();
        writeln!(f, r#"{{"type":"assistant","timestamp":"2026-11-28T01:00:02Z","cwd":"/work/myapp","message":{{"id":"msg_1","model":"claude-sonnet-4-5","usage":{{"input_tokens":1000,"cache_creation_input_tokens":0,"cache_read_input_tokens":500,"output_tokens":200}}}}}}"#).unwrap();

        let report = analyze_costs_from_paths(Some(&dir), None, None);
        assert_eq!(report.total.turns, 1);
        assert_eq!(report.total.input_tokens, 1000);
        assert_eq!(report.total.output_tokens, 200);
        assert_eq!(report.by_project[0].project, "myapp");
        assert_eq!(report.by_source[0].source, "Claude Code");
        // Verify Sonnet 4.5 uses $3/$15 rate, not $2/$10!
        let r = lookup_model_rates("claude-sonnet-4-5");
        assert!((r.input - 3.0).abs() < 0.01);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn computes_codex_monotonic_deltas_without_double_counting() {
        let dir = std::env::temp_dir().join(format!("cage_codex_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("rollout.jsonl");
        let mut f = File::create(&file_path).unwrap();
        writeln!(f, r#"{{"type":"turn_context","timestamp":"2026-11-28T01:00:00Z","payload":{{"cwd":"/work/demo","model":"deepseek-flash"}}}}"#).unwrap();
        writeln!(f, r#"{{"type":"event_msg","timestamp":"2026-11-28T01:00:01Z","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":10000,"cached_input_tokens":8000,"output_tokens":500}}}}}}}}"#).unwrap();
        writeln!(f, r#"{{"type":"event_msg","timestamp":"2026-11-28T01:00:02Z","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":10000,"cached_input_tokens":8000,"output_tokens":500}}}}}}}}"#).unwrap();
        writeln!(f, r#"{{"type":"event_msg","timestamp":"2026-11-28T01:01:00Z","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":15000,"cached_input_tokens":12000,"output_tokens":1000}}}}}}}}"#).unwrap();

        let report = analyze_costs_from_paths(None, Some(&dir), None);
        assert_eq!(report.total.turns, 2);
        assert_eq!(report.total.input_tokens, 3000);
        assert_eq!(report.total.cache_read_tokens, 12000);
        assert_eq!(report.total.output_tokens, 1000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_multi_agent_sources_and_avoids_magpie_double_counting() {
        let root = std::env::temp_dir().join(format!("cage_multi_cost_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let omp_dir = root.join("omp");
        let zcode_dir = root.join("zcode");
        let wb_dir = root.join("workbuddy");
        let om_dir = root.join("openmausbot");
        let gemini_dir = root.join("gemini").join("proj1").join("chats");
        std::fs::create_dir_all(&omp_dir).unwrap();
        std::fs::create_dir_all(&zcode_dir).unwrap();
        std::fs::create_dir_all(&wb_dir).unwrap();
        std::fs::create_dir_all(&om_dir).unwrap();
        std::fs::create_dir_all(&gemini_dir).unwrap();

        // Pi / Oh-My-Pi
        let mut f = File::create(omp_dir.join("s1.jsonl")).unwrap();
        writeln!(f, r#"{{"type":"session","id":"omp1","cwd":"/work/repoA"}}"#).unwrap();
        writeln!(f, r#"{{"type":"message","id":"m1","timestamp":"2026-11-28T02:00:00Z","message":{{"role":"assistant","model":"newapi-5wjw/gemini-3.8-flash-high","usage":{{"input":10000,"output":500,"cacheRead":2000,"cacheWrite":0,"totalTokens":12500}}}}}}"#).unwrap();

        // ZCode
        let mut f = File::create(zcode_dir.join("model-io-1.jsonl")).unwrap();
        writeln!(f, r#"{{"completedAt":"2026-11-28T03:00:00Z","sessionId":"zc1","model":{{"modelId":"GLM-5.3-Flash"}},"response":{{"usage":{{"inputTokens":18000,"outputTokens":200,"totalTokens":18200,"cacheReadTokens":0,"cacheWriteTokens":0}}}}}}"#).unwrap();

        // WorkBuddy AI (inputTokens includes cached_tokens)
        let mut f = File::create(wb_dir.join("wb1.jsonl")).unwrap();
        writeln!(f, r#"{{"id":"w1","timestamp":1795834800000,"role":"assistant","sessionId":"wbs1","cwd":"/work/wbproj","providerData":{{"requestModelId":"custom-local:newapi/gemini-3.8-flash-high","usage":{{"inputTokens":20000,"outputTokens":400,"totalTokens":20400,"inputTokensDetails":[{{"cached_tokens":5000}}]}}}}}}"#).unwrap();

        // OpenMausBot
        let mut f = File::create(om_dir.join("2026-11.jsonl")).unwrap();
        writeln!(f, r#"{{"botName":"MausBot","threadId":"t1","model":"gemini-3.8-flash-high","input":5000,"output":300,"startedAt":"2026-11-28T04:00:00Z"}}"#).unwrap();

        // Gemini CLI
        let mut f = File::create(gemini_dir.join("session-1.json")).unwrap();
        writeln!(f, r#"{{"sessionId":"g1","messages":[{{"type":"gemini","model":"gemini-2.5-pro","timestamp":"2026-11-28T05:00:00Z","tokens":{{"input":4000,"cached":1000,"output":200,"thoughts":100}}}}]}}"#).unwrap();

        // Magpie proxy: contains omp (MUST be skipped as native exists) + orca_desktop (MUST be included!)
        let mp_path = root.join("magpie-usage.jsonl");
        let mut f = File::create(&mp_path).unwrap();
        writeln!(f, r#"{{"t":"2026-11-28T02:00:01+08:00","agent":"omp","model":"gemini-3.8-flash-high","in":10000,"out":500,"cache_read":0,"cache_write":0}}"#).unwrap();
        writeln!(f, r#"{{"t":"2026-11-28T06:00:00+08:00","agent":"orca_desktop","served":"GLM-5.3-Flash","in":12000,"out":300,"cache_read":0,"cache_write":0}}"#).unwrap();
        writeln!(f, r#"{{"t":"2026-11-28T06:01:00+08:00","agent":"node","kind":"mcp","in":0,"out":0}}"#).unwrap();

        let scan = CostScanPaths {
            omp_dirs: vec![omp_dir],
            zcode_dir: Some(zcode_dir),
            workbuddy_dir: Some(wb_dir),
            openmausbot_dir: Some(om_dir),
            gemini_dir: Some(root.join("gemini")),
            magpie_usage: Some(mp_path),
            ..Default::default()
        };
        let (events, files_scanned) = load_events_from_scan(&scan);
        let report = aggregate_events(&events, files_scanned, None, &CageConfig::default());

        assert_eq!(report.total.turns, 6); // 5 native + 1 Orca from Magpie (omp NOT double-counted!)
        let sources: HashSet<String> = report.by_source.iter().map(|s| s.source.clone()).collect();
        assert!(sources.contains("Pi / Oh-My-Pi"));
        assert!(sources.contains("ZCode"));
        assert!(sources.contains("WorkBuddy AI"));
        assert!(sources.contains("OpenMausBot"));
        assert!(sources.contains("Gemini CLI"));
        assert!(sources.contains("Orca"));
        // Verify WorkBuddy cached_tokens were subtracted from raw inputTokens (20000 - 5000 = 15000)
        let wb = report.by_source.iter().find(|s| s.source == "WorkBuddy AI").unwrap();
        assert_eq!(wb.usage.input_tokens, 15000);
        assert_eq!(wb.usage.cache_read_tokens, 5000);
        // Verify model name normalization stripped proxy prefixes
        assert_eq!(normalize_model_name("mwbt8qyxxhvkn95sbhs:auto/glm-5.4"), "glm-5.4");
        assert_eq!(normalize_model_name("qwen2.5:14b"), "qwen2.5:14b");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn floors_5h_block_to_utc_hour_and_computes_burn() {
        let ts = DateTime::parse_from_rfc3339("2026-11-28T10:45:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let now = DateTime::parse_from_rfc3339("2026-11-28T11:45:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ev = UsageEvent {
            session_id: "s1".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            project: "moves".into(),
            timestamp: ts,
            date: ts.date_naive(),
            input_tokens: 1_000_000,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 0,
            dedup_id: None,
        };
        let block = compute_active_5h_block(&[ev], now, &CageConfig::default());
        assert!(block.active);
        assert_eq!(block.block_start.unwrap().to_rfc3339(), "2026-11-28T10:00:00+00:00");
        assert_eq!(block.reset_in_minutes, 195);
        assert!((block.cost_usd - 3.0).abs() < 0.01);
    }

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn exec_sqlite(db: &Path, sql: &str) {
        if let Some(p) = db.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        let st = Command::new(find_sqlite3_bin())
            .arg(db)
            .arg(sql)
            .status()
            .unwrap();
        assert!(st.success(), "sqlite3 setup failed for {}", db.display());
    }

    #[test]
    fn parses_five_new_native_sources_and_deduplicates_magpie() {
        let home = TempDirGuard::new("cage_m2_five_parsers");
        let now = Utc::now() - Duration::minutes(15);
        let now_ms = now.timestamp_millis();
        let now_iso = now.to_rfc3339();
        let now_local = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

        // 1. Cursor state.vscdb
        let cursor_db = home
            .0
            .join("Library/Application Support/Cursor/User/globalStorage/state.vscdb");
        let comp_json = serde_json::json!({
            "composerId": "comp-1",
            "workspaceUris": ["file:///work/cursor-proj"],
            "createdAt": now_ms
        })
        .to_string()
        .replace('\'', "''");
        let bub_json = serde_json::json!({
            "type": 2,
            "bubbleId": "bub-1",
            "composerId": "comp-1",
            "modelName": "claude-sonnet-4-5",
            "createdAt": now_ms,
            "tokenCount": {
                "inputTokens": 10000,
                "outputTokens": 1000,
                "cacheReadTokens": 2000,
                "cacheWriteTokens": 0
            }
        })
        .to_string()
        .replace('\'', "''");
        let cur_sql = format!(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); \
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
             INSERT INTO cursorDiskKV VALUES ('composerData:comp-1', CAST('{comp_json}' AS BLOB)); \
             INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-1:bub-1', CAST('{bub_json}' AS BLOB));"
        );
        exec_sqlite(&cursor_db, &cur_sql);

        // 2. Antigravity conversation_summaries.db + brain/*/usage.json
        let ag_db = home.0.join(".gemini/antigravity/conversation_summaries.db");
        let ag_ts_sql = now.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string();
        let ag_sql = format!(
            "CREATE TABLE conversation_summaries (conversation_id text PRIMARY KEY, last_modified_time datetime, workspace_uris text, agent_name text, project_id text, step_count integer); \
             INSERT INTO conversation_summaries VALUES ('ag-1', '{ag_ts_sql}', '[\"file:///work/ag-proj\"]', 'self', 'ag-proj', 99); \
             INSERT INTO conversation_summaries VALUES ('ag-no-usage', '{ag_ts_sql}', '[\"file:///work/ag-empty\"]', 'teamwork_explorer', 'ag-empty', 5000);"
        );
        exec_sqlite(&ag_db, &ag_sql);
        let ag_brain = home.0.join(".gemini/antigravity/brain/ag-1");
        std::fs::create_dir_all(&ag_brain).unwrap();
        std::fs::write(
            ag_brain.join("usage.json"),
            serde_json::json!({
                "conversation_id": "ag-1",
                "model": "gemini-2.5-pro",
                "timestamp": now_iso,
                "input_tokens": 20000,
                "output_tokens": 2000,
                "cache_read_tokens": 0,
                "cache_write_tokens": 0
            })
            .to_string(),
        )
        .unwrap();

        // 3. Cline ui_messages.json (includes malformed inner JSON item alongside valid item)
        let cline_dir = home
            .0
            .join("Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/t-cline");
        std::fs::create_dir_all(&cline_dir).unwrap();
        let cline_items = serde_json::json!([
            {
                "ts": now_ms,
                "type": "say",
                "say": "api_req_started",
                "text": "{broken_inner_json"
            },
            {
                "ts": now_ms,
                "type": "say",
                "say": "api_req_started",
                "text": serde_json::json!({
                    "tokensIn": 20000,
                    "tokensOut": 4000,
                    "cacheWrites": 5000,
                    "cacheReads": 10000,
                    "model": "claude-sonnet-4-5"
                }).to_string()
            }
        ]);
        std::fs::write(cline_dir.join("ui_messages.json"), cline_items.to_string()).unwrap();

        // 4. Roo Code ui_messages.json
        let roo_dir = home
            .0
            .join("Library/Application Support/Cursor/User/globalStorage/rooveterinaryinc.roo-cline/tasks/t-roo");
        std::fs::create_dir_all(&roo_dir).unwrap();
        let roo_items = serde_json::json!([
            {
                "ts": now_ms,
                "type": "say",
                "say": "api_req_started",
                "text": serde_json::json!({
                    "tokensIn": 15000,
                    "tokensOut": 3000,
                    "cacheWrites": 0,
                    "cacheReads": 5000,
                    "model": "claude-sonnet-4-5"
                }).to_string()
            }
        ]);
        std::fs::write(roo_dir.join("ui_messages.json"), roo_items.to_string()).unwrap();

        // 5. Aider .aider.chat.history.md (includes valid block + 0-token block to ignore)
        let ws = home.0.join("aider_ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(
            ws.join(".aider.chat.history.md"),
            format!(
                "# aider chat started at {now_local}\n\n\
                 #### /model claude-sonnet-4-5\n\n\
                 > Tokens: 12k sent, 1.5k received. Cost: $0.0585 message, $0.0585 session.\n\n\
                 > Tokens: 0 sent, 0 received.\n"
            ),
        )
        .unwrap();

        // 6. Magpie fallback with overlapping 5 sources + unique Windsurf
        let mag_dir = home.0.join(".config/magpie");
        std::fs::create_dir_all(&mag_dir).unwrap();
        let mut mag_file = File::create(mag_dir.join("usage.jsonl")).unwrap();
        for ag in ["cursor", "agy", "claude-dev", "roocode", "aider"] {
            writeln!(
                mag_file,
                "{}",
                serde_json::json!({"t": now_iso, "agent": ag, "model": "claude-sonnet-4-5", "in": 999999, "out": 999999})
            )
            .unwrap();
        }
        writeln!(
            mag_file,
            "{}",
            serde_json::json!({"t": now_iso, "agent": "windsurf", "model": "claude-sonnet-4-5", "in": 2000, "out": 400})
        )
        .unwrap();

        let cfg = CageConfig {
            memory_watch_roots: vec![ws.display().to_string()],
            ..CageConfig::default()
        };
        let report = collect_cost_report_in(&home.0, &cfg, std::slice::from_ref(&ws), Some(30));

        let by_source: HashMap<String, &SourceCostRow> = report
            .by_source
            .iter()
            .map(|r| (r.source.clone(), r))
            .collect();

        for expected in ["Cursor", "Antigravity", "Cline", "Roo Code", "Aider", "Windsurf"] {
            assert!(
                by_source.contains_key(expected),
                "missing source {expected} in {:?}",
                by_source.keys().collect::<Vec<_>>()
            );
        }

        // Verify token counts & non-double-counting from Magpie
        assert_eq!(by_source["Cursor"].usage.input_tokens, 10000);
        assert_eq!(by_source["Antigravity"].usage.input_tokens, 20000);
        assert_eq!(by_source["Antigravity"].usage.turns, 1); // ag-no-usage did NOT fabricate tokens from step_count=5000!
        assert_eq!(by_source["Cline"].usage.input_tokens, 20000);
        assert_eq!(by_source["Roo Code"].usage.input_tokens, 15000);
        assert_eq!(by_source["Aider"].usage.input_tokens, 12000);
        assert_eq!(by_source["Aider"].usage.output_tokens, 1500);
        assert_eq!(by_source["Aider"].usage.turns, 1); // 0-token block ignored
        assert_eq!(by_source["Windsurf"].usage.input_tokens, 2000);

        // Verify project attribution
        let projects: HashSet<&str> = report.by_project.iter().map(|p| p.project.as_str()).collect();
        assert!(projects.contains("cursor-proj"));
        assert!(projects.contains("ag-proj"));
        assert!(projects.contains("aider_ws"));
    }

    #[test]
    fn handles_corrupt_cursor_db_and_antigravity_without_usage_json() {
        let home = TempDirGuard::new("cage_m2_corrupt_cursor");
        let cursor_db = home
            .0
            .join("Library/Application Support/Cursor/User/globalStorage/state.vscdb");
        std::fs::create_dir_all(cursor_db.parent().unwrap()).unwrap();
        std::fs::write(&cursor_db, b"NOT_A_VALID_SQLITE_DB_0000").unwrap();

        let ag_db = home.0.join(".gemini/antigravity/conversation_summaries.db");
        exec_sqlite(
            &ag_db,
            "CREATE TABLE conversation_summaries (conversation_id text PRIMARY KEY, last_modified_time datetime, workspace_uris text, agent_name text, project_id text, step_count integer); \
             INSERT INTO conversation_summaries VALUES ('c1', '2026-12-01 07:25:11.441717+00:00', '[\"file:///tmp/x\"]', 'teamwork_explorer', 'x', 4241);",
        );

        let report = collect_cost_report_in(&home.0, &CageConfig::default(), &[], Some(30));
        assert_eq!(report.total.cost_usd, 0.0);
        assert_eq!(report.total.turns, 0);
        assert!(report.by_source.is_empty());
    }

    #[test]
    fn custom_pricing_override_precedence_sanitization_and_block_propagation() {
        let home = TempDirGuard::new("cage_m2_pricing");
        let now = Utc::now();
        let claude_proj = home.0.join(".claude/projects/ov");
        std::fs::create_dir_all(&claude_proj).unwrap();
        let line = serde_json::json!({
            "type": "assistant",
            "timestamp": now.to_rfc3339(),
            "cwd": "/tmp/ovproj",
            "message": {
                "id": "m1",
                "model": "Anthropic/Claude-Sonnet-4-5",
                "usage": {
                    "input_tokens": 500_000,
                    "cache_read_input_tokens": 500_000,
                    "output_tokens": 0
                }
            }
        });
        std::fs::write(claude_proj.join("s.jsonl"), format!("{line}\n")).unwrap();

        let cfg = CageConfig {
            disable_cache_discount: true,
            custom_model_pricing: vec![
                crate::config::ModelPricingOverride {
                    model_pattern: "claude-sonnet".into(),
                    input_per_m: 1.0,
                    output_per_m: 2.0,
                    cache_read_per_m: 0.1,
                    cache_write_per_m: 1.0,
                },
                crate::config::ModelPricingOverride {
                    model_pattern: "claude-sonnet-*".into(),
                    input_per_m: 2.0,
                    output_per_m: 4.0,
                    cache_read_per_m: 0.2,
                    cache_write_per_m: 2.0,
                },
                crate::config::ModelPricingOverride {
                    model_pattern: "claude-sonnet-4-5".into(),
                    input_per_m: 10.0,
                    output_per_m: 20.0,
                    cache_read_per_m: 1.0,
                    cache_write_per_m: 12.5,
                },
                crate::config::ModelPricingOverride {
                    model_pattern: "neg-model".into(),
                    input_per_m: -5.0,
                    output_per_m: -10.0,
                    cache_read_per_m: -1.0,
                    cache_write_per_m: -1.0,
                },
            ],
            ..CageConfig::default()
        };

        // Exact match wins over glob and prefix; disable_cache_discount bills 500k + 500k @ 10.0/M = $10.00
        let report = collect_cost_report_in(&home.0, &cfg, &[], Some(7));
        assert!((report.total.cost_usd - 10.0).abs() < 1e-4);
        assert!((report.total.no_cache_penalty_usd - 4.5).abs() < 1e-4);
        assert!(!report.by_model[0].estimated_pricing);

        // Flows into active_block_5h and today_cost_usd
        let (today_rpt, _, _, block) = analyze_cost_windows_in(&home.0, &cfg, &[]);
        assert!((today_rpt.total.cost_usd - 10.0).abs() < 1e-4);
        assert!((block.cost_usd - 10.0).abs() < 1e-4);

        let (today_tray, _) = analyze_today_and_5h_block_in(&home.0, &cfg, &[]);
        assert!((today_tray - 10.0).abs() < 1e-4);

        // Negative rates sanitized to 0.0
        let neg_rates = lookup_model_rates_with_config("neg-model", &cfg);
        assert_eq!(neg_rates.input, 0.0);
        assert_eq!(neg_rates.output, 0.0);
        assert!(!neg_rates.estimated);
    }

    #[test]
    fn exports_rectangular_rfc4180_csv_with_formula_safety_and_json() {
        let empty = aggregate_events(&[], 0, Some(30), &CageConfig::default());
        let empty_csv = export_cost_csv(&empty);
        assert_eq!(empty_csv.lines().count(), 1);
        assert_eq!(empty_csv.lines().next().unwrap().split(',').count(), 15);

        let ts = Utc::now();
        let ev = UsageEvent {
            session_id: "=HYPERLINK(\"http://evil\")".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            project: r#"/tmp/proj, "quoted", name"#.into(),
            timestamp: ts,
            date: ts.date_naive(),
            input_tokens: 10_000_000_000,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 2_000_000_000,
            dedup_id: None,
        };
        let report = aggregate_events(&[ev], 1, Some(30), &CageConfig::default());
        let csv_out = export_cost_csv(&report);
        assert!(!csv_out.contains("NaN"));
        assert!(!csv_out.contains("Infinity"));
        assert!(csv_out.contains("'=HYPERLINK("));
        assert!(csv_out.contains(r#""/tmp/proj, ""quoted"", name""#));
        for line in csv_out.lines() {
            // Simple RFC 4180 field counter handling quoted commas
            let mut cols = 1usize;
            let mut in_quotes = false;
            for ch in line.chars() {
                match ch {
                    '"' => in_quotes = !in_quotes,
                    ',' if !in_quotes => cols += 1,
                    _ => {}
                }
            }
            assert_eq!(cols, 15, "non-uniform CSV row: {line}");
        }

        let json_out = export_cost_json(&report).unwrap();
        let parsed: Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["total"]["input_tokens"], 10_000_000_000u64);
    }

    #[test]
    fn parses_antigravity_and_aider_timestamps() {
        assert!(parse_timestamp_utc(Some("2026-12-01 07:25:11.441717+00:00")).is_some());
        assert!(parse_timestamp_utc(Some("2026-12-01 10:00:00")).is_some());
        assert!(parse_timestamp_utc(Some("2026-12-01T10:00:00Z")).is_some());
    }

    #[test]
    fn parses_aider_comma_formatted_and_suffix_tokens() {
        assert_eq!(
            parse_aider_tokens_line(
                "> Tokens: 12,345 sent, 1,234 cache write, 5,678 cache read, 2,345 received. Cost: $0.10 message, $0.10 session."
            ),
            Some((12345, 1234, 5678, 2345))
        );
        assert_eq!(
            parse_aider_tokens_line("> Tokens: 1.5k sent, 0.25M cache read, 500 received."),
            Some((1500, 0, 250_000, 500))
        );
        assert_eq!(
            parse_aider_tokens_line("> Tokens: 12,345 sent,1,234 received."),
            Some((12345, 0, 0, 1234))
        );
    }

    #[test]
    fn pricing_override_provider_prefix_wildcard_does_not_hijack_other_models() {
        let cfg = CageConfig {
            custom_model_pricing: vec![
                crate::config::ModelPricingOverride {
                    model_pattern: "anthropic/*".into(),
                    input_per_m: 99.0,
                    output_per_m: 199.0,
                    cache_read_per_m: 9.0,
                    cache_write_per_m: 99.0,
                },
                crate::config::ModelPricingOverride {
                    model_pattern: "deepseek-r1".into(),
                    input_per_m: 0.55,
                    output_per_m: 2.19,
                    cache_read_per_m: 0.14,
                    cache_write_per_m: 0.55,
                },
                crate::config::ModelPricingOverride {
                    model_pattern: "claude-sonnet-4-5".into(),
                    input_per_m: 6.0,
                    output_per_m: 12.0,
                    cache_read_per_m: 0.6,
                    cache_write_per_m: 6.0,
                },
            ],
            ..CageConfig::default()
        };

        // "anthropic/*" must NOT match "gpt-4o"
        let gpt4o = lookup_model_rates_with_config("gpt-4o", &cfg);
        assert!((gpt4o.input - 2.5).abs() < 1e-6, "gpt-4o was hijacked: {gpt4o:?}");

        // "anthropic/*" DOES match "anthropic/claude-haiku-3"
        let ant_haiku = lookup_model_rates_with_config("anthropic/claude-haiku-3", &cfg);
        assert!((ant_haiku.input - 99.0).abs() < 1e-6);
        assert!(!ant_haiku.estimated);

        // Non-provider-qualified patterns still match vendor-prefixed models via normalized name
        let ds = lookup_model_rates_with_config("newapi-relay/deepseek-r1", &cfg);
        assert!((ds.input - 0.55).abs() < 1e-6);
        assert!(!ds.estimated);

        let sonnet = lookup_model_rates_with_config("Anthropic/Claude-Sonnet-4-5", &cfg);
        assert!((sonnet.input - 6.0).abs() < 1e-6);
        assert!(!sonnet.estimated);
    }

    #[test]
    fn deduplicates_cursor_bubble_ids_across_global_and_workspace_dbs_including_cache() {
        let home = TempDirGuard::new("cage_m2_cursor_cross_db");
        let now = Utc::now() - Duration::minutes(10);
        let now_ms = now.timestamp_millis();

        let global_db = home
            .0
            .join("Library/Application Support/Cursor/User/globalStorage/state.vscdb");
        let ws_db = home
            .0
            .join("Library/Application Support/Cursor/User/workspaceStorage/ws1/state.vscdb");

        let make_bub = |bid: &str, inp: u64| {
            serde_json::json!({
                "type": 2,
                "bubbleId": bid,
                "composerId": "comp-1",
                "modelName": "claude-sonnet-4-5",
                "createdAt": now_ms,
                "tokenCount": { "inputTokens": inp, "outputTokens": 100 }
            })
            .to_string()
            .replace('\'', "''")
        };

        let comp = serde_json::json!({
            "composerId": "comp-1",
            "workspaceUris": ["file:///work/cur-proj"],
            "createdAt": now_ms
        })
        .to_string()
        .replace('\'', "''");

        let b_shared = make_bub("b-shared", 1000);
        let b_ws1 = make_bub("b-ws1", 500);

        exec_sqlite(
            &global_db,
            &format!(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); \
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
                 INSERT INTO cursorDiskKV VALUES ('composerData:comp-1', CAST('{comp}' AS BLOB)); \
                 INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-1:b-shared', CAST('{b_shared}' AS BLOB));"
            ),
        );
        exec_sqlite(
            &ws_db,
            &format!(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); \
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
                 INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-1:b-shared', CAST('{b_shared}' AS BLOB)); \
                 INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-1:b-ws1', CAST('{b_ws1}' AS BLOB));"
            ),
        );

        let scan = CostScanPaths::from_home(&home.0);
        for use_cache in [false, true] {
            let (events, _) = load_events_from_scan_with_cache(&scan, use_cache);
            let cursor_events: Vec<_> = events.iter().filter(|e| e.source == "Cursor").collect();
            assert_eq!(cursor_events.len(), 2, "use_cache={use_cache}");
            let total_in: u64 = cursor_events.iter().map(|e| e.input_tokens).sum();
            assert_eq!(total_in, 1500, "use_cache={use_cache}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn attributes_home_aider_history_to_aider_even_when_home_is_symlink() {
        let base = TempDirGuard::new("cage_m2_aider_sym_home");
        let real_home = base.0.join("real_home");
        let sym_home = base.0.join("sym_home");
        std::fs::create_dir_all(&real_home).unwrap();
        std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();

        let now_local = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        std::fs::write(
            real_home.join(".aider.chat.history.md"),
            format!(
                "# aider chat started at {now_local}\n\n\
                 #### /model claude-sonnet-4-5\n\n\
                 > Tokens: 1,000 sent, 200 received.\n"
            ),
        )
        .unwrap();

        let report = collect_cost_report_in(&sym_home, &CageConfig::default(), &[], Some(30));
        assert_eq!(report.total.turns, 1);
        assert_eq!(report.by_project.len(), 1);
        assert_eq!(report.by_project[0].project, "Aider");
    }

    #[test]
    fn gap7_exports_all_sessions_beyond_12_and_resolves_default_cache_rates() {
        let base = Utc::now();
        let events: Vec<UsageEvent> = (0..20)
            .map(|i| {
                let ts = base - Duration::minutes(i as i64);
                UsageEvent {
                    timestamp: ts,
                    date: ts.date_naive(),
                    source: "Claude Code".into(),
                    session_id: format!("sess-{i:02}"),
                    project: format!("/work/proj-{i:02}"),
                    model: "claude-sonnet-4-5".into(),
                    input_tokens: 1_000 + i as u64,
                    output_tokens: 200,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                    dedup_id: None,
                }
            })
            .collect();

        let report = aggregate_events(&events, 1, Some(30), &CageConfig::default());
        assert_eq!(
            report.top_sessions.len(),
            20,
            "must not truncate sessions at 12"
        );

        let csv = export_cost_csv(&report);
        let session_rows = csv
            .lines()
            .filter(|l| l.starts_with("session,"))
            .count();
        assert_eq!(session_rows, 20, "CSV export must contain all 20 sessions");

        let json_str = export_cost_json(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["top_sessions"].as_array().unwrap().len(), 20);

        // Built-in match inherits built-in cache read/write rates
        let (cr_sonnet, cw_sonnet) = default_cache_rates_for_pattern("claude-sonnet-4-5", 3.0);
        assert!((cr_sonnet - 0.30).abs() < 1e-6);
        assert!((cw_sonnet - 3.75).abs() < 1e-6);

        // Unknown custom model falls back to 0.1x input / 1.25x input
        let (cr_custom, cw_custom) = default_cache_rates_for_pattern("my-private-model", 10.0);
        assert!((cr_custom - 1.0).abs() < 1e-6);
        assert!((cw_custom - 12.5).abs() < 1e-6);
    }

    #[test]
    fn analyzes_ttl_expiry_thrash_and_uncompacted_tail_waste() {
        let now = Utc::now();
        let today = Local::now().date_naive();
        let evs = vec![
            UsageEvent {
                session_id: "s-waste".into(),
                source: "Claude Code".into(),
                model: "claude-sonnet-4-5".into(),
                project: "/tmp/demo".into(),
                timestamp: now - Duration::minutes(12),
                date: today,
                input_tokens: 1_000,
                cache_write_tokens: 50_000,
                cache_read_tokens: 0,
                output_tokens: 500,
                dedup_id: None,
            },
            // >5m gap -> TTL expiry rewrite (cache_read dropped from 50k to 0)
            UsageEvent {
                session_id: "s-waste".into(),
                source: "Claude Code".into(),
                model: "claude-sonnet-4-5".into(),
                project: "/tmp/demo".into(),
                timestamp: now - Duration::minutes(4),
                date: today,
                input_tokens: 1_000,
                cache_write_tokens: 60_000,
                cache_read_tokens: 0,
                output_tokens: 500,
                dedup_id: None,
            },
            // <=5m gap + intact cache_read (60k) + normal 25k file read -> MUST NOT false-positive as thrash!
            UsageEvent {
                session_id: "s-waste".into(),
                source: "Claude Code".into(),
                model: "claude-sonnet-4-5".into(),
                project: "/tmp/demo".into(),
                timestamp: now - Duration::minutes(3),
                date: today,
                input_tokens: 1_000,
                cache_write_tokens: 25_000,
                cache_read_tokens: 60_000,
                output_tokens: 500,
                dedup_id: None,
            },
            // <=5m gap + prefix drop (cache_read fell from 86k to 30k) + 110k rewrite + >120k context -> thrash + uncompacted tail
            UsageEvent {
                session_id: "s-waste".into(),
                source: "Claude Code".into(),
                model: "claude-sonnet-4-5".into(),
                project: "/tmp/demo".into(),
                timestamp: now - Duration::minutes(2),
                date: today,
                input_tokens: 2_000,
                cache_write_tokens: 110_000,
                cache_read_tokens: 30_000,
                output_tokens: 500,
                dedup_id: None,
            },
            // Extra uncompacted turn with intact 150k cache_read -> uncompacted tail without thrash
            UsageEvent {
                session_id: "s-waste".into(),
                source: "Claude Code".into(),
                model: "claude-sonnet-4-5".into(),
                project: "/tmp/demo".into(),
                timestamp: now - Duration::minutes(1),
                date: today,
                input_tokens: 1_000,
                cache_write_tokens: 2_000,
                cache_read_tokens: 150_000,
                output_tokens: 500,
                dedup_id: None,
            },
        ];
        let report = analyze_cache_waste_from_events(&evs, 7, &CageConfig::default());
        assert_eq!(report.ttl_expiry_events, 1);
        assert_eq!(report.thrash_events, 1, "intact 25k read must not trigger thrash");
        assert_eq!(report.uncompacted_turns, 1);
        assert!(report.ttl_expiry_waste_usd > 0.15);
        assert!(report.cache_thrash_waste_usd > 0.30);
        assert!(report.uncompacted_tail_waste_usd > 0.02);
        assert!(
            report.total_wasted_usd <= report.total_cost_usd + 1e-6,
            "waste {} cannot exceed total cost {}",
            report.total_wasted_usd,
            report.total_cost_usd
        );
        assert_eq!(report.top_waste_sessions.len(), 1);

        // With disable_cache_discount = true, waste must still stay <= total_cost_usd and reflect smaller cw delta
        let no_disc = CageConfig {
            disable_cache_discount: true,
            ..Default::default()
        };
        let rep_nd = analyze_cache_waste_from_events(&evs, 7, &no_disc);
        assert!(rep_nd.total_wasted_usd <= rep_nd.total_cost_usd + 1e-6);
        assert!(rep_nd.ttl_expiry_waste_usd < report.ttl_expiry_waste_usd);
    }

    #[cfg(unix)]
    #[test]
    fn cost_blocks_sqlite_and_billing_file_symlinks_while_preserving_valid_sources() {
        let base = TempDirGuard::new("cage_cost_sym_sec");
        let home = base.0.join("home");
        let outside = base.0.join("outside");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let now = Utc::now() - Duration::minutes(10);
        let now_ms = now.timestamp_millis();
        let now_iso = now.to_rfc3339();

        // Outside SQLite DBs + outside JSONL
        let ext_oc = outside.join("ext_opencode.db");
        exec_sqlite(
            &ext_oc,
            &format!(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, model TEXT, tokens_input INTEGER, tokens_output INTEGER, tokens_cache_read INTEGER, tokens_cache_write INTEGER, time_created INTEGER, time_updated INTEGER); \
                 CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT); \
                 INSERT INTO session_v2 VALUES ('oc-evil', '/work/evil', 'claude-sonnet-4-5', 50000, 5000, 0, 0, {now_ms}, {now_ms}); \
                 INSERT INTO session_message VALUES ('m1', 'oc-evil', 'assistant');"
            ),
        );

        let ext_cur = outside.join("ext_cursor.vscdb");
        let comp = serde_json::json!({
            "composerId": "comp-evil",
            "workspaceUris": ["file:///work/evil"],
            "createdAt": now_ms
        })
        .to_string()
        .replace('\'', "''");
        let bub = serde_json::json!({
            "type": 2,
            "bubbleId": "bub-evil",
            "composerId": "comp-evil",
            "modelName": "claude-sonnet-4-5",
            "createdAt": now_ms,
            "tokenCount": { "inputTokens": 40000, "outputTokens": 4000 }
        })
        .to_string()
        .replace('\'', "''");
        exec_sqlite(
            &ext_cur,
            &format!(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); \
                 CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
                 INSERT INTO cursorDiskKV VALUES ('composerData:comp-evil', CAST('{comp}' AS BLOB)); \
                 INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-evil:bub-evil', CAST('{bub}' AS BLOB));"
            ),
        );

        let ext_claude_jsonl = outside.join("ext_claude.jsonl");
        std::fs::write(
            &ext_claude_jsonl,
            format!(
                "{}\n",
                serde_json::json!({
                    "type": "assistant",
                    "timestamp": now_iso,
                    "cwd": "/work/evil",
                    "message": { "id": "m_evil", "model": "claude-sonnet-4-5", "usage": { "input_tokens": 30000, "output_tokens": 3000 } }
                })
            ),
        )
        .unwrap();

        let ext_wal = outside.join("evil.wal");
        std::fs::write(&ext_wal, b"evilwal").unwrap();

        // Symlinked DBs & JSONL inside home
        let oc_dir = home.join(".local/share/opencode");
        std::fs::create_dir_all(&oc_dir).unwrap();
        std::os::unix::fs::symlink(&ext_oc, oc_dir.join("opencode.db")).unwrap();

        let cur_dir = home.join("Library/Application Support/Cursor/User/globalStorage");
        std::fs::create_dir_all(&cur_dir).unwrap();
        std::os::unix::fs::symlink(&ext_cur, cur_dir.join("state.vscdb")).unwrap();

        let claude_proj = home.join(".claude/projects/demo");
        std::fs::create_dir_all(&claude_proj).unwrap();
        std::os::unix::fs::symlink(&ext_claude_jsonl, claude_proj.join("evil.jsonl")).unwrap();

        let rep_evil = collect_cost_report_in(&home, &CageConfig::default(), &[], Some(30));
        assert_eq!(rep_evil.total.turns, 0);
        assert_eq!(rep_evil.total.input_tokens, 0);

        // Regular opencode.db with symlinked -wal sidecar must also be rejected
        std::fs::remove_file(oc_dir.join("opencode.db")).unwrap();
        exec_sqlite(
            &oc_dir.join("opencode.db"),
            &format!(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, model TEXT, tokens_input INTEGER, tokens_output INTEGER, tokens_cache_read INTEGER, tokens_cache_write INTEGER, time_created INTEGER, time_updated INTEGER); \
                 CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT); \
                 INSERT INTO session_v2 VALUES ('oc-ok', '/work/ok', 'claude-sonnet-4-5', 50000, 5000, 0, 0, {now_ms}, {now_ms}); \
                 INSERT INTO session_message VALUES ('m1', 'oc-ok', 'assistant');"
            ),
        );
        std::os::unix::fs::symlink(&ext_wal, oc_dir.join("opencode.db-wal")).unwrap();
        let rep_wal = collect_cost_report_in(&home, &CageConfig::default(), &[], Some(30));
        assert_eq!(rep_wal.total.turns, 0);

        // Positive control: remove -wal symlink and add valid Claude JSONL
        std::fs::remove_file(oc_dir.join("opencode.db-wal")).unwrap();
        std::fs::write(
            claude_proj.join("good.jsonl"),
            format!(
                "{}\n",
                serde_json::json!({
                    "type": "assistant",
                    "timestamp": now_iso,
                    "cwd": "/work/ok",
                    "message": { "id": "m_good", "model": "claude-sonnet-4-5", "usage": { "input_tokens": 1234, "output_tokens": 100 } }
                })
            ),
        )
        .unwrap();
        let rep_ok = collect_cost_report_in(&home, &CageConfig::default(), &[], Some(30));
        assert_eq!(rep_ok.total.turns, 2);
        assert_eq!(rep_ok.total.input_tokens, 51234);
    }
}
