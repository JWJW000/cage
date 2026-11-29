use crate::config::CageConfig;
use chrono::{DateTime, Duration, Local, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;
use walkdir::WalkDir;

#[derive(Clone)]
struct CachedJsonlFile {
    mtime: Option<SystemTime>,
    len: u64,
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
    pub by_model: Vec<ModelCostRow>,
    pub by_project: Vec<ProjectCostRow>,
    pub by_day: Vec<DailyCostRow>,
    pub top_sessions: Vec<SessionCostRow>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct ModelRates {
    input: f64,
    cache_write: f64,
    cache_read: f64,
    output: f64,
    estimated: bool,
}

#[derive(Debug, Clone)]
struct UsageEvent {
    session_id: String,
    source: String,
    model: String,
    project: String,
    timestamp: DateTime<Utc>,
    date: NaiveDate,
    input_tokens: u64,
    cache_write_tokens: u64,
    cache_read_tokens: u64,
    output_tokens: u64,
}

pub fn analyze_costs(days: Option<u32>) -> CostReport {
    let cfg = crate::config::load_config();
    let home = dirs::home_dir();
    let claude_root = home.as_ref().map(|h| h.join(".claude").join("projects"));
    let codex_root = home.as_ref().map(|h| h.join(".codex").join("sessions"));
    let (events, files_scanned) = load_all_events(claude_root.as_deref(), codex_root.as_deref());
    aggregate_events(&events, files_scanned, days, &cfg)
}

/// Single-pass offline scan returning (today, 7d, 30d, active 5h rolling session block).
pub fn analyze_cost_windows(cfg: &CageConfig) -> (CostReport, CostReport, CostReport, ActiveBlock5h) {
    let home = dirs::home_dir();
    let claude_root = home.as_ref().map(|h| h.join(".claude").join("projects"));
    let codex_root = home.as_ref().map(|h| h.join(".codex").join("sessions"));
    let (events, files_scanned) = load_all_events(claude_root.as_deref(), codex_root.as_deref());
    let today = aggregate_events(&events, files_scanned, Some(1), cfg);
    let d7 = aggregate_events(&events, files_scanned, Some(7), cfg);
    let d30 = aggregate_events(&events, files_scanned, Some(30), cfg);
    let block_5h = compute_active_5h_block(&events, Utc::now(), cfg);
    (today, d7, d30, block_5h)
}

pub fn analyze_costs_from_paths(
    claude_dir: Option<&Path>,
    codex_dir: Option<&Path>,
    days: Option<u32>,
) -> CostReport {
    let cfg = CageConfig::default();
    let (events, files_scanned) = load_all_events(claude_dir, codex_dir);
    aggregate_events(&events, files_scanned, days, &cfg)
}

fn load_all_events(claude_dir: Option<&Path>, codex_dir: Option<&Path>) -> (Vec<UsageEvent>, usize) {
    let mut events = Vec::new();
    let mut files_scanned = 0usize;
    let cache = JSONL_EVENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    let mut process_file = |p: &Path, is_claude: bool| {
        files_scanned += 1;
        let meta = std::fs::metadata(p).ok();
        let mtime = meta.as_ref().and_then(|m| m.modified().ok());
        let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);

        if let Ok(guard) = cache.lock() {
            if let Some(entry) = guard.get(p) {
                if entry.len == len && entry.mtime == mtime {
                    events.extend(entry.events.iter().cloned());
                    return;
                }
            }
        }

        let mut parsed = Vec::new();
        if is_claude {
            parse_claude_jsonl(p, &mut parsed);
        } else {
            parse_codex_jsonl(p, &mut parsed);
        }
        events.extend(parsed.iter().cloned());
        if let Ok(mut guard) = cache.lock() {
            guard.insert(
                p.to_path_buf(),
                CachedJsonlFile {
                    mtime,
                    len,
                    events: parsed,
                },
            );
        }
    };

    if let Some(dir) = claude_dir {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    process_file(p, true);
                }
            }
        }
    }

    if let Some(dir) = codex_dir {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    process_file(p, false);
                }
            }
        }
    }

    events.sort_by_key(|e| e.timestamp);
    (events, files_scanned)
}

fn event_cost_usd(ev: &UsageEvent, disable_cache_discount: bool) -> (f64, f64, f64, ModelRates) {
    let rates = lookup_model_rates(&ev.model);
    let effective_cache_read_rate = if disable_cache_discount {
        rates.input
    } else {
        rates.cache_read
    };
    let cost_usd = (ev.input_tokens as f64 * rates.input
        + ev.cache_write_tokens as f64 * rates.cache_write
        + ev.cache_read_tokens as f64 * effective_cache_read_rate
        + ev.output_tokens as f64 * rates.output)
        / 1_000_000.0;
    let cache_savings_usd = if disable_cache_discount {
        0.0
    } else {
        (ev.cache_read_tokens as f64 * (rates.input - rates.cache_read).max(0.0)) / 1_000_000.0
    };
    let no_cache_penalty_usd = if disable_cache_discount {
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
            event_cost_usd(ev, cfg.disable_cache_discount);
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
        let acc = sessions_map
            .entry(ev.session_id.clone())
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
        .map(|s| s.finalize())
        .collect();
    top_sessions.sort_by(|a, b| {
        b.cost_usd
            .partial_cmp(&a.cost_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    top_sessions.truncate(12);

    let mut notes = Vec::new();
    if files_scanned == 0 {
        notes.push("未检测到本地 Claude Code 或 Codex 会话日志。".to_string());
    }
    if has_estimated {
        notes.push("带 * 标记的模型按基准估算单价计算。".to_string());
    }

    CostReport {
        days_window: days,
        files_scanned,
        total,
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
    fn finalize(self) -> SessionCostRow {
        let denom = self.input_tokens + self.cache_write_tokens + self.cache_read_tokens;
        let cache_hit_pct = if denom > 0 {
            ((self.cache_read_tokens as f64 / denom as f64) * 100.0).round() as u8
        } else {
            0
        };
        let is_opus = self.model.to_ascii_lowercase().contains("opus");
        let thrash = self.turns >= 10
            && (self.cache_write_tokens as f64 / (self.cache_read_tokens as f64 + 1.0)) > 0.35;

        let (bloat_level, diagnosis_code) = if self.cache_read_tokens >= 25_000_000
            || self.latest_context_tokens >= 160_000
            || self.cost_usd >= if is_opus { 10.0 } else { 5.0 }
        {
            ("critical", "context_bloat")
        } else if thrash {
            ("warn", "cache_thrash")
        } else if self.cache_read_tokens >= 10_000_000
            || self.latest_context_tokens >= 100_000
            || self.cost_usd >= if is_opus { 4.0 } else { 2.0 }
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
fn compute_active_5h_block(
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
        let (c, _, _, _) = event_cost_usd(ev, cfg.disable_cache_discount);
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

fn parse_claude_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
    let fallback_project = project_name_from_claude_path(path);
    let file_session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "claude-session".into());
    let mut session_cwd: Option<String> = None;

    let mut dedup: HashMap<String, UsageEvent> = HashMap::new();

    for (line_idx, line) in reader.lines().map_while(std::result::Result::ok).enumerate() {
        if !line.contains("\"usage\"") && !line.contains("\"cwd\"") {
            continue;
        }
        let obj: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };

        if let Some(cwd) = obj.get("cwd").and_then(|v| v.as_str()) {
            if !cwd.is_empty() {
                session_cwd = Some(short_project_name(cwd));
            }
        }

        let msg = match obj.get("message").and_then(|v| v.as_object()) {
            Some(m) => m,
            None => continue,
        };
        let usage = match msg.get("usage").and_then(|v| v.as_object()) {
            Some(u) => u,
            None => continue,
        };

        let model = msg
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if model == "<synthetic>" || model.is_empty() {
            continue;
        }

        let input_tokens = usage.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_write_tokens = usage
            .get("cache_creation_input_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read_tokens = usage
            .get("cache_read_input_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = usage.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0);

        if input_tokens + cache_write_tokens + cache_read_tokens + output_tokens == 0 {
            continue;
        }

        let timestamp = parse_timestamp_utc(obj.get("timestamp").and_then(|v| v.as_str()))
            .unwrap_or_else(|| file_mtime_utc(path));
        let date = timestamp.with_timezone(&Local).date_naive();

        let key = msg
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("line-{line_idx}"));

        let session_id = obj
            .get("sessionId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| file_session_id.clone());

        let project = session_cwd
            .clone()
            .unwrap_or_else(|| fallback_project.clone());

        let candidate = UsageEvent {
            session_id,
            source: "Claude Code".to_string(),
            model: model.to_string(),
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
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

fn parse_codex_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
    let session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "codex-session".into());
    let mut cur_model = "codex-unknown".to_string();
    let mut cur_project = "codex".to_string();

    let mut prev_total_in = 0u64;
    let mut prev_total_cached = 0u64;
    let mut prev_total_out = 0u64;

    for line in reader.lines().map_while(std::result::Result::ok) {
        if !line.contains("token_count")
            && !line.contains("turn_context")
            && !line.contains("session_meta")
        {
            continue;
        }
        let obj: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let typ = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let payload = match obj.get("payload").and_then(|v| v.as_object()) {
            Some(p) => p,
            None => continue,
        };

        if typ == "session_meta" || typ == "turn_context" {
            if let Some(m) = payload.get("model").and_then(|v| v.as_str()) {
                if !m.is_empty() {
                    cur_model = m.to_string();
                }
            }
            if let Some(cwd) = payload.get("cwd").and_then(|v| v.as_str()) {
                if !cwd.is_empty() {
                    cur_project = short_project_name(cwd);
                }
            }
            continue;
        }

        if typ == "event_msg"
            && payload.get("type").and_then(|v| v.as_str()) == Some("token_count")
        {
            let total_usage = match payload
                .get("info")
                .and_then(|v| v.get("total_token_usage"))
                .and_then(|v| v.as_object())
            {
                Some(u) => u,
                None => continue,
            };

            let tot_in = total_usage
                .get("input_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let tot_cached = total_usage
                .get("cached_input_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let tot_out = total_usage
                .get("output_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);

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

            let timestamp = parse_timestamp_utc(obj.get("timestamp").and_then(|v| v.as_str()))
                .unwrap_or_else(|| file_mtime_utc(path));
            let date = timestamp.with_timezone(&Local).date_naive();

            out.push(UsageEvent {
                session_id: session_id.clone(),
                source: "Codex CLI".to_string(),
                model: cur_model.clone(),
                project: cur_project.clone(),
                timestamp,
                date,
                input_tokens: d_non_cached_in,
                cache_write_tokens: 0,
                cache_read_tokens: d_cached,
                output_tokens: d_out,
            });
        }
    }
}

fn lookup_model_rates(model: &str) -> ModelRates {
    let m = model.to_ascii_lowercase();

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

    if m.contains("gpt-5") || m.contains("codex-1") || m.contains("o3") {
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

    if m.contains("glm") && m.contains("flash") {
        return ModelRates { input: 0.10, cache_write: 0.10, cache_read: 0.02, output: 0.40, estimated: true };
    }
    if m.contains("glm") || m.contains("qwen") || m.contains("minimax") {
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

fn parse_timestamp_utc(ts: Option<&str>) -> Option<DateTime<Utc>> {
    let s = ts?;
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    None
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
        };
        let block = compute_active_5h_block(&[ev], now, &CageConfig::default());
        assert!(block.active);
        assert_eq!(block.block_start.unwrap().to_rfc3339(), "2026-11-28T10:00:00+00:00");
        assert_eq!(block.reset_in_minutes, 195);
        assert!((block.cost_usd - 3.0).abs() < 0.01);
    }
}
