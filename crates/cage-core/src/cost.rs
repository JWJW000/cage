use crate::config::CageConfig;
use chrono::{DateTime, Duration, Local, NaiveDate, TimeZone, Utc};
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
    let (events, files_scanned) = load_all_events_default();
    aggregate_events(&events, files_scanned, days, &cfg)
}

/// Single-pass offline scan returning (today, 7d, 30d, active 5h rolling session block).
pub fn analyze_cost_windows(cfg: &CageConfig) -> (CostReport, CostReport, CostReport, ActiveBlock5h) {
    let (events, files_scanned) = load_all_events_default();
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
    let scan = CostScanPaths {
        claude_dir: claude_dir.map(|p| p.to_path_buf()),
        codex_dir: codex_dir.map(|p| p.to_path_buf()),
        ..Default::default()
    };
    let (events, files_scanned) = load_events_from_scan(&scan);
    aggregate_events(&events, files_scanned, days, &cfg)
}

#[derive(Default)]
struct CostScanPaths {
    claude_dir: Option<PathBuf>,
    codex_dir: Option<PathBuf>,
    omp_dirs: Vec<PathBuf>,
    alma_dbs: Vec<PathBuf>,
    dsh_dir: Option<PathBuf>,
    cue_dir: Option<PathBuf>,
    zcode_dir: Option<PathBuf>,
    workbuddy_dir: Option<PathBuf>,
    openmausbot_dir: Option<PathBuf>,
    opencode_db: Option<PathBuf>,
    opencode_legacy_dir: Option<PathBuf>,
    gemini_dir: Option<PathBuf>,
    magpie_usage: Option<PathBuf>,
}

impl CostScanPaths {
    fn from_home(home: &Path) -> Self {
        let mut alma_dbs = vec![
            home.join("Library")
                .join("Application Support")
                .join("alma")
                .join("chat_threads.db"),
            home.join(".config").join("alma").join("chat_threads.db"),
            home.join(".local")
                .join("share")
                .join("alma")
                .join("chat_threads.db"),
        ];
        alma_dbs.retain(|p| p.exists());

        Self {
            claude_dir: Some(home.join(".claude").join("projects")),
            codex_dir: Some(home.join(".codex").join("sessions")),
            omp_dirs: vec![
                home.join(".omp").join("agent").join("sessions"),
                home.join(".pi").join("agent").join("sessions"),
            ],
            alma_dbs,
            dsh_dir: Some(home.join(".dsh").join("sessions")),
            cue_dir: Some(home.join(".cue-dsh").join("sessions")),
            zcode_dir: Some(home.join(".zcode").join("cli").join("rollout")),
            workbuddy_dir: Some(home.join(".workbuddy-ai").join("projects")),
            openmausbot_dir: Some(home.join(".openmausbot").join("usage")),
            opencode_db: Some(home.join(".local").join("share").join("opencode").join("opencode.db")),
            opencode_legacy_dir: Some(
                home.join(".local")
                    .join("share")
                    .join("opencode")
                    .join("storage")
                    .join("message"),
            ),
            gemini_dir: Some(home.join(".gemini").join("tmp")),
            magpie_usage: Some(home.join(".config").join("magpie").join("usage.jsonl")),
        }
    }
}

fn load_all_events_default() -> (Vec<UsageEvent>, usize) {
    let Some(home) = dirs::home_dir() else {
        return (Vec::new(), 0);
    };
    let scan = CostScanPaths::from_home(&home);
    load_events_from_scan(&scan)
}

fn cached_parse_file<F>(
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    p: &Path,
    extra_sidecar: Option<&Path>,
    parser: F,
) -> Vec<UsageEvent>
where
    F: FnOnce(&Path, &mut Vec<UsageEvent>),
{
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

fn load_events_from_scan(scan: &CostScanPaths) -> (Vec<UsageEvent>, usize) {
    let mut events = Vec::new();
    let mut files_scanned = 0usize;
    let cache = JSONL_EVENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    // 1. Claude Code (~/.claude/projects/**/*.jsonl)
    if let Some(dir) = scan.claude_dir.as_deref() {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, parse_claude_jsonl));
                }
            }
        }
    }

    // 2. Codex CLI (~/.codex/sessions/**/*.jsonl)
    if let Some(dir) = scan.codex_dir.as_deref() {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, parse_codex_jsonl));
                }
            }
        }
    }

    // 3. Pi / Oh-My-Pi (~/.omp/agent/sessions/**/*.jsonl, ~/.pi/agent/sessions/**/*.jsonl)
    for dir in &scan.omp_dirs {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, parse_omp_jsonl));
                }
            }
        }
    }

    // 4. Alma (SQLite chat_threads.db: usage_records + aux_usage_records)
    for db_path in &scan.alma_dbs {
        if db_path.is_file() {
            files_scanned += 1;
            let wal = PathBuf::from(format!("{}-wal", db_path.display()));
            events.extend(cached_parse_file(cache, db_path, Some(&wal), parse_alma_sqlite));
        }
    }

    // 5. DeepSeek Harness (~/.dsh/sessions/**/session*.jsonl[.zstd])
    if let Some(dir) = scan.dsh_dir.as_deref() {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if is_dsh_session_file(p) {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, |path, out| {
                        parse_dsh_session(path, "DeepSeek Harness", out);
                    }));
                }
            }
        }
    }

    // 6. Cue (~/.cue-dsh/sessions/**/session*.jsonl[.zstd])
    if let Some(dir) = scan.cue_dir.as_deref() {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if is_dsh_session_file(p) {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, |path, out| {
                        parse_dsh_session(path, "Cue", out);
                    }));
                }
            }
        }
    }

    // 7. ZCode (~/.zcode/cli/rollout/*.jsonl)
    if let Some(dir) = scan.zcode_dir.as_deref() {
        if dir.exists() {
            for entry in WalkDir::new(dir).max_depth(2).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, parse_zcode_jsonl));
                }
            }
        }
    }

    // 8. WorkBuddy AI (~/.workbuddy-ai/projects/**/*.jsonl)
    if let Some(dir) = scan.workbuddy_dir.as_deref() {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, parse_workbuddy_jsonl));
                }
            }
        }
    }

    // 9. OpenMausBot (~/.openmausbot/usage/*.jsonl — top-level turn summaries only, skip spans/)
    if let Some(dir) = scan.openmausbot_dir.as_deref() {
        if dir.exists() {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                        files_scanned += 1;
                        events.extend(cached_parse_file(cache, &p, None, parse_openmausbot_jsonl));
                    }
                }
            }
        }
    }

    // 10. OpenCode (SQLite opencode.db v2 + legacy storage/message/*.json v1)
    if let Some(db_path) = scan.opencode_db.as_deref() {
        if db_path.is_file() {
            files_scanned += 1;
            let wal = PathBuf::from(format!("{}-wal", db_path.display()));
            events.extend(cached_parse_file(cache, db_path, Some(&wal), parse_opencode_sqlite));
        }
    }
    if let Some(dir) = scan.opencode_legacy_dir.as_deref() {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("json") {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, parse_opencode_legacy_json));
                }
            }
        }
    }

    // 11. Gemini CLI (~/.gemini/tmp/**/chats/session-*.json)
    if let Some(dir) = scan.gemini_dir.as_deref() {
        if dir.exists() {
            for entry in WalkDir::new(dir).max_depth(4).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                let is_chat_json = p.extension().and_then(|s| s.to_str()) == Some("json")
                    && p.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()) == Some("chats");
                if is_chat_json {
                    files_scanned += 1;
                    events.extend(cached_parse_file(cache, p, None, parse_gemini_cli_json));
                }
            }
        }
    }

    // 12. Magpie router fallback (~/.config/magpie/usage.jsonl)
    // Only include agents NOT already covered by native parsers above so we NEVER double-count!
    if let Some(mp_path) = scan.magpie_usage.as_deref() {
        if mp_path.is_file() {
            let native_sources: HashSet<String> = events.iter().map(|e| e.source.clone()).collect();
            files_scanned += 1;
            let meta = std::fs::metadata(mp_path).ok();
            let mtime = meta.as_ref().and_then(|m| m.modified().ok());
            let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let mut hit = false;
            if let Ok(guard) = cache.lock() {
                if let Some(entry) = guard.get(mp_path) {
                    if entry.len == len && entry.mtime == mtime {
                        events.extend(
                            entry
                                .events
                                .iter()
                                .filter(|e| !native_sources.contains(&e.source))
                                .cloned(),
                        );
                        hit = true;
                    }
                }
            }
            if !hit {
                let mut parsed = Vec::new();
                parse_magpie_usage_jsonl(mp_path, &mut parsed);
                events.extend(
                    parsed
                        .iter()
                        .filter(|e| !native_sources.contains(&e.source))
                        .cloned(),
                );
                if let Ok(mut guard) = cache.lock() {
                    guard.insert(
                        mp_path.to_path_buf(),
                        CachedJsonlFile {
                            mtime,
                            len,
                            extra_mtime: None,
                            extra_len: 0,
                            events: parsed,
                        },
                    );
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
            model: normalize_model_name(model),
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
                model: normalize_model_name(&cur_model),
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

fn run_sqlite_json(db_path: &Path, sql: &str) -> Vec<Value> {
    let out = match Command::new(find_sqlite3_bin())
        .arg("-readonly")
        .arg("-json")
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

fn parse_any_timestamp_utc(v: Option<&Value>, fallback_path: &Path) -> DateTime<Utc> {
    if let Some(val) = v {
        if let Some(s) = val.as_str() {
            if let Some(dt) = parse_timestamp_utc(Some(s)) {
                return dt;
            }
            if let Ok(n) = s.trim().parse::<i64>() {
                if let Some(dt) = epoch_to_utc(n) {
                    return dt;
                }
            }
        } else if let Some(n) = val.as_i64() {
            if let Some(dt) = epoch_to_utc(n) {
                return dt;
            }
        } else if let Some(f) = val.as_f64() {
            if let Some(dt) = epoch_to_utc(f as i64) {
                return dt;
            }
        }
    }
    file_mtime_utc(fallback_path)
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
        });
    }
}

fn parse_opencode_sqlite(db_path: &Path, out: &mut Vec<UsageEvent>) {
    let sql = "SELECT id, directory, model, tokens_input, tokens_output, tokens_cache_read, \
               tokens_cache_write, time_updated, time_created \
               FROM session_v2 \
               WHERE (COALESCE(tokens_input,0) + COALESCE(tokens_output,0) + \
                      COALESCE(tokens_cache_read,0) + COALESCE(tokens_cache_write,0)) > 0";
    for row in run_sqlite_json(db_path, sql) {
        let input_tokens = row.get("tokens_input").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = row.get("tokens_output").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = row.get("tokens_cache_read").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_write = row.get("tokens_cache_write").and_then(|v| v.as_u64()).unwrap_or(0);
        if input_tokens + output + cache_read + cache_write == 0 {
            continue;
        }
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

        out.push(UsageEvent {
            session_id,
            source: "OpenCode".to_string(),
            model: normalize_model_name(&model_raw),
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
        });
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
    });
}

fn parse_gemini_cli_json(path: &Path, out: &mut Vec<UsageEvent>) {
    let Ok(txt) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(obj) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    let Some(messages) = obj.get("messages").and_then(|v| v.as_array()) else {
        return;
    };
    let session_id = obj
        .get("sessionId")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            path.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "gemini-session".into())
        });
    let project = obj
        .get("projectHash")
        .and_then(|v| v.as_str())
        .map(|s| format!("gemini-{}", &s[..s.len().min(8)]))
        .unwrap_or_else(|| "Gemini CLI".into());

    for msg in messages {
        if msg.get("type").and_then(|v| v.as_str()) != Some("gemini") {
            continue;
        }
        let Some(tokens) = msg.get("tokens").and_then(|v| v.as_object()) else {
            continue;
        };
        let raw_in = tokens.get("input").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = tokens.get("cached").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = tokens.get("output").and_then(|v| v.as_u64()).unwrap_or(0)
            + tokens.get("thoughts").and_then(|v| v.as_u64()).unwrap_or(0);
        let input_tokens = raw_in.saturating_sub(cache_read);
        if input_tokens + cache_read + output == 0 {
            continue;
        }
        let model = msg
            .get("model")
            .and_then(|v| v.as_str())
            .map(normalize_model_name)
            .unwrap_or_else(|| "gemini-2.5-pro".into());
        let timestamp = parse_any_timestamp_utc(msg.get("timestamp"), path);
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
        "antigravity" => "Antigravity",
        "aider" => "Aider",
        "cline" => "Cline",
        "roo" | "roo-code" => "Roo Code",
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
        });
    }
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
        };
        let block = compute_active_5h_block(&[ev], now, &CageConfig::default());
        assert!(block.active);
        assert_eq!(block.block_start.unwrap().to_rfc3339(), "2026-11-28T10:00:00+00:00");
        assert_eq!(block.reset_in_minutes, 195);
        assert!((block.cost_usd - 3.0).abs() < 0.01);
    }
}
