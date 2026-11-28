use chrono::{DateTime, Duration, Local, NaiveDate};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenBucket {
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
    pub cache_savings_usd: f64,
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
pub struct CostReport {
    pub days_window: Option<u32>,
    pub files_scanned: usize,
    pub total: TokenBucket,
    pub by_model: Vec<ModelCostRow>,
    pub by_project: Vec<ProjectCostRow>,
    pub by_day: Vec<DailyCostRow>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct ModelRates {
    /// USD per 1M tokens
    input: f64,
    cache_write: f64,
    cache_read: f64,
    output: f64,
    estimated: bool,
}

#[derive(Debug, Clone)]
struct UsageEvent {
    source: String,
    model: String,
    project: String,
    date: NaiveDate,
    input_tokens: u64,
    cache_write_tokens: u64,
    cache_read_tokens: u64,
    output_tokens: u64,
}

/// Analyze offline local AI coding logs (Claude Code + Codex CLI) with zero API keys or network calls.
pub fn analyze_costs(days: Option<u32>) -> CostReport {
    let home = dirs::home_dir();
    let claude_root = home.as_ref().map(|h| h.join(".claude").join("projects"));
    let codex_root = home.as_ref().map(|h| h.join(".codex").join("sessions"));
    analyze_costs_from_paths(claude_root.as_deref(), codex_root.as_deref(), days)
}

/// Parse local AI logs ONCE and slice into (today, last 7 days, last 30 days) reports.
pub fn analyze_cost_windows() -> (CostReport, CostReport, CostReport) {
    let home = dirs::home_dir();
    let claude_root = home.as_ref().map(|h| h.join(".claude").join("projects"));
    let codex_root = home.as_ref().map(|h| h.join(".codex").join("sessions"));
    let (events, files_scanned) = load_all_events(claude_root.as_deref(), codex_root.as_deref());
    let today = aggregate_events(&events, files_scanned, Some(1));
    let d7 = aggregate_events(&events, files_scanned, Some(7));
    let d30 = aggregate_events(&events, files_scanned, Some(30));
    (today, d7, d30)
}

pub fn analyze_costs_from_paths(
    claude_dir: Option<&Path>,
    codex_dir: Option<&Path>,
    days: Option<u32>,
) -> CostReport {
    let (events, files_scanned) = load_all_events(claude_dir, codex_dir);
    aggregate_events(&events, files_scanned, days)
}

fn load_all_events(
    claude_dir: Option<&Path>,
    codex_dir: Option<&Path>,
) -> (Vec<UsageEvent>, usize) {
    let mut events = Vec::new();
    let mut files_scanned = 0usize;

    if let Some(dir) = claude_dir {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    files_scanned += 1;
                    parse_claude_jsonl(p, &mut events);
                }
            }
        }
    }

    if let Some(dir) = codex_dir {
        if dir.exists() {
            for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    files_scanned += 1;
                    parse_codex_jsonl(p, &mut events);
                }
            }
        }
    }

    (events, files_scanned)
}

fn aggregate_events(events: &[UsageEvent], files_scanned: usize, days: Option<u32>) -> CostReport {
    let cutoff: Option<NaiveDate> = days.map(|d| {
        let now = Local::now().date_naive();
        now - Duration::days(d.saturating_sub(1) as i64)
    });

    let mut total = TokenBucket::default();
    let mut by_model_map: HashMap<(String, String), (bool, TokenBucket)> = HashMap::new();
    let mut by_project_map: HashMap<String, TokenBucket> = HashMap::new();
    let mut by_day_map: BTreeMap<String, TokenBucket> = BTreeMap::new();
    let mut has_estimated = false;

    for ev in events {
        if let Some(min_date) = cutoff {
            if ev.date < min_date {
                continue;
            }
        }

        let rates = lookup_model_rates(&ev.model);
        if rates.estimated {
            has_estimated = true;
        }

        let cost_usd = (ev.input_tokens as f64 * rates.input
            + ev.cache_write_tokens as f64 * rates.cache_write
            + ev.cache_read_tokens as f64 * rates.cache_read
            + ev.output_tokens as f64 * rates.output)
            / 1_000_000.0;

        let cache_savings_usd =
            (ev.cache_read_tokens as f64 * (rates.input - rates.cache_read).max(0.0)) / 1_000_000.0;

        let bucket = TokenBucket {
            input_tokens: ev.input_tokens,
            cache_write_tokens: ev.cache_write_tokens,
            cache_read_tokens: ev.cache_read_tokens,
            output_tokens: ev.output_tokens,
            cost_usd,
            cache_savings_usd,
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

    let mut notes = Vec::new();
    if files_scanned == 0 {
        notes.push("No local Claude Code (~/.claude/projects) or Codex (~/.codex/sessions) logs found.".to_string());
    }
    if has_estimated {
        notes.push("Models marked with '*' used fallback list pricing (custom/relay model name).".to_string());
    }

    CostReport {
        days_window: days,
        files_scanned,
        total,
        by_model,
        by_project,
        by_day,
        notes,
    }
}

/// Claude Code JSONL writes multiple streaming rows sharing the same `message.id`.
/// Deduplicate by `message.id`, keeping the final/largest usage row per assistant message.
fn parse_claude_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
    let fallback_project = project_name_from_claude_path(path);
    let mut session_cwd: Option<String> = None;

    // Keyed by message.id (or synthetic line index if id is absent).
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

        let date = parse_timestamp_date(obj.get("timestamp").and_then(|v| v.as_str()))
            .unwrap_or_else(|| file_mtime_date(path));

        let key = msg
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("line-{line_idx}"));

        let project = session_cwd
            .clone()
            .unwrap_or_else(|| fallback_project.clone());

        let candidate = UsageEvent {
            source: "Claude Code".to_string(),
            model: model.to_string(),
            project,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
        };

        dedup
            .entry(key)
            .and_modify(|existing| {
                // Keep the row with higher output/total tokens (final streaming chunk).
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

/// Codex CLI logs cumulative `total_token_usage` snapshots inside `event_msg` (`token_count`).
/// Compute strictly positive monotonic deltas between snapshots so duplicated status ticks are never double-counted.
fn parse_codex_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reader = BufReader::new(file);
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

            let date = parse_timestamp_date(obj.get("timestamp").and_then(|v| v.as_str()))
                .unwrap_or_else(|| file_mtime_date(path));

            out.push(UsageEvent {
                source: "Codex CLI".to_string(),
                model: cur_model.clone(),
                project: cur_project.clone(),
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
    // Match explicit major version ("opus-5" / "opus 5") so "opus-4-5" / "sonnet-4-5" don't false-match "5".
    if m.contains("claude") && m.contains("opus") {
        if m.contains("opus-5") || m.contains("opus 5") || m.contains("opus5") {
            return ModelRates { input: 4.0, cache_write: 5.0, cache_read: 0.20, output: 20.0, estimated: false };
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

    // DeepSeek family
    if m.contains("deepseek") && m.contains("flash") {
        return ModelRates { input: 0.30, cache_write: 0.30, cache_read: 0.006, output: 1.20, estimated: false };
    }
    if m.contains("deepseek") && (m.contains("reasoner") || m.contains("r1") || m.contains("pro")) {
        return ModelRates { input: 0.55, cache_write: 0.55, cache_read: 0.14, output: 2.19, estimated: false };
    }
    if m.contains("deepseek") {
        return ModelRates { input: 0.27, cache_write: 0.27, cache_read: 0.07, output: 1.10, estimated: false };
    }

    // OpenAI GPT / o-series / Codex
    if m.contains("gpt-5") || m.contains("codex-1") || m.contains("o3") {
        return ModelRates { input: 2.0, cache_write: 2.0, cache_read: 0.50, output: 8.0, estimated: false };
    }
    if m.contains("o4-mini") || m.contains("gpt-4.1-mini") || m.contains("gpt-4o-mini") {
        return ModelRates { input: 0.40, cache_write: 0.40, cache_read: 0.10, output: 1.60, estimated: false };
    }
    if m.contains("gpt-4") {
        return ModelRates { input: 2.50, cache_write: 2.50, cache_read: 1.25, output: 10.0, estimated: false };
    }

    // Google Gemini
    if m.contains("gemini") && m.contains("flash") {
        return ModelRates { input: 0.15, cache_write: 0.15, cache_read: 0.0375, output: 0.60, estimated: false };
    }
    if m.contains("gemini") {
        return ModelRates { input: 1.25, cache_write: 1.25, cache_read: 0.31, output: 10.0, estimated: false };
    }

    // Zhipu GLM / Qwen / MiniMax Flash tiers
    if m.contains("glm") && m.contains("flash") {
        return ModelRates { input: 0.10, cache_write: 0.10, cache_read: 0.02, output: 0.40, estimated: true };
    }
    if m.contains("glm") || m.contains("qwen") || m.contains("minimax") {
        return ModelRates { input: 0.50, cache_write: 0.50, cache_read: 0.10, output: 2.00, estimated: true };
    }

    // Conservative fallback for unknown relay/custom models
    ModelRates {
        input: 1.0,
        cache_write: 1.25,
        cache_read: 0.10,
        output: 4.0,
        estimated: true,
    }
}

fn parse_timestamp_date(ts: Option<&str>) -> Option<NaiveDate> {
    let s = ts?;
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Local).date_naive());
    }
    if s.len() >= 10 {
        return NaiveDate::parse_from_str(&s[..10], "%Y-%m-%d").ok();
    }
    None
}

fn file_mtime_date(path: &Path) -> NaiveDate {
    path.metadata()
        .and_then(|m| m.modified())
        .map(|st| DateTime::<Local>::from(st).date_naive())
        .unwrap_or_else(|_| Local::now().date_naive())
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
        // Same message.id written twice during streaming — only the larger final row should count!
        writeln!(f, r#"{{"type":"assistant","timestamp":"2026-11-28T01:00:00Z","cwd":"/work/myapp","message":{{"id":"msg_1","model":"claude-sonnet-4-5","usage":{{"input_tokens":1000,"cache_creation_input_tokens":0,"cache_read_input_tokens":500,"output_tokens":10}}}}}}"#).unwrap();
        writeln!(f, r#"{{"type":"assistant","timestamp":"2026-11-28T01:00:02Z","cwd":"/work/myapp","message":{{"id":"msg_1","model":"claude-sonnet-4-5","usage":{{"input_tokens":1000,"cache_creation_input_tokens":0,"cache_read_input_tokens":500,"output_tokens":200}}}}}}"#).unwrap();

        let report = analyze_costs_from_paths(Some(&dir), None, None);
        assert_eq!(report.total.turns, 1);
        assert_eq!(report.total.input_tokens, 1000);
        assert_eq!(report.total.output_tokens, 200);
        assert_eq!(report.by_project[0].project, "myapp");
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
        // Duplicate snapshot (unchanged totals) must be ignored
        writeln!(f, r#"{{"type":"event_msg","timestamp":"2026-11-28T01:00:02Z","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":10000,"cached_input_tokens":8000,"output_tokens":500}}}}}}}}"#).unwrap();
        // Second turn
        writeln!(f, r#"{{"type":"event_msg","timestamp":"2026-11-28T01:01:00Z","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":15000,"cached_input_tokens":12000,"output_tokens":1000}}}}}}}}"#).unwrap();

        let report = analyze_costs_from_paths(None, Some(&dir), None);
        assert_eq!(report.total.turns, 2);
        assert_eq!(report.total.input_tokens, 3000); // (10000-8000) + (5000-4000)
        assert_eq!(report.total.cache_read_tokens, 12000);
        assert_eq!(report.total.output_tokens, 1000);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
