use super::pricing::lookup_model_rates_with_config;
use super::{
    load_usage_events_shared, ActiveBlock5h, CostReport, DailyCostRow, ModelCostRow, ModelRates,
    ProjectCostRow, SessionCostRow, SourceCostRow, TokenBucket, UsageEvent,
};
use crate::config::CageConfig;
use chrono::{DateTime, Duration, Local, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(super) const BLOCK_DURATION_MS: i64 = 5 * 60 * 60 * 1000;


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

pub(super) fn analyze_cache_waste_from_events(
    events: &[UsageEvent],
    days: u32,
    cfg: &CageConfig,
) -> CacheWasteReport {
    let today = Local::now().date_naive();
    let min_date = today
        .checked_sub_signed(Duration::days(days.saturating_sub(1) as i64))
        .unwrap_or(NaiveDate::MIN);
    let mut by_session: HashMap<(String, String), Vec<&UsageEvent>> = HashMap::new();
    let mut total_cost_usd = 0.0f64;
    let mut total_prompt_tokens = 0u64;
    let mut total_cache_read = 0u64;

    for ev in events {
        if ev.date < min_date || ev.date > today {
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


pub(crate) fn event_cost_usd_with_config(
    ev: &UsageEvent,
    cfg: &CageConfig,
) -> (f64, f64, f64, ModelRates) {
    let rates = lookup_model_rates_with_config(ev.raw_model.as_deref().unwrap_or(&ev.model), cfg);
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

pub(crate) fn aggregate_events(
    events: &[UsageEvent],
    files_scanned: usize,
    days: Option<u32>,
    cfg: &CageConfig,
) -> CostReport {
    let today = Local::now().date_naive();
    let cutoff: Option<NaiveDate> = days.map(|d| {
        today
            .checked_sub_signed(Duration::days(d.saturating_sub(1) as i64))
            .unwrap_or(NaiveDate::MIN)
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
            if ev.date < min_date || ev.date > today {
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
        m_entry.0 |= rates.estimated;
        m_entry.1.add(&bucket);

        by_project_map
            .entry(ev.project.clone())
            .or_default()
            .add(&bucket);

        by_day_map
            .entry(ev.date.format("%Y-%m-%d").to_string())
            .or_default()
            .add(&bucket);

        let turn_ctx = ev
            .input_tokens
            .saturating_add(ev.cache_write_tokens)
            .saturating_add(ev.cache_read_tokens);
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
        acc.turns = acc.turns.saturating_add(1);
        acc.input_tokens = acc.input_tokens.saturating_add(ev.input_tokens);
        acc.cache_write_tokens = acc.cache_write_tokens.saturating_add(ev.cache_write_tokens);
        acc.cache_read_tokens = acc.cache_read_tokens.saturating_add(ev.cache_read_tokens);
        acc.output_tokens = acc.output_tokens.saturating_add(ev.output_tokens);
        if cost_usd.is_finite() {
            acc.cost_usd += cost_usd;
        }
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

pub(super) struct SessionAcc {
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
        let denom = self
            .input_tokens
            .saturating_add(self.cache_write_tokens)
            .saturating_add(self.cache_read_tokens);
        let cache_hit_pct = if denom > 0 {
            (((self.cache_read_tokens as f64 / denom as f64) * 100.0)
                .round()
                .clamp(0.0, 100.0)) as u8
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

fn floor_to_utc_hour(ts_ms: i64) -> i64 {
    ts_ms - ts_ms.rem_euclid(3_600_000)
}

/// Aligns with `ccusage` 5-hour session block algorithm (`floor_to_utc_hour` + 5h cap).
pub(crate) fn compute_active_5h_block(
    events: &[UsageEvent],
    now: DateTime<Utc>,
    cfg: &CageConfig,
) -> ActiveBlock5h {
    let limit = cfg.block_limit_usd.max(0.0);
    let now_ms = now.timestamp_millis();

    // Build session blocks chronologically
    let mut cur_start_ms: Option<i64> = None;
    let mut cur_actual_start_ms: i64 = 0;
    let mut cur_last_ms: i64 = 0;
    let mut cur_events: Vec<&UsageEvent> = Vec::new();

    for ev in events {
        let ts_ms = ev.timestamp.timestamp_millis();
        if ts_ms > now_ms {
            continue;
        }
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

    const SPARKLINE_BUCKETS: usize = 10;
    const SPARKLINE_BUCKET_MS: i64 = 30 * 60 * 1000;
    let mut cost_usd = 0.0f64;
    let mut tokens = 0u64;
    let turns = cur_events.len() as u64;
    let mut sparkline = vec![0.0f64; SPARKLINE_BUCKETS];

    for ev in &cur_events {
        let (c, _, _, _) = event_cost_usd_with_config(ev, cfg);
        let offset_ms = (ev.timestamp.timestamp_millis() - start_ms).max(0);
        let idx = ((offset_ms / SPARKLINE_BUCKET_MS) as usize).min(SPARKLINE_BUCKETS - 1);
        if c.is_finite() {
            cost_usd += c;
            sparkline[idx] += c;
        }
        tokens = tokens
            .saturating_add(ev.input_tokens)
            .saturating_add(ev.cache_write_tokens)
            .saturating_add(ev.cache_read_tokens)
            .saturating_add(ev.output_tokens);
    }

    let elapsed_secs = ((now_ms.min(end_ms) - cur_actual_start_ms) / 1_000).max(0);
    let elapsed_min = ((elapsed_secs / 60).max(1)) as f64;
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

    let status = if !active || limit <= 0.0 {
        "ok"
    } else {
        let ratio = cost_usd / limit;
        if ratio >= 0.90 || (elapsed_secs >= 300 && projected_usd >= limit) {
            "exceeds"
        } else if ratio >= 0.70 {
            "warning"
        } else {
            "ok"
        }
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

