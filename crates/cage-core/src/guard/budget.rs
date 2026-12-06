use super::{GuardDecision, GuardVerdict};
use crate::config::CageConfig;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BudgetCacheSnapshot {
    updated_at_secs: i64,
    #[serde(default)]
    today_usd: f64,
    block_usd: f64,
    month_usd: f64,
}

pub(super) type BudgetCacheEntry = (std::time::Instant, f64, f64, f64);

pub(super) static BUDGET_BREAKER_CACHE: OnceLock<std::sync::Mutex<Option<BudgetCacheEntry>>> =
    OnceLock::new();

pub(super) fn budget_cache_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("budget-cache.json"))
}

/// Atomically persist the latest today, 5h rolling block, and 30d spend totals to
/// `~/.config/cage/budget-cache.json` so short-lived hook invocations stay sub-millisecond.
pub fn write_budget_cache_snapshot_full(today_usd: f64, block_usd: f64, month_usd: f64) {
    let now_secs = Utc::now().timestamp();
    if let Some(cache_path) = budget_cache_path() {
        let snap = BudgetCacheSnapshot {
            updated_at_secs: now_secs,
            today_usd,
            block_usd,
            month_usd,
        };
        if let Ok(json_str) = serde_json::to_string(&snap) {
            let _ = crate::config::write_private_atomic_file(&cache_path, json_str.as_bytes());
        }
    }
    if let Ok(mut g) = BUDGET_BREAKER_CACHE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        *g = Some((std::time::Instant::now(), today_usd, block_usd, month_usd));
    }
}

/// Backward-compatible wrapper persisting 5h block and 30d totals (preserves existing today_usd if cached).
pub fn write_budget_cache_snapshot(block_usd: f64, month_usd: f64) {
    let existing_today = BUDGET_BREAKER_CACHE
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.map(|(_, t, _, _)| t))
        .unwrap_or(0.0);
    write_budget_cache_snapshot_full(existing_today, block_usd, month_usd);
}

pub(super) fn cached_budget_spend_snapshot_full(cfg: &CageConfig) -> (f64, f64, f64) {
    if let Ok(g) = BUDGET_BREAKER_CACHE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        if let Some((ts, t, b, m)) = *g {
            if ts.elapsed() < std::time::Duration::from_secs(30) {
                return (t, b, m);
            }
        }
    }

    let now_secs = Utc::now().timestamp();
    if let Some(cache_path) = budget_cache_path() {
        if let Some(raw) = crate::system::read_file_capped_nofollow(&cache_path, 64 * 1024) {
            if let Ok(snap) = serde_json::from_str::<BudgetCacheSnapshot>(&raw) {
                let age = now_secs.abs_diff(snap.updated_at_secs);
                // Stale-while-revalidate: serve cache up to 180s old in <1ms so PreToolUse hooks
                // stay fast while bounding budget-breaker drift (Desktop 30s ticker & config writes refresh it).
                if age < 180 {
                    if let Ok(mut g) = BUDGET_BREAKER_CACHE
                        .get_or_init(|| std::sync::Mutex::new(None))
                        .lock()
                    {
                        *g = Some((
                            std::time::Instant::now(),
                            snap.today_usd,
                            snap.block_usd,
                            snap.month_usd,
                        ));
                    }
                    return (snap.today_usd, snap.block_usd, snap.month_usd);
                }
            }
        }
    }

    let (today, _, d30, block) = crate::cost::analyze_cost_windows(cfg);
    let today_usd = today.total.cost_usd;
    // Only count the 5h rolling block if it is currently active; expired blocks must not trigger next-day blocks.
    let active_block_usd = if block.active { block.cost_usd } else { 0.0 };
    let month_usd = d30.total.cost_usd;
    write_budget_cache_snapshot_full(today_usd, active_block_usd, month_usd);
    (today_usd, active_block_usd, month_usd)
}

pub(super) fn estimate_transcript_cost_usd(path: &Path, cfg: &CageConfig) -> Option<f64> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path).ok()?;
    let fd_meta = f.metadata().ok()?;
    if !fd_meta.is_file() {
        return None;
    }
    let len = fd_meta.len();
    const MAX_TAIL: u64 = 4 * 1024 * 1024;
    let mut head_prefix = String::new();
    if len > MAX_TAIL {
        let mut head_buf = Vec::new();
        let _ = f.by_ref().take(8 * 1024).read_to_end(&mut head_buf);
        head_prefix = String::from_utf8_lossy(&head_buf).into_owned();
        if f.seek(SeekFrom::End(-(MAX_TAIL as i64))).is_err() {
            return None;
        }
    }
    let mut buf = Vec::new();
    f.take(MAX_TAIL).read_to_end(&mut buf).ok()?;
    let tail_text = String::from_utf8_lossy(&buf);

    // Track last/max cost per Claude streaming `message.id` so early low-output chunks don't undercount cost.
    let mut claude_msg_costs: std::collections::HashMap<String, f64> =
        std::collections::HashMap::new();
    let mut unkeyed_usd = 0.0f64;
    let mut codex_max_usd = 0.0f64;
    let mut codex_model = "gpt-5-codex".to_string();

    for line in head_prefix.lines().chain(tail_text.lines()) {
        // Fast raw-string pre-filter before JSON deserialization on hot path.
        if !line.contains("\"usage\"")
            && !line.contains("token_count")
            && !line.contains("turn_context")
            && !line.contains("session_meta")
        {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if matches!(
            v.get("type").and_then(|s| s.as_str()),
            Some("turn_context" | "session_meta")
        ) {
            if let Some(m) = v
                .get("payload")
                .and_then(|p| p.get("model"))
                .and_then(|s| s.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                codex_model = m.to_string();
            }
            continue;
        }
        // Claude Code format
        if let Some(msg) = v.get("message") {
            if let Some(usage) = msg.get("usage") {
                let model = msg
                    .get("model")
                    .and_then(|s| s.as_str())
                    .unwrap_or("claude-sonnet-4-5");
                let inp = usage.get("input_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                let out = usage.get("output_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                let cr = usage
                    .get("cache_read_input_tokens")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(0);
                let cw = usage
                    .get("cache_creation_input_tokens")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(0);
                let rates = crate::cost::lookup_model_rates_with_config(model, cfg);
                let msg_cost = (inp as f64 * rates.input
                    + out as f64 * rates.output
                    + cr as f64
                        * if cfg.disable_cache_discount {
                            rates.input
                        } else {
                            rates.cache_read
                        }
                    + cw as f64 * rates.cache_write)
                    / 1_000_000.0;
                if let Some(id) = msg.get("id").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) {
                    let entry = claude_msg_costs.entry(id.to_string()).or_insert(0.0);
                    if msg_cost > *entry {
                        *entry = msg_cost;
                    }
                } else {
                    unkeyed_usd += msg_cost;
                }
            }
        } else if v.get("type").and_then(|s| s.as_str()) == Some("event_msg") {
            // Codex CLI token_count cumulative total
            if let Some(p) = v.get("payload") {
                if p.get("type").and_then(|s| s.as_str()) == Some("token_count") {
                    if let Some(tot) = p.get("info").and_then(|i| i.get("total_token_usage")) {
                        let inp = tot.get("input_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                        let cr = tot
                            .get("cached_input_tokens")
                            .and_then(|n| n.as_u64())
                            .unwrap_or(0);
                        let out = tot.get("output_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                        let uncached = inp.saturating_sub(cr);
                        let rates =
                            crate::cost::lookup_model_rates_with_config(&codex_model, cfg);
                        let snap = (uncached as f64 * rates.input
                            + cr as f64
                                * if cfg.disable_cache_discount {
                                    rates.input
                                } else {
                                    rates.cache_read
                                }
                            + out as f64 * rates.output)
                            / 1_000_000.0;
                        if snap > codex_max_usd {
                            codex_max_usd = snap;
                        }
                    }
                }
            }
        }
    }
    let total_usd = claude_msg_costs.values().sum::<f64>() + unkeyed_usd + codex_max_usd;
    if total_usd > 0.0 {
        Some(total_usd)
    } else {
        None
    }
}

/// Evaluate hook-level budget circuit-breaker rules against 5h rolling window and monthly caps.
pub fn evaluate_budget_circuit_breaker(
    cfg: &CageConfig,
    block_cost_usd: f64,
    monthly_cost_usd: f64,
) -> Option<GuardVerdict> {
    evaluate_budget_circuit_breaker_with_session(cfg, block_cost_usd, monthly_cost_usd, None)
}

/// Evaluate hook-level budget circuit-breaker rules including optional current-session spend threshold.
pub fn evaluate_budget_circuit_breaker_with_session(
    cfg: &CageConfig,
    block_cost_usd: f64,
    monthly_cost_usd: f64,
    session_cost_usd: Option<f64>,
) -> Option<GuardVerdict> {
    let mode = cfg.budget_guard_mode.trim().to_ascii_lowercase();
    if mode == "off" || mode.is_empty() {
        return None;
    }
    let decision = if mode == "block" {
        GuardDecision::Block
    } else {
        GuardDecision::Warn
    };
    if cfg.block_limit_usd > 0.0 && block_cost_usd >= cfg.block_limit_usd {
        return Some(GuardVerdict {
            decision,
            rule_id: Some("CAGE-BUDGET-5H".into()),
            reason: format!(
                "5 小时窗口消耗已达 ${block_cost_usd:.2} · 上限 ${:.2}，建议执行 /compact 或暂停新会话",
                cfg.block_limit_usd
            ),
            matched_excerpt: Some(format!("5h ${block_cost_usd:.2} / ${:.2}", cfg.block_limit_usd)),
        });
    }
    if cfg.monthly_budget_usd > 0.0 && monthly_cost_usd >= cfg.monthly_budget_usd {
        return Some(GuardVerdict {
            decision,
            rule_id: Some("CAGE-BUDGET-MONTH".into()),
            reason: format!(
                "30 天累计消耗已达 ${monthly_cost_usd:.2} · 月预算 ${:.2}，已触发预算熔断保护",
                cfg.monthly_budget_usd
            ),
            matched_excerpt: Some(format!(
                "30d ${monthly_cost_usd:.2} / ${:.2}",
                cfg.monthly_budget_usd
            )),
        });
    }
    if let Some(sess_usd) = session_cost_usd {
        if cfg.session_cost_warn_usd > 0.0 && sess_usd >= cfg.session_cost_warn_usd {
            return Some(GuardVerdict {
                decision: GuardDecision::Warn,
                rule_id: Some("CAGE-BUDGET-SESSION".into()),
                reason: format!(
                    "当前会话消耗已达 ${sess_usd:.2} · 单会话阈值 ${:.2}，建议执行 /compact 压缩上下文",
                    cfg.session_cost_warn_usd
                ),
                matched_excerpt: Some(format!(
                    "session ${sess_usd:.2} / ${:.2}",
                    cfg.session_cost_warn_usd
                )),
            });
        }
    }
    None
}
