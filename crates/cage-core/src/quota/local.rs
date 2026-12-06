use super::{
    compute_burn_rate_status, compute_burn_rate_status_with_elapsed, sanitize_pct,
    SubscriptionQuota,
};
use crate::config::CageConfig;
use crate::cost::{
    compute_active_5h_block, event_cost_usd_with_config, run_sqlite_json_checked, UsageEvent,
};
use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime};

type FileStamp = Option<(SystemTime, u64)>;
type CursorPlanStats = (FileStamp, FileStamp);
type CursorPlanCacheEntry = (Instant, CursorPlanStats, Option<String>);
static CURSOR_PLAN_CACHE: OnceLock<Mutex<HashMap<PathBuf, CursorPlanCacheEntry>>> = OnceLock::new();

pub(super) fn invalidate_cursor_plan_cache() {
    if let Some(cache) = CURSOR_PLAN_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.clear();
        }
    }
}

fn file_mtime_and_len(path: &Path) -> FileStamp {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

fn sqlite_db_and_wal_stats(db_path: &Path) -> CursorPlanStats {
    let db_stat = file_mtime_and_len(db_path);
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_stat = file_mtime_and_len(Path::new(&wal_os));
    (db_stat, wal_stat)
}

fn cached_cursor_membership_plan(db_path: &Path) -> Option<String> {
    const TTL: std::time::Duration = std::time::Duration::from_secs(30);
    let stats = sqlite_db_and_wal_stats(db_path);
    let cache = CURSOR_PLAN_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some((loaded_at, cached_stats, cached_plan)) = guard.get(db_path) {
            if loaded_at.elapsed() < TTL && *cached_stats == stats {
                return cached_plan.clone();
            }
        }
    }
    let rows = run_sqlite_json_checked(
        db_path,
        "SELECT CAST(value AS TEXT) AS val FROM ItemTable WHERE key = 'cursorAuth/stripeMembershipType' LIMIT 1",
    )?;
    let plan = rows
        .first()
        .and_then(|r| r.get("val"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_matches('"').to_string());
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 8 && !guard.contains_key(db_path) {
            guard.clear();
        }
        guard.insert(db_path.to_path_buf(), (Instant::now(), stats, plan.clone()));
    }
    plan
}

fn next_utc_monday_midnight(now: DateTime<Utc>) -> DateTime<Utc> {
    let days_ahead = match now.weekday().num_days_from_monday() {
        0 => 7,
        d => 7 - d,
    };
    let target_date = now.date_naive() + Duration::days(days_ahead as i64);
    Utc.from_utc_datetime(&target_date.and_hms_opt(0, 0, 0).unwrap_or_default())
}

pub(super) fn collect_local_window_quotas(
    events: &[UsageEvent],
    cfg: &CageConfig,
    now: DateTime<Utc>,
    has_live_claude_5h: bool,
) -> Vec<SubscriptionQuota> {
    let mut out = Vec::new();
    let block = compute_active_5h_block(events, now, cfg);
    let has_claude_events = events.iter().any(|e| e.source == "Claude Code");
    let has_claude_in_block = if block.active {
        block
            .block_start
            .map(|bs| {
                let be = block.block_end.unwrap_or(now);
                events
                    .iter()
                    .any(|e| e.source == "Claude Code" && e.timestamp >= bs && e.timestamp <= be)
            })
            .unwrap_or(false)
    } else {
        has_claude_events
    };

    if !has_live_claude_5h && (block.active || has_claude_events) {
        let limit = cfg.block_limit_usd.max(1.0);
        let effective_block_cost = if block.active { block.cost_usd } else { 0.0 };
        let used_pct = sanitize_pct((effective_block_cost / limit) * 100.0);
        let remaining_pct = sanitize_pct(100.0 - used_pct);
        let reset_at = block.block_end.unwrap_or(now);
        let reset_in_secs = if block.active {
            (reset_at - now).num_seconds().max(0) as u64
        } else {
            0
        };
        let burn_rate_status = if !block.active {
            "idle".to_string()
        } else if block.usd_per_hour.is_finite()
            && block.usd_per_hour > 0.0
            && block.cost_usd < limit
        {
            let eta_secs = ((limit - block.cost_usd) / block.usd_per_hour) * 3600.0;
            if eta_secs.is_finite() && eta_secs > 0.0 && eta_secs < (reset_in_secs as f64) {
                let eta_mins = ((eta_secs / 60.0).round() as u64).max(1);
                if block.status == "exceeds" {
                    format!("exceeds · ETA {eta_mins}m")
                } else if block.status == "warning" {
                    format!("warning · ETA {eta_mins}m")
                } else {
                    block.status.clone()
                }
            } else {
                block.status.clone()
            }
        } else {
            block.status.clone()
        };

        let provider = if has_claude_in_block {
            "Claude Code".to_string()
        } else {
            "Local 5h Block".to_string()
        };

        out.push(SubscriptionQuota {
            provider,
            plan: "Local 5h Block".to_string(),
            window_label: "5h".to_string(),
            used_pct,
            remaining_pct,
            reset_at_iso: reset_at.to_rfc3339(),
            reset_in_secs,
            burn_rate_status,
            source: "local_5h_block".to_string(),
        });
    }

    let cutoff_7d = now - Duration::days(7);
    let cost_7d: f64 = events
        .iter()
        .filter(|e| e.timestamp >= cutoff_7d && e.timestamp <= now)
        .map(|e| event_cost_usd_with_config(e, cfg).0)
        .sum();
    if cost_7d > 0.0 {
        let budget = cfg.monthly_budget_usd.max(1.0);
        let used_pct = sanitize_pct((cost_7d / budget) * 100.0);
        let remaining_pct = sanitize_pct(100.0 - used_pct);
        let reset_at = next_utc_monday_midnight(now);
        let reset_in_secs = (reset_at - now).num_seconds().max(0) as u64;
        let burn_rate_status =
            compute_burn_rate_status_with_elapsed(used_pct, 7 * 86_400, reset_in_secs);
        out.push(SubscriptionQuota {
            provider: "Local Budget".to_string(),
            plan: "7d Rolling".to_string(),
            window_label: "7d".to_string(),
            used_pct,
            remaining_pct,
            reset_at_iso: reset_at.to_rfc3339(),
            reset_in_secs,
            burn_rate_status,
            source: "local_7d_rolling".to_string(),
        });
    }

    out
}

pub(super) fn utc_month_bounds(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let year = now.year();
    let month = now.month();
    let start = Utc
        .with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .single()
        .unwrap_or(now);
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let end = Utc
        .with_ymd_and_hms(next_year, next_month, 1, 0, 0, 0)
        .single()
        .unwrap_or_else(|| start + Duration::days(30));
    (start, end)
}

pub(super) fn collect_cursor_local_quota(
    home: &Path,
    events: &[UsageEvent],
    cfg: &CageConfig,
    now: DateTime<Utc>,
) -> Option<SubscriptionQuota> {
    let db_path = [
        "Library/Application Support/Cursor/User/globalStorage/state.vscdb",
        ".config/Cursor/User/globalStorage/state.vscdb",
    ]
    .into_iter()
    .find_map(|rel| crate::system::resolve_confined_home_sqlite_db(home, Path::new(rel)))?;
    let plan = cached_cursor_membership_plan(&db_path)?;

    let (month_start, reset_at) = utc_month_bounds(now);
    let cursor_cost: f64 = events
        .iter()
        .filter(|e| e.source == "Cursor" && e.timestamp >= month_start && e.timestamp <= now)
        .map(|e| event_cost_usd_with_config(e, cfg).0)
        .sum();
    let budget = cfg.monthly_budget_usd.max(1.0);
    let used_pct = sanitize_pct((cursor_cost / budget) * 100.0);
    let remaining_pct = sanitize_pct(100.0 - used_pct);
    let reset_in_secs = (reset_at - now).num_seconds().max(0) as u64;
    let month_window_mins = ((reset_at - month_start).num_minutes().max(1)) as u64;
    let burn_rate_status = compute_burn_rate_status(used_pct, month_window_mins, reset_in_secs);

    Some(SubscriptionQuota {
        provider: "Cursor".to_string(),
        plan,
        window_label: "30d".to_string(),
        used_pct,
        remaining_pct,
        reset_at_iso: reset_at.to_rfc3339(),
        reset_in_secs,
        burn_rate_status,
        source: "cursor_state_db".to_string(),
    })
}
