mod local;
mod probes;

#[cfg(test)]
mod tests;

use self::local::{collect_cursor_local_quota, collect_local_window_quotas};
use self::probes::{parse_codex_rate_limits, probe_claude_oauth_direct};
use crate::config::CageConfig;
use crate::cost::{load_events_from_scan_with_cache, CostScanPaths, UsageEvent};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SubscriptionQuota {
    pub provider: String,
    pub plan: String,
    pub window_label: String,
    pub used_pct: f64,
    pub remaining_pct: f64,
    pub reset_at_iso: String,
    pub reset_in_secs: u64,
    pub burn_rate_status: String,
    pub source: String,
}

pub(super) fn sanitize_pct(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

pub(super) fn format_window_label(window_minutes: u64) -> String {
    match window_minutes {
        300 => "5h".to_string(),
        10080 => "7d".to_string(),
        m if m >= 1440 && m % 1440 == 0 => format!("{}d", m / 1440),
        m if m >= 60 && m % 60 == 0 => format!("{}h", m / 60),
        m => format!("{m}m"),
    }
}

pub(super) fn compute_burn_rate_status_with_elapsed(
    used_pct: f64,
    elapsed_secs: u64,
    reset_in_secs: u64,
) -> String {
    let pct = sanitize_pct(used_pct);

    let eta_mins = if pct > 1.0 && elapsed_secs >= 300 && reset_in_secs > 0 && pct < 100.0 {
        let rate_per_sec = pct / (elapsed_secs as f64);
        let secs_to_100 = (100.0 - pct) / rate_per_sec;
        if secs_to_100.is_finite() && secs_to_100 < (reset_in_secs as f64) {
            Some(((secs_to_100 / 60.0).round() as u64).max(1))
        } else {
            None
        }
    } else {
        None
    };

    if pct >= 90.0 {
        match eta_mins {
            Some(m) => format!("exceeds · ETA {m}m"),
            None => "exceeds".to_string(),
        }
    } else if pct >= 70.0 || eta_mins.is_some() {
        match eta_mins {
            Some(m) => format!("warning · ETA {m}m"),
            None => "warning".to_string(),
        }
    } else {
        "ok".to_string()
    }
}

pub(super) fn compute_burn_rate_status(
    used_pct: f64,
    window_minutes: u64,
    reset_in_secs: u64,
) -> String {
    let total_secs = window_minutes.saturating_mul(60);
    let elapsed_secs = total_secs.saturating_sub(reset_in_secs);
    compute_burn_rate_status_with_elapsed(used_pct, elapsed_secs, reset_in_secs)
}

static CLAUDE_OAUTH_QUOTA_CACHE: crate::cache::SingleFlightTtlCache<(
    PathBuf,
    Vec<SubscriptionQuota>,
)> = crate::cache::SingleFlightTtlCache::new();
static CODEX_RATE_LIMIT_CACHE: crate::cache::SingleFlightTtlCache<(
    PathBuf,
    Vec<SubscriptionQuota>,
)> = crate::cache::SingleFlightTtlCache::new();

fn window_minutes_from_label(label: &str) -> Option<u64> {
    let t = label.trim();
    if let Some(d) = t.strip_suffix('d').and_then(|s| s.parse::<u64>().ok()) {
        return Some(d.saturating_mul(1440));
    }
    if let Some(h) = t.strip_suffix('h').and_then(|s| s.parse::<u64>().ok()) {
        return Some(h.saturating_mul(60));
    }
    if let Some(m) = t.strip_suffix('m').and_then(|s| s.parse::<u64>().ok()) {
        return Some(m);
    }
    None
}

fn refresh_cached_quotas_for_now(items: &mut [SubscriptionQuota], now: DateTime<Utc>) {
    for q in items.iter_mut() {
        if let Ok(reset_dt) = DateTime::parse_from_rfc3339(&q.reset_at_iso) {
            let reset_in_secs = reset_dt
                .with_timezone(&Utc)
                .signed_duration_since(now)
                .num_seconds()
                .max(0) as u64;
            q.reset_in_secs = reset_in_secs;
            if let Some(window_mins) = window_minutes_from_label(&q.window_label) {
                q.burn_rate_status =
                    compute_burn_rate_status(q.used_pct, window_mins, reset_in_secs);
            }
        }
    }
}

pub fn invalidate_quota_cache() {
    CLAUDE_OAUTH_QUOTA_CACHE.invalidate();
    CODEX_RATE_LIMIT_CACHE.invalidate();
    local::invalidate_cursor_plan_cache();
}

pub fn collect_subscription_quotas(cfg: &CageConfig) -> Vec<SubscriptionQuota> {
    collect_subscription_quotas_cached(cfg, false)
}

/// Cached, single-flight quota collection:
/// - Reuses 5s TTL single-flight cache for Codex session rate limits (keyed by `$HOME`)
/// - Reuses 60s TTL single-flight cache for the Anthropic OAuth HTTPS probe (keyed by `$HOME`)
/// - Reuses shared 5s single-flight `UsageEvent` snapshot instead of duplicating the 17-tool disk scan
pub fn collect_subscription_quotas_cached(cfg: &CageConfig, force: bool) -> Vec<SubscriptionQuota> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    let now = Utc::now();
    let mut quotas = Vec::new();

    let (mut codex_quotas, mut live_claude, snap) = std::thread::scope(|s| {
        let h_codex = s.spawn(|| {
            let load = || (home.clone(), parse_codex_rate_limits(&home, now));
            let entry = CODEX_RATE_LIMIT_CACHE.get_or_load(
                std::time::Duration::from_secs(5),
                force,
                load,
            );
            if entry.0 != home {
                return CODEX_RATE_LIMIT_CACHE
                    .get_or_load(std::time::Duration::from_secs(5), true, load)
                    .1
                    .clone();
            }
            entry.1.clone()
        });
        let h_claude = s.spawn(|| {
            let load = || (home.clone(), probe_claude_oauth_direct(&home, now));
            let entry = CLAUDE_OAUTH_QUOTA_CACHE.get_or_load(
                std::time::Duration::from_secs(60),
                force,
                load,
            );
            if entry.0 != home {
                return CLAUDE_OAUTH_QUOTA_CACHE
                    .get_or_load(std::time::Duration::from_secs(60), true, load)
                    .1
                    .clone();
            }
            entry.1.clone()
        });
        let h_events = s.spawn(|| crate::cost::load_usage_events_shared(cfg, force));
        (
            h_codex.join().unwrap_or_default(),
            h_claude.join().unwrap_or_default(),
            h_events
                .join()
                .unwrap_or_else(|_| crate::cost::load_usage_events_shared(cfg, force)),
        )
    });

    refresh_cached_quotas_for_now(&mut codex_quotas, now);
    refresh_cached_quotas_for_now(&mut live_claude, now);

    quotas.extend(codex_quotas);
    let has_live_claude_5h = live_claude.iter().any(|q| q.window_label == "5h");
    quotas.extend(live_claude);

    quotas.extend(collect_local_window_quotas(
        &snap.events,
        cfg,
        now,
        has_live_claude_5h,
    ));

    if let Some(cursor_q) = collect_cursor_local_quota(&home, &snap.events, cfg, now) {
        quotas.push(cursor_q);
    }

    for q in &mut quotas {
        q.used_pct = sanitize_pct(q.used_pct);
        q.remaining_pct = sanitize_pct(q.remaining_pct);
    }

    quotas
}

pub(crate) fn collect_offline_quotas_from_events(
    home: &Path,
    events: &[UsageEvent],
    cfg: &CageConfig,
    now: DateTime<Utc>,
) -> Vec<SubscriptionQuota> {
    let mut quotas = parse_codex_rate_limits(home, now);
    quotas.extend(collect_local_window_quotas(events, cfg, now, false));
    if let Some(cursor_q) = collect_cursor_local_quota(home, events, cfg, now) {
        quotas.push(cursor_q);
    }
    for q in &mut quotas {
        q.used_pct = sanitize_pct(q.used_pct);
        q.remaining_pct = sanitize_pct(q.remaining_pct);
    }
    quotas
}

pub fn collect_subscription_quotas_in(
    home: &Path,
    cfg: &CageConfig,
    extra_roots: &[PathBuf],
    now: DateTime<Utc>,
    allow_network: bool,
) -> Vec<SubscriptionQuota> {
    let mut quotas = Vec::new();

    quotas.extend(parse_codex_rate_limits(home, now));

    let live_claude = if allow_network {
        probe_claude_oauth_direct(home, now)
    } else {
        Vec::new()
    };
    let has_live_claude_5h = live_claude.iter().any(|q| q.window_label == "5h");
    quotas.extend(live_claude);

    let scan = CostScanPaths::from_home_with_config(home, cfg, extra_roots);
    let (events, _) = load_events_from_scan_with_cache(&scan, true);
    quotas.extend(collect_local_window_quotas(
        &events,
        cfg,
        now,
        has_live_claude_5h,
    ));

    if let Some(cursor_q) = collect_cursor_local_quota(home, &events, cfg, now) {
        quotas.push(cursor_q);
    }

    for q in &mut quotas {
        q.used_pct = sanitize_pct(q.used_pct);
        q.remaining_pct = sanitize_pct(q.remaining_pct);
    }

    quotas
}
