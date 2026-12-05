use crate::config::CageConfig;
use crate::cost::{
    compute_active_5h_block, event_cost_usd_with_config, load_events_from_scan_with_cache,
    parse_any_timestamp_utc, parse_optional_timestamp_value_utc, parse_timestamp_utc,
    run_sqlite_json, CostScanPaths, UsageEvent,
};
use crate::system::{open_regular_nofollow, read_file_capped_nofollow, read_stream_bounded};
use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use walkdir::WalkDir;

const MAX_CODEX_WALK_ENTRIES: usize = 4096;
const MAX_CODEX_TAIL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CODEX_LINE_BYTES: usize = 1024 * 1024;
const MAX_CLAUDE_CREDS_BYTES: usize = 64 * 1024;
const MAX_CLAUDE_TOKEN_LEN: usize = 4096;
const MAX_CLAUDE_USAGE_STDOUT_BYTES: usize = 256 * 1024;
const MAX_CLAUDE_USAGE_STDERR_BYTES: usize = 16 * 1024;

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

fn sanitize_pct(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn format_window_label(window_minutes: u64) -> String {
    match window_minutes {
        300 => "5h".to_string(),
        10080 => "7d".to_string(),
        m if m >= 1440 && m % 1440 == 0 => format!("{}d", m / 1440),
        m if m >= 60 && m % 60 == 0 => format!("{}h", m / 60),
        m => format!("{m}m"),
    }
}

fn compute_burn_rate_status_with_elapsed(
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

fn compute_burn_rate_status(used_pct: f64, window_minutes: u64, reset_in_secs: u64) -> String {
    let total_secs = window_minutes.saturating_mul(60);
    let elapsed_secs = total_secs.saturating_sub(reset_in_secs);
    compute_burn_rate_status_with_elapsed(used_pct, elapsed_secs, reset_in_secs)
}

fn parse_codex_rate_limits(home: &Path, now: DateTime<Utc>) -> Vec<SubscriptionQuota> {
    let Some(sessions_dir) = crate::system::confined_non_symlink_under(
        home,
        &home.join(".codex").join("sessions"),
        true,
    ) else {
        return Vec::new();
    };

    let mut files: Vec<(std::time::SystemTime, PathBuf)> = WalkDir::new(&sessions_dir)
        .follow_links(false)
        .max_depth(6)
        .into_iter()
        .take(MAX_CODEX_WALK_ENTRIES)
        .filter_map(|e| e.ok())
        .filter(|e| {
            !e.file_type().is_symlink()
                && e.file_type().is_file()
                && e.path().extension().and_then(|s| s.to_str()) == Some("jsonl")
                && crate::system::confined_non_symlink_under(&sessions_dir, e.path(), false)
                    .is_some()
        })
        .map(|e| {
            let mtime = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            (mtime, e.path().to_path_buf())
        })
        .collect();

    files.sort_by_key(|a| std::cmp::Reverse(a.0));

    let mut best_event: Option<(
        DateTime<Utc>,
        std::time::SystemTime,
        serde_json::Map<String, Value>,
    )> = None;

    for (file_mtime, path) in files.into_iter().take(25) {
        let Some(mut file) = open_regular_nofollow(&path) else {
            continue;
        };
        let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut reader = if file_len > MAX_CODEX_TAIL_BYTES {
            let seek_to = file_len.saturating_sub(MAX_CODEX_TAIL_BYTES);
            let _ = file.seek(SeekFrom::Start(seek_to));
            let mut r = BufReader::new(file.take(MAX_CODEX_TAIL_BYTES));
            let mut discard = Vec::new();
            let _ = crate::transcripts::read_bounded_line(&mut r, &mut discard, MAX_CODEX_LINE_BYTES);
            r
        } else {
            BufReader::new(file.take(MAX_CODEX_TAIL_BYTES))
        };
        let mut line_buf = Vec::new();
        while let Ok(Some(within_limit)) =
            crate::transcripts::read_bounded_line(&mut reader, &mut line_buf, MAX_CODEX_LINE_BYTES)
        {
            if !within_limit {
                continue;
            }
            let Ok(line) = std::str::from_utf8(&line_buf) else {
                continue;
            };
            if !line.contains("\"rate_limits\"") {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if obj.get("type").and_then(|v| v.as_str()) != Some("event_msg") {
                continue;
            }
            let Some(payload) = obj.get("payload").and_then(|v| v.as_object()) else {
                continue;
            };
            if payload.get("type").and_then(|v| v.as_str()) != Some("token_count") {
                continue;
            }
            let Some(rl) = payload.get("rate_limits").and_then(|v| v.as_object()) else {
                continue;
            };

            let has_valid_window = ["primary", "secondary"].iter().any(|k| {
                rl.get(*k)
                    .and_then(|w| w.as_object())
                    .and_then(|w| w.get("used_percent"))
                    .and_then(|v| v.as_f64())
                    .map(|v| v.is_finite())
                    .unwrap_or(false)
            });
            if !has_valid_window {
                continue;
            }

            let ev_ts = parse_any_timestamp_utc(obj.get("timestamp"), &path);
            let replace = best_event
                .as_ref()
                .map(|(best_ts, best_mtime, _)| {
                    ev_ts > *best_ts || (ev_ts == *best_ts && file_mtime >= *best_mtime)
                })
                .unwrap_or(true);
            if replace {
                best_event = Some((ev_ts, file_mtime, rl.clone()));
            }
        }
    }

    let Some((ev_ts, _, rl)) = best_event else {
        return Vec::new();
    };

    let plan = rl
        .get("plan_type")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Codex")
        .to_string();

    let mut out = Vec::new();
    for (key, default_mins) in [("primary", 300u64), ("secondary", 10080u64)] {
        let Some(win) = rl.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        let Some(raw_used) = win.get("used_percent").and_then(|v| v.as_f64()) else {
            continue;
        };
        if !raw_used.is_finite() {
            continue;
        }
        let used_pct = sanitize_pct(raw_used);
        let remaining_pct = sanitize_pct(100.0 - used_pct);

        let window_minutes = win
            .get("window_minutes")
            .and_then(|v| v.as_u64())
            .filter(|m| *m > 0)
            .unwrap_or(default_mins);
        let window_label = format_window_label(window_minutes);

        let reset_at = if let Some(dt) = win
            .get("resets_at")
            .filter(|v| !v.is_null())
            .and_then(|v| parse_optional_timestamp_value_utc(Some(v)))
        {
            dt
        } else if let Some(ris) = win
            .get("resets_in_seconds")
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite())
        {
            if ris < 0.0 {
                ev_ts.min(now)
            } else {
                let max_reset_secs: f64 = 10.0 * 365.0 * 86_400.0;
                let secs = ris.round().clamp(0.0, max_reset_secs) as i64;
                Duration::try_seconds(secs)
                    .and_then(|d| ev_ts.checked_add_signed(d))
                    .unwrap_or(ev_ts)
            }
        } else {
            let mins = window_minutes.min(525_600 * 10) as i64;
            Duration::try_minutes(mins)
                .and_then(|d| ev_ts.checked_add_signed(d))
                .unwrap_or(ev_ts)
        };

        let reset_in_secs = (reset_at - now).num_seconds().max(0) as u64;
        let burn_rate_status = compute_burn_rate_status(used_pct, window_minutes, reset_in_secs);

        out.push(SubscriptionQuota {
            provider: "Codex CLI".to_string(),
            plan: plan.clone(),
            window_label,
            used_pct,
            remaining_pct,
            reset_at_iso: reset_at.to_rfc3339(),
            reset_in_secs,
            burn_rate_status,
            source: "codex_session_jsonl".to_string(),
        });
    }

    out
}

pub(crate) fn sanitize_claude_oauth_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() || trimmed.len() > MAX_CLAUDE_TOKEN_LEN {
        return None;
    }
    if trimmed.chars().any(|c| {
        !c.is_ascii()
            || c.is_ascii_control()
            || c.is_ascii_whitespace()
            || matches!(c, '"' | '\\')
    }) {
        return None;
    }
    Some(trimmed.to_string())
}

pub(crate) fn build_claude_oauth_curl_config(raw_token: &str) -> Option<String> {
    let safe_token = sanitize_claude_oauth_token(raw_token)?;
    let mut cfg = String::new();
    cfg.push_str("url = \"https://api.anthropic.com/api/oauth/usage\"\n");
    cfg.push_str("header = \"Accept: application/json\"\n");
    cfg.push_str("header = \"User-Agent: cage-cli\"\n");
    cfg.push_str("header = \"anthropic-beta: oauth-2025-04-20\"\n");
    cfg.push_str(&format!("header = \"Authorization: Bearer {safe_token}\"\n"));
    Some(cfg)
}

fn probe_claude_oauth_direct(home: &Path, now: DateTime<Utc>) -> Vec<SubscriptionQuota> {
    let Some(creds_path) = crate::system::confined_non_symlink_under(
        home,
        &home.join(".claude").join(".credentials.json"),
        false,
    ) else {
        return Vec::new();
    };
    let Some(txt) = read_file_capped_nofollow(&creds_path, MAX_CLAUDE_CREDS_BYTES) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&txt) else {
        return Vec::new();
    };
    let Some(oauth) = val.get("claudeAiOauth").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let Some(raw_token) = oauth.get("accessToken").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    if let Some(exp_ms) = oauth.get("expiresAt").and_then(|v| v.as_i64()) {
        if exp_ms > 0 && exp_ms < now.timestamp_millis() {
            return Vec::new();
        }
    }
    let Some(cfg_stdin) = build_claude_oauth_curl_config(raw_token) else {
        return Vec::new();
    };

    let mut cmd = Command::new("/usr/bin/curl");
    cmd.arg("-q")
        .arg("-g")
        .arg("--noproxy")
        .arg("*")
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--max-filesize")
        .arg(MAX_CLAUDE_USAGE_STDOUT_BYTES.to_string())
        .arg("-sS")
        .arg("--connect-timeout")
        .arg("2")
        .arg("--max-time")
        .arg("3")
        .arg("-K")
        .arg("-")
        .arg("-w")
        .arg("\n__HTTP_STATUS__:%{http_code}")
        .env_remove("CURL_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::system::clear_proxy_env(&mut cmd);
    let Ok(mut child) = cmd.spawn() else {
        return Vec::new();
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg_stdin.as_bytes());
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        stdout_pipe
            .map(|p| read_stream_bounded(p, MAX_CLAUDE_USAGE_STDOUT_BYTES))
            .unwrap_or_else(|| (Vec::new(), false))
    });
    let err_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|p| read_stream_bounded(p, MAX_CLAUDE_USAGE_STDERR_BYTES))
            .unwrap_or_else(|| (Vec::new(), false))
    });
    let Ok(status) = child.wait() else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = out_handle.join();
        let _ = err_handle.join();
        return Vec::new();
    };
    let (stdout_bytes, stdout_exceeded) = out_handle.join().unwrap_or_else(|_| (Vec::new(), true));
    let _ = err_handle.join();
    if !status.success() || stdout_exceeded {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&stdout_bytes);
    let Some((body, status_str)) = raw.rsplit_once("\n__HTTP_STATUS__:") else {
        return Vec::new();
    };
    if status_str.trim() != "200" {
        return Vec::new();
    }
    let plan = oauth
        .get("subscriptionType")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Claude");

    let mut out = parse_claude_oauth_usage_json(body, now);
    for q in &mut out {
        q.plan = plan.to_string();
    }
    out
}

pub(crate) fn parse_claude_oauth_usage_json(
    body: &str,
    now: DateTime<Utc>,
) -> Vec<SubscriptionQuota> {
    let Ok(resp) = serde_json::from_str::<Value>(body.trim()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (key, label, mins) in [
        ("five_hour", "5h", 300u64),
        ("seven_day", "7d", 10080u64),
    ] {
        let Some(win) = resp.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        let Some(util) = win.get("utilization").and_then(|v| v.as_f64()) else {
            continue;
        };
        if !util.is_finite() {
            continue;
        }
        let used_pct = sanitize_pct(util);
        let remaining_pct = sanitize_pct(100.0 - used_pct);
        let reset_at = win
            .get("resets_at")
            .and_then(|v| v.as_str())
            .and_then(|s| parse_timestamp_utc(Some(s)))
            .unwrap_or_else(|| now + Duration::minutes(mins as i64));
        let reset_in_secs = (reset_at - now).num_seconds().max(0) as u64;
        let burn_rate_status = compute_burn_rate_status(used_pct, mins, reset_in_secs);

        out.push(SubscriptionQuota {
            provider: "Claude Code".to_string(),
            plan: "Claude".to_string(),
            window_label: label.to_string(),
            used_pct,
            remaining_pct,
            reset_at_iso: reset_at.to_rfc3339(),
            reset_in_secs,
            burn_rate_status,
            source: "anthropic_oauth".to_string(),
        });
    }
    out
}

fn next_utc_monday_midnight(now: DateTime<Utc>) -> DateTime<Utc> {
    let days_ahead = match now.weekday().num_days_from_monday() {
        0 => 7,
        d => 7 - d,
    };
    let target_date = now.date_naive() + Duration::days(days_ahead as i64);
    Utc.from_utc_datetime(&target_date.and_hms_opt(0, 0, 0).unwrap_or_default())
}

fn collect_local_window_quotas(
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
        } else if block.usd_per_hour.is_finite() && block.usd_per_hour > 0.0 && block.cost_usd < limit {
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

fn utc_month_bounds(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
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

fn collect_cursor_local_quota(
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
    let rows = run_sqlite_json(
        &db_path,
        "SELECT CAST(value AS TEXT) AS val FROM ItemTable WHERE key = 'cursorAuth/stripeMembershipType' LIMIT 1",
    );
    let plan = rows
        .first()
        .and_then(|r| r.get("val"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_matches('"').to_string())?;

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

static CLAUDE_OAUTH_QUOTA_CACHE: crate::cache::SingleFlightTtlCache<Vec<SubscriptionQuota>> =
    crate::cache::SingleFlightTtlCache::new();
static CODEX_RATE_LIMIT_CACHE: crate::cache::SingleFlightTtlCache<Vec<SubscriptionQuota>> =
    crate::cache::SingleFlightTtlCache::new();

pub fn invalidate_quota_cache() {
    CLAUDE_OAUTH_QUOTA_CACHE.invalidate();
    CODEX_RATE_LIMIT_CACHE.invalidate();
}

pub fn collect_subscription_quotas(cfg: &CageConfig) -> Vec<SubscriptionQuota> {
    collect_subscription_quotas_cached(cfg, false)
}

/// Cached, single-flight quota collection:
/// - Reuses 5s TTL single-flight cache for Codex session rate limits
/// - Reuses 60s TTL single-flight cache for the Anthropic OAuth HTTPS probe (avoiding repeated `/usr/bin/curl` on 8s/20s ticks)
/// - Reuses shared 5s single-flight `UsageEvent` snapshot instead of duplicating the 17-tool disk scan
pub fn collect_subscription_quotas_cached(cfg: &CageConfig, force: bool) -> Vec<SubscriptionQuota> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    let now = Utc::now();
    let mut quotas = Vec::new();

    let codex_quotas = (*CODEX_RATE_LIMIT_CACHE.get_or_load(
        std::time::Duration::from_secs(5),
        force,
        || parse_codex_rate_limits(&home, now),
    ))
    .clone();
    quotas.extend(codex_quotas);

    let live_claude = (*CLAUDE_OAUTH_QUOTA_CACHE.get_or_load(
        std::time::Duration::from_secs(60),
        force,
        || probe_claude_oauth_direct(&home, now),
    ))
    .clone();
    let has_live_claude_5h = live_claude.iter().any(|q| q.window_label == "5h");
    quotas.extend(live_claude);

    let snap = crate::cost::load_usage_events_shared(cfg, force);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempHome {
        path: PathBuf,
    }

    impl TempHome {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self { path: p }
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parses_codex_rate_limits_primary_and_secondary_and_countdown() {
        let home = TempHome::new("cage_quota_codex");
        let sess_dir = home.path.join(".codex/sessions/2026/12/01");
        std::fs::create_dir_all(&sess_dir).unwrap();
        let file_path = sess_dir.join("rollout-1.jsonl");
        let ev_ts = "2026-12-01T10:00:00Z";
        let line = serde_json::json!({
            "type": "event_msg",
            "timestamp": ev_ts,
            "payload": {
                "type": "token_count",
                "info": {
                    "total_token_usage": {
                        "input_tokens": 10000,
                        "cached_input_tokens": 0,
                        "output_tokens": 1000
                    }
                },
                "rate_limits": {
                    "plan_type": "plus",
                    "primary": { "used_percent": 35.0, "resets_in_seconds": 7200, "window_minutes": 300 },
                    "secondary": { "used_percent": 18.0, "resets_in_seconds": 86400, "window_minutes": 10080 }
                }
            }
        });
        std::fs::write(&file_path, format!("{line}\n")).unwrap();

        let now = DateTime::parse_from_rfc3339("2026-12-01T10:10:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let quotas = collect_subscription_quotas_in(
            &home.path,
            &CageConfig::default(),
            &[],
            now,
            false,
        );
        let codex: Vec<_> = quotas
            .iter()
            .filter(|q| q.provider == "Codex CLI")
            .collect();
        assert_eq!(codex.len(), 2);
        assert_eq!(codex[0].window_label, "5h");
        assert_eq!(codex[0].plan, "plus");
        assert!((codex[0].used_pct - 35.0).abs() < 0.01);
        assert!((codex[0].remaining_pct - 65.0).abs() < 0.01);
        // 7200s from 10:00:00 minus 600s elapsed at 10:10:00 = 6600s
        assert_eq!(codex[0].reset_in_secs, 6600);

        assert_eq!(codex[1].window_label, "7d");
        assert!((codex[1].used_pct - 18.0).abs() < 0.01);
        assert_eq!(codex[1].reset_in_secs, 85800);
    }

    #[test]
    fn skips_corrupt_codex_rate_limits_and_clamps_expired_resets() {
        let home = TempHome::new("cage_quota_corrupt");
        let sess_dir = home.path.join(".codex/sessions/2026/12/01");
        std::fs::create_dir_all(&sess_dir).unwrap();
        let bad_line = serde_json::json!({
            "type": "event_msg",
            "timestamp": "2026-12-01T08:00:00Z",
            "payload": {
                "type": "token_count",
                "rate_limits": { "unexpected_field": "corrupt", "primary": { "used_percent": "bad" } }
            }
        });
        std::fs::write(sess_dir.join("bad.jsonl"), format!("{bad_line}\n")).unwrap();

        let now = DateTime::parse_from_rfc3339("2026-12-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let quotas = collect_subscription_quotas_in(
            &home.path,
            &CageConfig::default(),
            &[],
            now,
            false,
        );
        assert!(quotas.iter().all(|q| q.provider != "Codex CLI"));

        // Expired reset_at clamps reset_in_secs to 0
        let expired_line = serde_json::json!({
            "type": "event_msg",
            "timestamp": "2026-12-01T08:00:00Z",
            "payload": {
                "type": "token_count",
                "rate_limits": {
                    "primary": { "used_percent": 95.0, "resets_at": "2026-12-01T09:00:00Z", "window_minutes": 300 }
                }
            }
        });
        std::fs::write(sess_dir.join("expired.jsonl"), format!("{expired_line}\n")).unwrap();
        let quotas2 = collect_subscription_quotas_in(
            &home.path,
            &CageConfig::default(),
            &[],
            now,
            false,
        );
        let codex_exp = quotas2.iter().find(|q| q.provider == "Codex CLI").unwrap();
        assert_eq!(codex_exp.reset_in_secs, 0);
        assert!(codex_exp.burn_rate_status.starts_with("exceeds"));
    }

    #[test]
    fn computes_local_5h_and_7d_rolling_quotas_with_burn_eta() {
        let home = TempHome::new("cage_quota_local");
        let claude_proj = home.path.join(".claude/projects/demo");
        std::fs::create_dir_all(&claude_proj).unwrap();
        // 1M input @ $3/M = $3.00 at 09:30Z, queried at 10:30Z with block_limit_usd = 4.0 -> 75% (warning)
        let ev_line = serde_json::json!({
            "type": "assistant",
            "timestamp": "2026-12-01T09:30:00Z",
            "cwd": "/tmp/demo",
            "message": {
                "id": "m1",
                "model": "claude-sonnet-4-5",
                "usage": { "input_tokens": 1_000_000, "output_tokens": 0 }
            }
        });
        std::fs::write(claude_proj.join("s1.jsonl"), format!("{ev_line}\n")).unwrap();

        let cfg = CageConfig {
            block_limit_usd: 4.0,
            monthly_budget_usd: 10.0,
            ..CageConfig::default()
        };
        let now = DateTime::parse_from_rfc3339("2026-12-01T10:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let quotas = collect_subscription_quotas_in(&home.path, &cfg, &[], now, false);

        let q5h = quotas
            .iter()
            .find(|q| q.provider == "Claude Code" && q.window_label == "5h")
            .unwrap();
        assert!((q5h.used_pct - 75.0).abs() < 0.01);
        assert!((q5h.remaining_pct - 25.0).abs() < 0.01);
        // Block floored to 09:00Z -> ends 14:00Z -> 3h30m = 12600s left
        assert_eq!(q5h.reset_in_secs, 12600);
        assert!(q5h.burn_rate_status.starts_with("warning") || q5h.burn_rate_status.starts_with("exceeds"));

        let q7d = quotas
            .iter()
            .find(|q| q.window_label == "7d")
            .unwrap();
        assert!((q7d.used_pct - 30.0).abs() < 0.01);
    }

    #[test]
    fn codex_null_resets_at_and_negative_resets_in_seconds_handled_correctly() {
        let home = TempHome::new("cage_quota_codex_resets");
        let sess_dir = home.path.join(".codex/sessions/2026/12/01");
        std::fs::create_dir_all(&sess_dir).unwrap();

        let ev_ts = "2026-12-01T10:00:00Z";
        let now = DateTime::parse_from_rfc3339("2026-12-01T10:16:40Z") // +1000s
            .unwrap()
            .with_timezone(&Utc);

        let line = serde_json::json!({
            "type": "event_msg",
            "timestamp": ev_ts,
            "payload": {
                "type": "token_count",
                "rate_limits": {
                    "plan_type": "pro",
                    "primary": {
                        "used_percent": 40.0,
                        "resets_at": null,
                        "resets_in_seconds": 7200,
                        "window_minutes": 300
                    },
                    "secondary": {
                        "used_percent": 150.0,
                        "resets_in_seconds": -30,
                        "window_minutes": 10080
                    }
                }
            }
        });
        std::fs::write(sess_dir.join("r1.jsonl"), format!("{line}\n")).unwrap();

        let quotas =
            collect_subscription_quotas_in(&home.path, &CageConfig::default(), &[], now, false);
        let codex: Vec<_> = quotas
            .iter()
            .filter(|q| q.provider == "Codex CLI")
            .collect();
        assert_eq!(codex.len(), 2);

        // resets_at: null falls through to resets_in_seconds: 7200 - 1000 = 6200s
        assert_eq!(codex[0].window_label, "5h");
        assert!((codex[0].used_pct - 40.0).abs() < 0.01);
        assert_eq!(codex[0].reset_in_secs, 6200);

        // negative resets_in_seconds clamps reset_in_secs to 0 (not +10080m) and used_pct to 100.0
        assert_eq!(codex[1].window_label, "7d");
        assert!((codex[1].used_pct - 100.0).abs() < 0.01);
        assert_eq!(codex[1].reset_in_secs, 0);
    }

    #[test]
    fn codex_picks_newest_event_timestamp_across_multiple_recent_files() {
        let home = TempHome::new("cage_quota_codex_multi");
        let sess_dir = home.path.join(".codex/sessions/2026/12/01");
        std::fs::create_dir_all(&sess_dir).unwrap();

        let now = DateTime::parse_from_rfc3339("2026-12-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let newer_ev = serde_json::json!({
            "type": "event_msg",
            "timestamp": "2026-12-01T11:55:00Z",
            "payload": {
                "type": "token_count",
                "rate_limits": {
                    "primary": { "used_percent": 77.0, "resets_in_seconds": 3600, "window_minutes": 300 }
                }
            }
        });
        let older_ev = serde_json::json!({
            "type": "event_msg",
            "timestamp": "2026-12-01T08:00:00Z",
            "payload": {
                "type": "token_count",
                "rate_limits": {
                    "primary": { "used_percent": 12.0, "resets_in_seconds": 3600, "window_minutes": 300 }
                }
            }
        });

        let newer_path = sess_dir.join("newer_event.jsonl");
        let older_path = sess_dir.join("older_event.jsonl");
        std::fs::write(&newer_path, format!("{newer_ev}\n")).unwrap();
        std::fs::write(&older_path, format!("{older_ev}\n")).unwrap();

        // Give newer_event.jsonl an older mtime than older_event.jsonl
        let t_old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        let t_new = std::time::SystemTime::now();
        File::options()
            .write(true)
            .open(&newer_path)
            .unwrap()
            .set_modified(t_old)
            .unwrap();
        File::options()
            .write(true)
            .open(&older_path)
            .unwrap()
            .set_modified(t_new)
            .unwrap();

        let quotas =
            collect_subscription_quotas_in(&home.path, &CageConfig::default(), &[], now, false);
        let codex = quotas.iter().find(|q| q.provider == "Codex CLI").unwrap();
        assert!((codex.used_pct - 77.0).abs() < 0.01);
    }

    #[test]
    fn parses_claude_oauth_usage_json_offline_for_five_hour_and_seven_day() {
        let now = DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let body = serde_json::json!({
            "five_hour": {
                "utilization": 75.0,
                "resets_at": "2026-12-01T11:00:00Z"
            },
            "seven_day": {
                "utilization": 92.5,
                "resets_at": "2026-12-03T10:00:00Z"
            }
        })
        .to_string();

        let quotas = parse_claude_oauth_usage_json(&body, now);
        assert_eq!(quotas.len(), 2);

        assert_eq!(quotas[0].provider, "Claude Code");
        assert_eq!(quotas[0].window_label, "5h");
        assert!((quotas[0].used_pct - 75.0).abs() < 0.01);
        assert!((quotas[0].remaining_pct - 25.0).abs() < 0.01);
        assert_eq!(quotas[0].reset_in_secs, 3600);
        assert_eq!(quotas[0].source, "anthropic_oauth");
        assert!(quotas[0].burn_rate_status.starts_with("warning"));

        assert_eq!(quotas[1].window_label, "7d");
        assert!((quotas[1].used_pct - 92.5).abs() < 0.01);
        assert!((quotas[1].remaining_pct - 7.5).abs() < 0.01);
        assert_eq!(quotas[1].reset_in_secs, 172_800);
        assert!(quotas[1].burn_rate_status.starts_with("exceeds"));

        // Invalid JSON returns empty without panic
        assert!(parse_claude_oauth_usage_json("{bad", now).is_empty());
    }

    #[test]
    fn local_5h_block_labels_non_claude_events_accurately() {
        let now = DateTime::parse_from_rfc3339("2026-12-01T10:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ev_ts = DateTime::parse_from_rfc3339("2026-12-01T10:05:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let events = vec![UsageEvent {
            session_id: "cur-1".into(),
            source: "Cursor".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "demo".into(),
            timestamp: ev_ts,
            date: ev_ts.date_naive(),
            input_tokens: 500_000,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 0,
            dedup_id: None,
        }];
        let quotas = collect_local_window_quotas(&events, &CageConfig::default(), now, false);
        let q5h = quotas.iter().find(|q| q.window_label == "5h").unwrap();
        assert_eq!(q5h.provider, "Local 5h Block");
    }

    #[test]
    fn handles_extreme_codex_reset_seconds_and_window_minutes_without_panic() {
        let home = TempHome::new("extreme_codex");
        let now = DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let sess_dir = home.path.join(".codex").join("sessions").join("2026").join("12").join("01");
        std::fs::create_dir_all(&sess_dir).unwrap();
        let ev = serde_json::json!({
            "type": "event_msg",
            "timestamp": "2026-12-01T09:55:00Z",
            "payload": {
                "type": "token_count",
                "rate_limits": {
                    "primary": { "used_percent": 40.0, "resets_in_seconds": 1e20 },
                    "secondary": { "used_percent": 20.0, "window_minutes": u64::MAX }
                }
            }
        });
        std::fs::write(sess_dir.join("extreme.jsonl"), format!("{ev}\n")).unwrap();

        let quotas =
            collect_subscription_quotas_in(&home.path, &CageConfig::default(), &[], now, false);
        let primary = quotas
            .iter()
            .find(|q| q.provider == "Codex CLI" && q.window_label == "5h")
            .unwrap();
        assert!(primary.reset_in_secs > 0);
        assert!(!primary.reset_at_iso.is_empty());

        let secondary = quotas
            .iter()
            .find(|q| q.provider == "Codex CLI" && q.window_label != "5h")
            .unwrap();
        assert!(secondary.reset_in_secs > 0);
        assert!(!secondary.reset_at_iso.is_empty());
    }

    #[test]
    fn sanitize_and_build_claude_oauth_curl_config_fail_closed_on_malformed_tokens() {
        let valid_tok = format!("{}{}", "sk-ant-oat01-", "ValidToken1234567890_abc-XYZ");
        let cfg = build_claude_oauth_curl_config(&format!("  {valid_tok}  ")).unwrap();
        assert_eq!(
            cfg,
            format!(
                "url = \"https://api.anthropic.com/api/oauth/usage\"\n\
                 header = \"Accept: application/json\"\n\
                 header = \"User-Agent: cage-cli\"\n\
                 header = \"anthropic-beta: oauth-2025-04-20\"\n\
                 header = \"Authorization: Bearer {valid_tok}\"\n"
            )
        );

        for bad in [
            "",
            "   ",
            "tok\r\nheader = Evil: 1",
            "tok\nurl = https://evil.test",
            "tok\0rest",
            "tok\"quote",
            "tok\\slash",
            "tok\x1b[31m",
            "tok url = https://evil.test",
            "tok\u{2028}line",
            "tok\u{00A0}nbsp",
            "tok_非ASCII",
        ] {
            assert!(
                sanitize_claude_oauth_token(bad).is_none(),
                "expected None for malformed token: {bad:?}"
            );
            assert!(
                build_claude_oauth_curl_config(bad).is_none(),
                "expected None curl config for malformed token: {bad:?}"
            );
        }
    }

    #[test]
    fn probe_claude_oauth_direct_skips_expired_token_offline() {
        let home = TempHome::new("expired_oauth");
        let claude_dir = home.path.join(".claude");
        std::fs::create_dir_all(&claude_dir).unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let expired_ms = (now - Duration::minutes(5)).timestamp_millis();
        let creds = serde_json::json!({
            "claudeAiOauth": {
                "accessToken": format!("{}{}", "sk-ant-oat01-", "ExpiredToken1234567890"),
                "expiresAt": expired_ms,
                "subscriptionType": "pro"
            }
        });
        std::fs::write(claude_dir.join(".credentials.json"), creds.to_string()).unwrap();

        let quotas = probe_claude_oauth_direct(&home.path, now);
        assert!(quotas.is_empty());
    }

    #[test]
    fn phase7_quota_hardening_month_bounds_token_cap_and_bounded_codex_lines() {
        // Q1: oversized token rejected
        let huge_tok = "a".repeat(MAX_CLAUDE_TOKEN_LEN + 1);
        assert!(sanitize_claude_oauth_token(&huge_tok).is_none());

        // Q3: utc_month_bounds produces actual next 1st-of-month and Day-1 high burn triggers warning ETA
        let dec2 = DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let (ms, me) = utc_month_bounds(dec2);
        assert_eq!(ms.to_rfc3339(), "2026-12-01T00:00:00+00:00");
        assert_eq!(me.to_rfc3339(), "2027-01-01T00:00:00+00:00");
        let reset_secs = (me - dec2).num_seconds() as u64;
        let window_mins = (me - ms).num_minutes() as u64;
        let burn = compute_burn_rate_status(65.0, window_mins, reset_secs);
        assert!(
            burn.starts_with("warning · ETA"),
            "Day-1 65% burn on 31d month must project warning ETA, got: {burn}"
        );

        // Q2: Codex JSONL with a >1 MiB garbage line followed by a valid rate_limits line does not OOM/abort
        let home = TempHome::new("bounded_codex");
        let sess_dir = home.path.join(".codex/sessions/2026/12");
        std::fs::create_dir_all(&sess_dir).unwrap();
        let huge_line = "x".repeat(MAX_CODEX_LINE_BYTES + 128);
        let valid_line = r#"{"timestamp":"2026-12-05T10:00:00Z","type":"event_msg","payload":{"type":"token_count","rate_limits":{"plan_type":"plus","primary":{"used_percent":42.0,"window_minutes":300,"resets_at":1796500000}}}}"#;
        std::fs::write(
            sess_dir.join("rollout-bounded.jsonl"),
            format!("{huge_line}\n{valid_line}\n"),
        )
        .unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-05T10:05:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let quotas = parse_codex_rate_limits(&home.path, now);
        assert_eq!(quotas.len(), 1);
        assert!((quotas[0].used_pct - 42.0).abs() < 0.01);
    }

    #[test]
    fn phase10b_local_5h_burn_eta_clamps_within_window_and_never_overflows() {
        let home = TempHome::new("eta_clamp");
        let now = DateTime::parse_from_rfc3339("2026-12-05T14:55:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ev_ts = DateTime::parse_from_rfc3339("2026-12-05T10:05:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let cfg = CageConfig {
            block_limit_usd: 10.0,
            ..Default::default()
        };
        let ev = crate::cost::UsageEvent {
            session_id: "s-eta".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "demo".into(),
            timestamp: ev_ts,
            date: ev_ts.with_timezone(&chrono::Local).date_naive(),
            input_tokens: 2_500_000, // $7.50 -> 75% warning, $1.55/h -> ETA ~96m > 5m remaining
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 0,
            dedup_id: None,
        };
        let quotas = collect_offline_quotas_from_events(&home.path, &[ev], &cfg, now);
        let blk = quotas
            .iter()
            .find(|q| q.source == "local_5h_block")
            .expect("expected local_5h_block quota");
        assert!(
            !blk.burn_rate_status.contains("ETA"),
            "ETA beyond remaining window reset must be suppressed, got: {}",
            blk.burn_rate_status
        );

        let mon_now = Utc.with_ymd_and_hms(2026, 4, 6, 0, 10, 0).unwrap();
        let sun_ts = Utc.with_ymd_and_hms(2026, 4, 5, 12, 0, 0).unwrap();
        let sun_ev = crate::cost::UsageEvent {
            session_id: "s-mon".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "demo".into(),
            timestamp: sun_ts,
            date: sun_ts.with_timezone(&chrono::Local).date_naive(),
            input_tokens: 5_000_000, // $15 = 15% of $100 monthly budget
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 0,
            dedup_id: None,
        };
        let mon_cfg = CageConfig {
            monthly_budget_usd: 100.0,
            ..Default::default()
        };
        let mon_q = collect_offline_quotas_from_events(&home.path, &[sun_ev], &mon_cfg, mon_now);
        let q7 = mon_q
            .iter()
            .find(|q| q.source == "local_7d_rolling")
            .expect("expected local_7d_rolling");
        assert_eq!(
            q7.burn_rate_status, "ok",
            "Monday 00:10 UTC with 15% prior 7d spend must NOT trigger false burn-rate alert"
        );
    }
}
