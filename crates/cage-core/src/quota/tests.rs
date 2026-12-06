use super::local::{collect_local_window_quotas, utc_month_bounds};
use super::probes::{
    build_claude_oauth_curl_config, parse_claude_oauth_usage_json, parse_codex_rate_limits,
    probe_claude_oauth_direct, sanitize_claude_oauth_token, MAX_CLAUDE_TOKEN_LEN,
    MAX_CODEX_LINE_BYTES,
};
use super::*;
use chrono::{Duration, TimeZone};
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
    assert_eq!(q5h.reset_in_secs, 12600);
    assert!(
        q5h.burn_rate_status.starts_with("warning") || q5h.burn_rate_status.starts_with("exceeds")
    );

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
    let now = DateTime::parse_from_rfc3339("2026-12-01T10:16:40Z")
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

    assert_eq!(codex[0].window_label, "5h");
    assert!((codex[0].used_pct - 40.0).abs() < 0.01);
    assert_eq!(codex[0].reset_in_secs, 6200);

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
    let huge_tok = "a".repeat(MAX_CLAUDE_TOKEN_LEN + 1);
    assert!(sanitize_claude_oauth_token(&huge_tok).is_none());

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
        input_tokens: 2_500_000,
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
        input_tokens: 5_000_000,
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

#[test]
fn phase15_codex_walk_orders_newest_date_dirs_first() {
    let home = TempHome::new("codex_sort_desc");
    let old_dir = home.path.join(".codex/sessions/2025/01/01");
    let new_dir = home.path.join(".codex/sessions/2026/12/06");
    std::fs::create_dir_all(&old_dir).unwrap();
    std::fs::create_dir_all(&new_dir).unwrap();
    let old_line = serde_json::json!({
        "type": "event_msg",
        "timestamp": "2025-01-01T10:00:00Z",
        "payload": {
            "type": "token_count",
            "rate_limits": {
                "plan_type": "plus",
                "primary": { "used_percent": 11.0, "resets_in_seconds": 7200, "window_minutes": 300 }
            }
        }
    });
    let new_line = serde_json::json!({
        "type": "event_msg",
        "timestamp": "2026-12-06T10:00:00Z",
        "payload": {
            "type": "token_count",
            "rate_limits": {
                "plan_type": "pro",
                "primary": { "used_percent": 77.0, "resets_in_seconds": 7200, "window_minutes": 300 }
            }
        }
    });
    std::fs::write(old_dir.join("rollout-old.jsonl"), format!("{old_line}\n")).unwrap();
    std::fs::write(new_dir.join("rollout-new.jsonl"), format!("{new_line}\n")).unwrap();
    let now = DateTime::parse_from_rfc3339("2026-12-06T10:05:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let quotas = parse_codex_rate_limits(&home.path, now);
    assert_eq!(quotas.len(), 1);
    assert_eq!(quotas[0].plan, "pro");
    assert!((quotas[0].used_pct - 77.0).abs() < 0.01);
}

#[test]
fn phase23_refresh_cached_quotas_recomputes_reset_countdown_and_burn_rate() {
    let t0 = DateTime::parse_from_rfc3339("2026-12-06T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let t1 = t0 + chrono::Duration::minutes(30);
    let mut items = vec![SubscriptionQuota {
        provider: "Claude Code".into(),
        plan: "Max".into(),
        window_label: "5h".into(),
        used_pct: 50.0,
        remaining_pct: 50.0,
        reset_at_iso: (t0 + chrono::Duration::hours(1)).to_rfc3339(),
        reset_in_secs: 3600,
        burn_rate_status: "ok".into(),
        source: "oauth".into(),
    }];
    refresh_cached_quotas_for_now(&mut items, t1);
    assert_eq!(items[0].reset_in_secs, 1800);
}
