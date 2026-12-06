use super::{compute_burn_rate_status, format_window_label, sanitize_pct, SubscriptionQuota};
use crate::cost::{
    parse_any_timestamp_utc, parse_optional_timestamp_value_utc, parse_timestamp_utc,
};
use crate::system::{open_regular_nofollow, read_file_capped_nofollow, read_stream_bounded};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use walkdir::WalkDir;

const MAX_CODEX_WALK_ENTRIES: usize = 4096;
const MAX_CODEX_TAIL_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const MAX_CODEX_LINE_BYTES: usize = 1024 * 1024;
const MAX_CLAUDE_CREDS_BYTES: usize = 64 * 1024;
pub(super) const MAX_CLAUDE_TOKEN_LEN: usize = 4096;
const MAX_CLAUDE_USAGE_STDOUT_BYTES: usize = 256 * 1024;
const MAX_CLAUDE_USAGE_STDERR_BYTES: usize = 16 * 1024;

pub(super) fn parse_codex_rate_limits(home: &Path, now: DateTime<Utc>) -> Vec<SubscriptionQuota> {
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
        .sort_by(|a, b| b.file_name().cmp(a.file_name()))
        .into_iter()
        .take(MAX_CODEX_WALK_ENTRIES)
        .filter_map(|e| e.ok())
        .filter(|e| {
            !e.file_type().is_symlink()
                && e.file_type().is_file()
                && e.path().extension().and_then(|s| s.to_str()) == Some("jsonl")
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
        if crate::system::confined_non_symlink_under(&sessions_dir, &path, false).is_none() {
            continue;
        }
        let Some(mut file) = open_regular_nofollow(&path) else {
            continue;
        };
        let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut reader = if file_len > MAX_CODEX_TAIL_BYTES {
            let seek_to = file_len.saturating_sub(MAX_CODEX_TAIL_BYTES);
            let _ = file.seek(SeekFrom::Start(seek_to));
            let mut r = BufReader::new(file.take(MAX_CODEX_TAIL_BYTES));
            let mut discard = Vec::new();
            let _ =
                crate::transcripts::read_bounded_line(&mut r, &mut discard, MAX_CODEX_LINE_BYTES);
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

pub(super) fn probe_claude_oauth_direct(
    home: &Path,
    now: DateTime<Utc>,
) -> Vec<SubscriptionQuota> {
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
