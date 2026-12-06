use super::parsers::{
    collect_recent_jsonl_files, parse_claude_session_file, parse_codex_session_file,
    project_name_from_path, scan_opencode_recent_sessions,
};
use super::procs::scan_running_agent_procs;
use super::{LiveAgentSession, LiveSessionsReport, RunningAgentProc};
use crate::attention::{read_attention_events, AttentionEvent, AttentionKind};
use crate::config::load_config;
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) static LIVE_SESSIONS_REPORT_CACHE: crate::cache::SingleFlightTtlCache<(u64, LiveSessionsReport)> =
    crate::cache::SingleFlightTtlCache::new();


fn state_rank(state: &str) -> u8 {
    match state {
        "waiting_approval" => 0,
        "working" => 1,
        "stalled" => 2,
        _ => 3,
    }
}

fn normalize_match_path(raw: &str) -> PathBuf {
    let p = Path::new(raw);
    let mut existing = p;
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        if parent == existing {
            break;
        }
        existing = parent;
    }
    let mut base = std::fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    if cfg!(target_os = "macos") {
        PathBuf::from(base.to_string_lossy().to_ascii_lowercase())
    } else {
        base
    }
}

pub(super) fn path_matches(a: &str, b: &str) -> bool {
    let na = a.trim().trim_end_matches('/');
    let nb = b.trim().trim_end_matches('/');
    if na.is_empty() || nb.is_empty() || na == "unknown" || nb == "unknown" {
        return false;
    }
    let pa = Path::new(na);
    let pb = Path::new(nb);
    if pa.is_absolute() != pb.is_absolute() {
        return false;
    }
    if pa.is_absolute() {
        normalize_match_path(na) == normalize_match_path(nb)
    } else if cfg!(target_os = "macos") {
        na.eq_ignore_ascii_case(nb)
    } else {
        na == nb
    }
}

/// Scan active, waiting, stalled, and recent local coding-agent sessions across Claude Code,
/// Codex CLI, OpenCode, Cursor, Gemini CLI, and Aider.
pub fn scan_live_sessions(max_age_mins: u64) -> LiveSessionsReport {
    let clamped = max_age_mins.clamp(5, 1440);
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let now = Utc::now();
    let procs = scan_running_agent_procs();
    let attn = read_attention_events(50);
    let report = scan_live_sessions_in(&home, now, clamped, &procs, &attn);
    LIVE_SESSIONS_REPORT_CACHE.store((clamped, report.clone()));
    report
}

/// Cached single-flight variant of `scan_live_sessions` shared between Overview, 30s ticker & tray popover.
pub fn scan_live_sessions_cached(max_age_mins: u64, ttl: Duration) -> LiveSessionsReport {
    let clamped = max_age_mins.clamp(5, 1440);
    let cached = LIVE_SESSIONS_REPORT_CACHE.get_or_load(ttl, false, || {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let now = Utc::now();
        let procs = scan_running_agent_procs();
        let attn = read_attention_events(50);
        (clamped, scan_live_sessions_in(&home, now, clamped, &procs, &attn))
    });
    if cached.0 != clamped {
        return scan_live_sessions(clamped);
    }
    cached.1.clone()
}

pub(crate) fn scan_live_sessions_in(
    home: &Path,
    now: DateTime<Utc>,
    max_age_mins: u64,
    procs: &[RunningAgentProc],
    attn: &[AttentionEvent],
) -> LiveSessionsReport {
    let cutoff = now - chrono::Duration::minutes(max_age_mins as i64);
    let cfg = load_config();
    let mut sessions: Vec<LiveAgentSession> = Vec::new();

    for (p, mt) in collect_recent_jsonl_files(home, ".claude/projects", cutoff, 2) {
        if let Some(s) = parse_claude_session_file(&p, mt, now, &cfg) {
            sessions.push(s);
        }
    }

    for (p, mt) in collect_recent_jsonl_files(home, ".codex/sessions", cutoff, 4) {
        if let Some(s) = parse_codex_session_file(&p, mt, now, &cfg) {
            sessions.push(s);
        }
    }

    sessions.extend(scan_opencode_recent_sessions(home, cutoff, now));

    let mut matched_proc_pids: HashMap<u32, bool> = HashMap::new();
    for s in &mut sessions {
        if let Some(p) = procs.iter().find(|pr| {
            !matched_proc_pids.contains_key(&pr.pid)
                && pr.agent_id == s.agent_id
                && pr
                    .cwd
                    .as_deref()
                    .map(|c| path_matches(c, &s.project_path))
                    .unwrap_or(false)
        }) {
            s.pid = Some(p.pid);
            s.memory_bytes = p.memory_bytes;
            matched_proc_pids.insert(p.pid, true);
            if s.state == "idle" && s.idle_secs > 360 {
                s.state = "stalled".into();
            }
        }
    }

    for pr in procs {
        if matched_proc_pids.contains_key(&pr.pid) {
            continue;
        }
        let cwd = pr.cwd.clone().unwrap_or_else(|| "unknown".into());
        sessions.push(LiveAgentSession {
            id: format!("proc:{}:{}", pr.agent_id, pr.pid),
            agent_id: pr.agent_id.clone(),
            agent_name: pr.agent_name.clone(),
            project_name: project_name_from_path(&cwd),
            project_path: cwd,
            state: "working".into(),
            model: None,
            last_tool: None,
            git_branch: None,
            attention_message: None,
            last_activity_at: now.to_rfc3339(),
            active_duration_secs: pr.uptime_secs,
            idle_secs: 0,
            turns: 0,
            context_tokens: 0,
            context_limit_tokens: 200_000,
            context_pct: 0,
            pid: Some(pr.pid),
            memory_bytes: pr.memory_bytes,
            session_cost_usd: 0.0,
            cache_hit_pct: 0,
            transcript_path: None,
        });
    }

    let mut unacked_approvals: Vec<&AttentionEvent> = attn
        .iter()
        .filter(|e| {
            !e.acknowledged
                && e.event_type == AttentionKind::ApprovalWait
                && e.timestamp >= cutoff
        })
        .collect();
    unacked_approvals.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
    let mut alerted_session_idxs: HashSet<usize> = HashSet::new();
    for ev in &unacked_approvals {
        let ev_agent = ev.agent.to_ascii_lowercase();
        let ev_cwd = ev.cwd.as_deref().map(str::trim).filter(|c| !c.is_empty());
        let mut matched = false;
        for (idx, s) in sessions.iter_mut().enumerate() {
            let agent_ok = ev_agent.contains(&s.agent_id) || s.agent_id.contains(&ev_agent);
            let proj_ok = if let Some(c) = ev_cwd {
                if s.project_path != "unknown" {
                    path_matches(c, &s.project_path)
                } else {
                    s.project_name.eq_ignore_ascii_case(&ev.project)
                }
            } else {
                s.project_name.eq_ignore_ascii_case(&ev.project)
            };
            if agent_ok && proj_ok {
                if alerted_session_idxs.insert(idx) {
                    s.state = "waiting_approval".into();
                    s.attention_message = Some(ev.message.clone());
                }
                matched = true;
                break;
            }
        }
        if !matched {
            let cwd = ev.cwd.clone().unwrap_or_else(|| ev.project.clone());
            let idle_secs = now
                .signed_duration_since(ev.timestamp)
                .num_seconds()
                .max(0) as u64;
            sessions.push(LiveAgentSession {
                id: format!("attn:{}", ev.id),
                agent_id: ev.agent.to_ascii_lowercase(),
                agent_name: ev.agent.clone(),
                project_name: ev.project.clone(),
                project_path: cwd,
                state: "waiting_approval".into(),
                model: None,
                last_tool: None,
                git_branch: None,
                attention_message: Some(ev.message.clone()),
                last_activity_at: ev.timestamp.to_rfc3339(),
                active_duration_secs: idle_secs,
                idle_secs,
                turns: 0,
                context_tokens: 0,
                context_limit_tokens: 200_000,
                context_pct: 0,
                pid: None,
                memory_bytes: 0,
                session_cost_usd: 0.0,
                cache_hit_pct: 0,
                transcript_path: None,
            });
        }
    }

    sessions.sort_by(|a, b| {
        state_rank(&a.state)
            .cmp(&state_rank(&b.state))
            .then(b.last_activity_at.cmp(&a.last_activity_at))
    });
    sessions.truncate(24);

    let working_count = sessions.iter().filter(|s| s.state == "working").count();
    let waiting_count = sessions
        .iter()
        .filter(|s| s.state == "waiting_approval")
        .count();
    let stalled_count = sessions.iter().filter(|s| s.state == "stalled").count();
    let total_count = sessions.len();

    LiveSessionsReport {
        generated_at: now,
        working_count,
        waiting_count,
        stalled_count,
        total_count,
        sessions,
    }
}
