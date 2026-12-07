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
    let base = crate::system::canonicalize_deepest_existing(Path::new(raw))
        .unwrap_or_else(|| PathBuf::from(raw));
    if cfg!(target_os = "macos") {
        PathBuf::from(base.to_string_lossy().to_ascii_lowercase())
    } else {
        base
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NormalizedPathKey {
    Absolute(PathBuf),
    Relative(String),
}

fn build_match_path_key(raw: &str) -> Option<NormalizedPathKey> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "unknown" {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        Some(NormalizedPathKey::Absolute(normalize_match_path(trimmed)))
    } else if cfg!(target_os = "macos") {
        Some(NormalizedPathKey::Relative(trimmed.to_ascii_lowercase()))
    } else {
        Some(NormalizedPathKey::Relative(trimmed.to_string()))
    }
}

#[cfg(test)]
pub(super) fn path_matches(a: &str, b: &str) -> bool {
    match (build_match_path_key(a), build_match_path_key(b)) {
        (Some(ka), Some(kb)) => ka == kb,
        _ => false,
    }
}

fn scan_live_sessions_fresh(clamped: u64) -> LiveSessionsReport {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let now = Utc::now();
    let (procs, attn, file_sessions) = std::thread::scope(|s| {
        let h_procs = s.spawn(scan_running_agent_procs);
        let h_attn = s.spawn(|| read_attention_events(50));
        let h_files = s.spawn(|| collect_file_sessions(&home, now, clamped));
        (
            h_procs.join().unwrap_or_default(),
            h_attn.join().unwrap_or_default(),
            h_files.join().unwrap_or_default(),
        )
    });
    assemble_live_sessions(now, clamped, file_sessions, &procs, &attn)
}

/// Scan active, waiting, stalled, and recent local coding-agent sessions across Claude Code,
/// Codex CLI, OpenCode, Cursor, Gemini CLI, and Aider.
pub fn scan_live_sessions(max_age_mins: u64) -> LiveSessionsReport {
    let clamped = max_age_mins.clamp(5, 1440);
    let report = scan_live_sessions_fresh(clamped);
    LIVE_SESSIONS_REPORT_CACHE.store((clamped, report.clone()));
    report
}

/// Cached single-flight variant of `scan_live_sessions` shared between Overview, 30s ticker & tray popover.
pub fn scan_live_sessions_cached(max_age_mins: u64, ttl: Duration) -> LiveSessionsReport {
    let clamped = max_age_mins.clamp(5, 1440);
    let cached = LIVE_SESSIONS_REPORT_CACHE.get_or_load(ttl, false, || {
        (clamped, scan_live_sessions_fresh(clamped))
    });
    if cached.0 < clamped {
        return scan_live_sessions(clamped);
    }
    if cached.0 == clamped {
        return cached.1.clone();
    }
    let max_idle_secs = clamped.saturating_mul(60);
    let sessions: Vec<LiveAgentSession> = cached
        .1
        .sessions
        .iter()
        .filter(|s| s.pid.is_some() || s.state == "waiting_approval" || s.idle_secs <= max_idle_secs)
        .cloned()
        .collect();
    let waiting_count = sessions.iter().filter(|s| s.state == "waiting_approval").count();
    let working_count = sessions.iter().filter(|s| s.state == "working").count();
    let stalled_count = sessions.iter().filter(|s| s.state == "stalled").count();
    LiveSessionsReport {
        generated_at: cached.1.generated_at,
        working_count,
        waiting_count,
        stalled_count,
        total_count: sessions.len(),
        sessions,
    }
}

fn collect_file_sessions(
    home: &Path,
    now: DateTime<Utc>,
    max_age_mins: u64,
) -> Vec<LiveAgentSession> {
    let cutoff = now - chrono::Duration::minutes(max_age_mins as i64);
    let cfg = load_config();
    let cfg_ref = &cfg;
    let (claude_sessions, codex_sessions, opencode_sessions) = std::thread::scope(|s| {
        let h_claude = s.spawn(move || {
            let mut out = Vec::new();
            for (p, mt) in collect_recent_jsonl_files(home, ".claude/projects", cutoff, 2) {
                if let Some(sess) = parse_claude_session_file(&p, mt, now, cfg_ref) {
                    out.push(sess);
                }
            }
            out
        });
        let h_codex = s.spawn(move || {
            let mut out = Vec::new();
            for (p, mt) in collect_recent_jsonl_files(home, ".codex/sessions", cutoff, 4) {
                if let Some(sess) = parse_codex_session_file(&p, mt, now, cfg_ref) {
                    out.push(sess);
                }
            }
            out
        });
        let h_oc = s.spawn(move || scan_opencode_recent_sessions(home, cutoff, now));
        (
            h_claude.join().unwrap_or_default(),
            h_codex.join().unwrap_or_default(),
            h_oc.join().unwrap_or_default(),
        )
    });
    let mut sessions =
        Vec::with_capacity(claude_sessions.len() + codex_sessions.len() + opencode_sessions.len());
    sessions.extend(claude_sessions);
    sessions.extend(codex_sessions);
    sessions.extend(opencode_sessions);
    sessions
}

#[cfg(test)]
pub(crate) fn scan_live_sessions_in(
    home: &Path,
    now: DateTime<Utc>,
    max_age_mins: u64,
    procs: &[RunningAgentProc],
    attn: &[AttentionEvent],
) -> LiveSessionsReport {
    let file_sessions = collect_file_sessions(home, now, max_age_mins);
    assemble_live_sessions(now, max_age_mins, file_sessions, procs, attn)
}

fn assemble_live_sessions(
    now: DateTime<Utc>,
    max_age_mins: u64,
    mut sessions: Vec<LiveAgentSession>,
    procs: &[RunningAgentProc],
    attn: &[AttentionEvent],
) -> LiveSessionsReport {
    let cutoff = now - chrono::Duration::minutes(max_age_mins as i64);

    let proc_keys: Vec<Option<NormalizedPathKey>> = procs
        .iter()
        .map(|pr| pr.cwd.as_deref().and_then(build_match_path_key))
        .collect();
    let mut session_keys: Vec<Option<NormalizedPathKey>> = sessions
        .iter()
        .map(|s| build_match_path_key(&s.project_path))
        .collect();

    let mut matched_proc_pids: HashMap<u32, bool> = HashMap::new();
    for (s_idx, s) in sessions.iter_mut().enumerate() {
        let Some(ref s_key) = session_keys[s_idx] else {
            continue;
        };
        if let Some((_, p)) = procs.iter().enumerate().find(|(p_idx, pr)| {
            !matched_proc_pids.contains_key(&pr.pid)
                && pr.agent_id == s.agent_id
                && proc_keys[*p_idx].as_ref() == Some(s_key)
        }) {
            s.pid = Some(p.pid);
            s.start_time = Some(p.start_time);
            s.memory_bytes = p.memory_bytes;
            matched_proc_pids.insert(p.pid, true);
        }
    }

    for (p_idx, pr) in procs.iter().enumerate() {
        if matched_proc_pids.contains_key(&pr.pid) {
            continue;
        }
        let cwd = pr.cwd.clone().unwrap_or_else(|| "unknown".into());
        session_keys.push(proc_keys[p_idx].clone());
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
            start_time: Some(pr.start_time),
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
        let ev_key = ev_cwd.and_then(build_match_path_key);
        let mut best_idx: Option<usize> = None;
        for (idx, s) in sessions.iter().enumerate() {
            let agent_ok = !ev_agent.is_empty()
                && (ev_agent.contains(&s.agent_id) || s.agent_id.contains(&ev_agent));
            let proj_ok = if ev_cwd.is_some() {
                if s.project_path != "unknown" {
                    ev_key.is_some()
                        && session_keys.get(idx).and_then(|k| k.as_ref()) == ev_key.as_ref()
                } else {
                    s.project_name.eq_ignore_ascii_case(&ev.project)
                }
            } else {
                s.project_name.eq_ignore_ascii_case(&ev.project)
            };
            if agent_ok && proj_ok {
                let better = match best_idx {
                    None => true,
                    Some(prev_i) => {
                        let prev = &sessions[prev_i];
                        (s.pid.is_some(), &s.last_activity_at)
                            > (prev.pid.is_some(), &prev.last_activity_at)
                    }
                };
                if better {
                    best_idx = Some(idx);
                }
            }
        }
        let matched = if let Some(idx) = best_idx {
            if alerted_session_idxs.insert(idx) {
                sessions[idx].state = "waiting_approval".into();
                sessions[idx].attention_message = Some(ev.message.clone());
            }
            true
        } else {
            false
        };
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
                start_time: None,
                memory_bytes: 0,
                session_cost_usd: 0.0,
                cache_hit_pct: 0,
                transcript_path: None,
            });
            session_keys.push(ev_key);
            alerted_session_idxs.insert(sessions.len() - 1);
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
