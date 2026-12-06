use super::*;
use super::store::read_scoped_traces_for_loop_check;

/// Detect runaway retry storms or A↔B ping-pong tool loops in the trailing `window_secs`,
/// partitioned by `(cwd, agent)` so parallel workspaces never cross-contaminate.
/// Excludes `loop_blocked` synthetic blocks (preventing permanent self-lockout) and honors `reset` barriers.
pub fn detect_loop_alerts(events_newest_first: &[ToolTraceEvent], window_secs: i64) -> Vec<LoopAlert> {
    let now = Utc::now();
    let cutoff = now - ChronoDuration::seconds(window_secs.max(30));

    struct ResetBarrier {
        cwd: Option<String>,
        agent: Option<String>,
        ts: DateTime<Utc>,
    }
    let mut reset_barriers: Vec<ResetBarrier> = Vec::new();
    for ev in events_newest_first {
        if ev.timestamp < cutoff {
            continue;
        }
        if ev.status == "reset" && ev.source == "operator" {
            let c = ev.cwd.as_deref().unwrap_or("").trim();
            let a = ev.agent.trim();
            reset_barriers.push(ResetBarrier {
                cwd: if c.is_empty() || c == "*" {
                    None
                } else {
                    Some(c.to_string())
                },
                agent: if a.is_empty() || a == "*" {
                    None
                } else {
                    Some(a.to_string())
                },
                ts: ev.timestamp,
            });
        }
    }

    let recent: Vec<&ToolTraceEvent> = events_newest_first
        .iter()
        .filter(|e| {
            if e.timestamp < cutoff {
                return false;
            }
            if matches!(e.status.as_str(), "loop_blocked" | "reset") {
                return false;
            }
            let e_cwd = e.cwd.as_deref().map(str::trim).unwrap_or("");
            for b in &reset_barriers {
                if e.timestamp <= b.ts
                    && b.cwd.as_deref().is_none_or(|rc| rc == e_cwd)
                    && b.agent
                        .as_deref()
                        .is_none_or(|ra| ra.eq_ignore_ascii_case(&e.agent))
                {
                    return false;
                }
            }
            true
        })
        .collect();
    if recent.is_empty() {
        return Vec::new();
    }

    let mut partitions: HashMap<(String, String), Vec<&ToolTraceEvent>> = HashMap::new();
    for ev in recent {
        let key = (
            ev.cwd.as_deref().map(str::trim).unwrap_or("").to_string(),
            ev.agent.trim().to_ascii_lowercase(),
        );
        partitions.entry(key).or_default().push(ev);
    }

    let mut alerts = Vec::new();

    let mut part_keys: Vec<(String, String)> = partitions.keys().cloned().collect();
    part_keys.sort();

    for pkey in part_keys {
        let Some(part) = partitions.get(&pkey) else {
            continue;
        };
        // Scope deduplication per (cwd, agent) partition so parallel workspaces never suppress each other
        let mut seen_exact: HashSet<(String, String, String)> = HashSet::new();
        let mut seen_tool: HashSet<(String, String)> = HashSet::new();
        let mut seen_pp: HashSet<(String, String, String, String)> = HashSet::new();

        let mut tool_settled: HashSet<(String, String)> = HashSet::new();
        let mut exact_streaks: HashMap<(String, String, String), usize> = HashMap::new();
        let mut tool_streaks: HashMap<(String, String), usize> = HashMap::new();

        for ev in part {
            let tk = (ev.server.clone(), ev.tool.clone());
            if tool_settled.contains(&tk) {
                continue;
            }
            if ev.status == "error" || ev.status == "blocked" {
                let is_relay = ev.source == "hook-relay";
                if !is_relay || !ev.args_fingerprint.trim().is_empty() {
                    *exact_streaks
                        .entry((ev.server.clone(), ev.tool.clone(), ev.args_fingerprint.clone()))
                        .or_insert(0) += 1;
                }
                if !is_relay {
                    *tool_streaks.entry(tk).or_insert(0) += 1;
                }
            } else if ev.source != "hook-relay" {
                // Only host-observed recoveries (or explicit operator reset barriers) may clear
                // an error/blocked streak; untrusted sandbox-relayed `"ok"` events cannot defeat CAGE-LOOP-BREAK.
                tool_settled.insert(tk);
            }
        }

        let mut tool_exact_max: HashMap<(String, String), usize> = HashMap::new();
        for ((srv, tool, fp), count) in exact_streaks {
            if count >= 4 && seen_exact.insert((srv.clone(), tool.clone(), fp.clone())) {
                let entry = tool_exact_max
                    .entry((srv.clone(), tool.clone()))
                    .or_insert(0);
                *entry = (*entry).max(count);
                let host_tool_count = tool_streaks
                    .get(&(srv.clone(), tool.clone()))
                    .copied()
                    .unwrap_or(0);
                let alert_fp = if host_tool_count >= 6 {
                    String::new()
                } else {
                    fp
                };
                alerts.push(LoopAlert {
                    kind: "repeated_failure".into(),
                    severity: if count >= 6 { "critical".into() } else { "high".into() },
                    server: srv.clone(),
                    tool: tool.clone(),
                    repeat_count: count,
                    window_secs,
                    detail: format!(
                        "`{srv}::{tool}` 在近 {} 分钟内使用相同参数连续失败/被拦截 {count} 次",
                        (window_secs / 60).max(1)
                    ),
                    recommendation: "建议暂停该会话并检查报错或执行 `/compact`，避免持续重试空耗 Token".into(),
                    args_fingerprint: alert_fp,
                    secondary_server: None,
                });
            }
        }
        for ((srv, tool), count) in tool_streaks {
            let exact_max = tool_exact_max
                .get(&(srv.clone(), tool.clone()))
                .copied()
                .unwrap_or(0);
            if count >= 6
                && (exact_max == 0 || count > exact_max)
                && seen_tool.insert((srv.clone(), tool.clone()))
            {
                alerts.push(LoopAlert {
                    kind: "repeated_failure".into(),
                    severity: "high".into(),
                    server: srv.clone(),
                    tool: tool.clone(),
                    repeat_count: count,
                    window_secs,
                    detail: format!(
                        "`{srv}::{tool}` 在近 {} 分钟内连续失败 {count} 次，疑似陷入自动重试死循环",
                        (window_secs / 60).max(1)
                    ),
                    recommendation: "检查工具权限或上游 MCP 健康状态，必要时终止当前失控会话".into(),
                    args_fingerprint: String::new(),
                    secondary_server: None,
                });
            }
        }

        let chrono_recent: Vec<&ToolTraceEvent> = part
            .iter()
            .rev()
            .copied()
            .filter(|ev| ev.source != "hook-relay")
            .collect();
        if chrono_recent.len() >= 6 {
            let tail = &chrono_recent[chrono_recent.len().saturating_sub(14)..];
            if tail.len() >= 6 {
                let a = (&tail[tail.len() - 2].server, &tail[tail.len() - 2].tool);
                let b = (&tail[tail.len() - 1].server, &tail[tail.len() - 1].tool);
                let mut run_len = 0usize;
                let mut run_errors = 0usize;
                let mut fp_counts_a: HashMap<&str, usize> = HashMap::new();
                let mut fp_counts_b: HashMap<&str, usize> = HashMap::new();
                if a != b {
                    for idx in (0..tail.len()).rev() {
                        let ev = tail[idx];
                        let cur = (&ev.server, &ev.tool);
                        let is_b = (tail.len() - 1 - idx) & 1 == 0;
                        let expected = if is_b { b } else { a };
                        if cur == expected {
                            run_len += 1;
                            if ev.status == "error" || ev.status == "blocked" {
                                run_errors += 1;
                            }
                            if is_b {
                                *fp_counts_b.entry(ev.args_fingerprint.as_str()).or_insert(0) += 1;
                            } else {
                                *fp_counts_a.entry(ev.args_fingerprint.as_str()).or_insert(0) += 1;
                            }
                        } else {
                            break;
                        }
                    }
                }
                let last_two_has_error = tail[tail.len() - 2..]
                    .iter()
                    .any(|e| e.status == "error" || e.status == "blocked");
                let max_fp_a = fp_counts_a.values().copied().max().unwrap_or(0);
                let max_fp_b = fp_counts_b.values().copied().max().unwrap_or(0);
                let active_error_oscillation = run_len >= 6 && run_errors >= 2 && last_two_has_error;
                let identical_args_oscillation = run_len >= 8 && max_fp_a >= 3 && max_fp_b >= 3;
                if (active_error_oscillation || identical_args_oscillation)
                    && seen_pp.insert((a.0.clone(), a.1.clone(), b.0.clone(), b.1.clone()))
                {
                    alerts.push(LoopAlert {
                        kind: "ping_pong_cycle".into(),
                        severity: if run_errors >= 2 { "high".into() } else { "medium".into() },
                        server: a.0.clone(),
                        tool: format!("{} ↔ {}", a.1, b.1),
                        repeat_count: run_len,
                        window_secs,
                        detail: format!(
                            "检测到高频往返震荡循环 · `{}` ↔ `{}` 连续交替 {run_len} 次",
                            a.1, b.1
                        ),
                        recommendation: "人工介入确认 Agent 是否卡在修改-报错循环中".into(),
                        args_fingerprint: String::new(),
                        secondary_server: Some(b.0.clone()),
                    });
                }
            }
        }
    }

    alerts.sort_by_key(|a| match a.severity.as_str() {
        "critical" => 0u8,
        "high" => 1u8,
        _ => 2u8,
    });
    alerts
}


pub fn active_loop_alert_for_pretool(
    cwd: Option<&str>,
    agent: &str,
    server: &str,
    tool: &str,
    args_fp: &str,
) -> Option<LoopAlert> {
    let path = default_trace_path()?;
    active_loop_alert_for_pretool_at(&path, cwd, agent, server, tool, args_fp)
}

pub(crate) fn ping_pong_matches(alert: &LoopAlert, server: &str, tool: &str) -> bool {
    if let Some((t_a, t_b)) = alert.tool.split_once(" ↔ ") {
        let srv_a = alert.server.as_str();
        let srv_b = alert.secondary_server.as_deref().unwrap_or(srv_a);
        (srv_a.eq_ignore_ascii_case(server) && t_a == tool)
            || (srv_b.eq_ignore_ascii_case(server) && t_b == tool)
    } else {
        alert.server.eq_ignore_ascii_case(server) && alert.tool == tool
    }
}


pub fn active_loop_alert_for_pretool_at(
    path: &Path,
    cwd: Option<&str>,
    agent: &str,
    server: &str,
    tool: &str,
    args_fp: &str,
) -> Option<LoopAlert> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return None;
    }
    if meta
        .modified()
        .ok()
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|elapsed| elapsed.as_secs() > 305)
    {
        return None;
    }

    let clean_cwd = cwd.map(|c| sanitize_excerpt(c, 160));
    let clean_agent = sanitize_excerpt(agent, 48);
    let clean_srv = sanitize_excerpt(server, 64);
    let clean_tool = sanitize_excerpt(tool, 80);

    let scoped = read_scoped_traces_for_loop_check(
        path,
        clean_cwd.as_deref(),
        &clean_agent,
        300,
        128,
    );
    if scoped.is_empty() {
        return None;
    }
    detect_loop_alerts(&scoped, 300).into_iter().find(|a| {
        if a.kind == "repeated_failure" {
            let fp_matches = a.args_fingerprint.is_empty() || a.args_fingerprint == args_fp;
            a.server.eq_ignore_ascii_case(&clean_srv) && a.tool == clean_tool && fp_matches
        } else if a.kind == "ping_pong_cycle" {
            ping_pong_matches(a, &clean_srv, &clean_tool)
        } else {
            false
        }
    })
}


pub fn summarize_tool_traces(hours: u32, limit: usize) -> ToolTraceReport {
    let effective_hours = hours.clamp(1, MAX_TRACE_HOURS);
    let path = match default_trace_path() {
        Some(p) => p,
        None => {
            return ToolTraceReport {
                hours_window: effective_hours,
                total_calls: 0,
                error_calls: 0,
                blocked_calls: 0,
                error_rate_pct: 0,
                avg_latency_ms: 0,
                total_response_tokens_est: 0,
                loop_alerts: Vec::new(),
                top_servers: Vec::new(),
                top_bloated_tools: Vec::new(),
                recent_events: Vec::new(),
            };
        }
    };
    summarize_tool_traces_at(&path, effective_hours, limit)
}

pub fn summarize_tool_traces_at(path: &Path, hours: u32, limit: usize) -> ToolTraceReport {
    let effective_hours = hours.clamp(1, MAX_TRACE_HOURS);
    let all = read_tool_traces_at(path, 0);
    let cutoff = Utc::now()
        .checked_sub_signed(ChronoDuration::hours(i64::from(effective_hours)))
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    let filtered_all: Vec<ToolTraceEvent> = all.into_iter().filter(|e| e.timestamp >= cutoff).collect();
    let loop_alerts = detect_loop_alerts(&filtered_all, 300);
    let filtered: Vec<ToolTraceEvent> = filtered_all
        .into_iter()
        .filter(|e| e.status != "reset")
        .collect();

    let total_calls = filtered.len();
    let error_calls = filtered.iter().filter(|e| e.status == "error").count();
    let blocked_calls = filtered
        .iter()
        .filter(|e| e.status == "blocked" || e.status == "loop_blocked")
        .count();
    let error_rate_pct = ((error_calls.saturating_add(blocked_calls)).saturating_mul(100))
        .checked_div(total_calls)
        .unwrap_or(0)
        .min(100) as u8;
    let total_latency: u128 = filtered.iter().map(|e| u128::from(e.latency_ms)).sum();
    let avg_latency_ms = total_latency
        .checked_div(total_calls as u128)
        .unwrap_or(0)
        .min(u128::from(u64::MAX)) as u64;
    let total_response_tokens_est: usize = filtered
        .iter()
        .fold(0usize, |acc, e| acc.saturating_add(e.response_tokens_est));

    let mut srv_map: HashMap<String, (usize, usize, usize, u128, usize)> = HashMap::new();
    let mut tool_map: HashMap<(String, String), (usize, usize, usize)> = HashMap::new();
    for ev in &filtered {
        let s = srv_map.entry(ev.server.clone()).or_insert((0, 0, 0, 0, 0));
        s.0 = s.0.saturating_add(1);
        if ev.status == "error" {
            s.1 = s.1.saturating_add(1);
        } else if ev.status == "blocked" || ev.status == "loop_blocked" {
            s.2 = s.2.saturating_add(1);
        }
        s.3 = s.3.saturating_add(u128::from(ev.latency_ms));
        s.4 = s.4.saturating_add(ev.response_tokens_est);

        let t = tool_map
            .entry((ev.server.clone(), ev.tool.clone()))
            .or_insert((0, 0, 0));
        t.0 = t.0.saturating_add(1);
        t.1 = t.1.max(ev.response_tokens_est);
        t.2 = t.2.saturating_add(ev.response_tokens_est);
    }

    let mut top_servers: Vec<TraceServerStat> = srv_map
        .into_iter()
        .map(|(server, (calls, errors, blocked, lat_sum, tok_sum))| TraceServerStat {
            server,
            calls,
            errors,
            blocked,
            avg_latency_ms: if calls > 0 {
                (lat_sum / (calls as u128)).min(u128::from(u64::MAX)) as u64
            } else {
                0
            },
            total_response_tokens_est: tok_sum,
        })
        .collect();
    top_servers.sort_by_key(|s| std::cmp::Reverse(s.calls));
    top_servers.truncate(10);

    let mut top_bloated_tools: Vec<TraceBloatedTool> = tool_map
        .into_iter()
        .map(|((server, tool), (calls, max_tok, tot_tok))| TraceBloatedTool {
            server,
            tool,
            calls,
            max_tokens_est: max_tok,
            total_tokens_est: tot_tok,
        })
        .collect();
    top_bloated_tools.sort_by_key(|t| std::cmp::Reverse(t.total_tokens_est));
    top_bloated_tools.truncate(8);

    let recent_events = filtered.into_iter().take(limit.max(1)).collect();

    ToolTraceReport {
        hours_window: effective_hours,
        total_calls,
        error_calls,
        blocked_calls,
        error_rate_pct,
        avg_latency_ms,
        total_response_tokens_est,
        loop_alerts,
        top_servers,
        top_bloated_tools,
        recent_events,
    }
}

