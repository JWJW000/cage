use crate::{CageError, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAX_TRACE_LINES: usize = 2000;
const KEEP_TRACE_LINES: usize = 1000;
const ROTATE_CHECK_BYTES: u64 = 1024 * 1024;
const MAX_SUMMARY_READ_BYTES: u64 = 8 * 1024 * 1024;
const MAX_TRACE_HOURS: u32 = 24 * 365 * 10;

#[cfg(unix)]
struct TraceLockGuard {
    _file: fs::File,
}

#[cfg(unix)]
fn acquire_trace_lock(trace_path: &Path, exclusive: bool) -> Result<Option<TraceLockGuard>> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    let lock_path = trace_path.with_extension("lock");
    if !exclusive && !lock_path.exists() {
        return Ok(None);
    }
    if let Some(parent) = lock_path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return if exclusive {
                    Err(CageError::SafetyBlocked(
                        "拒绝在符号链接或非目录配置路径中创建追踪锁".into(),
                    ))
                } else {
                    Ok(None)
                };
            }
        } else if exclusive {
            fs::create_dir_all(parent)?;
        } else {
            return Ok(None);
        }
        if exclusive {
            if let Ok(pmeta) = fs::symlink_metadata(parent) {
                if !pmeta.file_type().is_symlink() && pmeta.is_dir() {
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return if exclusive {
                Err(CageError::SafetyBlocked(
                    "安全拦截：tool-trace.lock 不是普通文件".into(),
                ))
            } else {
                Ok(None)
            };
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    if exclusive {
        opts.write(true).create(true).truncate(false).mode(0o600);
    }
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = match opts.open(&lock_path) {
        Ok(f) => f,
        Err(e) if !exclusive => {
            let _ = e;
            return Ok(None);
        }
        Err(e) => return Err(CageError::Io(e)),
    };
    if exclusive {
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(Some(TraceLockGuard { _file: file }));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return if exclusive {
                Err(CageError::Io(err))
            } else {
                Ok(None)
            };
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolTraceEvent {
    pub timestamp: DateTime<Utc>,
    pub source: String, // "gateway" | "hook"
    pub agent: String,
    pub server: String,
    pub tool: String,
    pub status: String, // "ok" | "error" | "blocked"
    pub latency_ms: u64,
    pub response_tokens_est: usize,
    pub args_fingerprint: String,
    pub excerpt: String,
    #[serde(default)]
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopAlert {
    pub kind: String, // "repeated_failure" | "ping_pong_cycle"
    pub severity: String, // "critical" | "high" | "medium"
    pub server: String,
    pub tool: String,
    pub repeat_count: usize,
    pub window_secs: i64,
    pub detail: String,
    pub recommendation: String,
    #[serde(default)]
    pub args_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_server: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceServerStat {
    pub server: String,
    pub calls: usize,
    pub errors: usize,
    pub blocked: usize,
    pub avg_latency_ms: u64,
    pub total_response_tokens_est: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceBloatedTool {
    pub server: String,
    pub tool: String,
    pub calls: usize,
    pub max_tokens_est: usize,
    pub total_tokens_est: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolTraceReport {
    pub hours_window: u32,
    pub total_calls: usize,
    pub error_calls: usize,
    pub blocked_calls: usize,
    pub error_rate_pct: u8,
    pub avg_latency_ms: u64,
    pub total_response_tokens_est: usize,
    pub loop_alerts: Vec<LoopAlert>,
    pub top_servers: Vec<TraceServerStat>,
    pub top_bloated_tools: Vec<TraceBloatedTool>,
    pub recent_events: Vec<ToolTraceEvent>,
}

pub fn default_trace_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("tool-trace.jsonl"))
}

pub fn fingerprint_text(raw: &str) -> String {
    // Fast deterministic 64-bit FNV-1a hex digest (never stores raw secret values)
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in raw.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn coalesce_split_quotes_for_dlp(raw: &str) -> String {
    raw.replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\\"", "\"")
        .replace("''", "")
        .replace("\"\"", "")
        .replace("'\"", "")
        .replace("\"'", "")
        .replace("\\\n", "")
}

fn sanitize_excerpt(raw: &str, max_chars: usize) -> String {
    // Normalize escaped newlines/CRLF and adjacent shell quote boundaries BEFORE DLP redaction
    // so CRLF PEM private key bodies and `'sk-proj-'"..."` split-quote tokens are fully redacted.
    let coalesced = coalesce_split_quotes_for_dlp(raw);
    let red_coalesced = crate::guard::redact_secrets_in_text(&coalesced);
    let red = crate::guard::redact_secrets_in_text(&coalesce_split_quotes_for_dlp(&red_coalesced));
    let collapsed = red.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = collapsed.chars().take(max_chars).collect();
    if collapsed.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn sanitize_trace_event(ev: &ToolTraceEvent) -> ToolTraceEvent {
    let mut clean = ev.clone();
    clean.source = sanitize_excerpt(&clean.source, 32);
    clean.status = match clean.status.trim().to_ascii_lowercase().as_str() {
        "ok" => "ok".into(),
        "error" => "error".into(),
        "blocked" => "blocked".into(),
        "loop_blocked" => "loop_blocked".into(),
        "reset" => "reset".into(),
        _ => "error".into(),
    };
    clean.agent = sanitize_excerpt(&clean.agent, 48);
    clean.server = sanitize_excerpt(&clean.server, 64);
    clean.tool = sanitize_excerpt(&clean.tool, 80);
    clean.args_fingerprint = sanitize_excerpt(&clean.args_fingerprint, 64);
    clean.excerpt = sanitize_excerpt(&clean.excerpt, 120);
    clean.cwd = clean.cwd.map(|c| sanitize_excerpt(&c, 160));
    clean
}

/// Host-side direct append without falling back to `approval.sock` relay (prevents self-connect recursion).
pub fn append_tool_trace_direct(ev: &ToolTraceEvent) -> Result<()> {
    let Some(path) = default_trace_path() else {
        return Ok(());
    };
    append_tool_trace_at(&path, ev)
}

pub fn append_tool_trace(ev: &ToolTraceEvent) -> Result<()> {
    let Some(path) = default_trace_path() else {
        return Ok(());
    };
    match append_tool_trace_sanitized_at(&path, ev) {
        Ok(_) => Ok(()),
        Err(CageError::Io(ref io_err))
            if io_err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            let clean = sanitize_trace_event(ev);
            if let Ok(val) = serde_json::to_value(&clean) {
                if crate::approval::relay_trace_event(&val) {
                    return Ok(());
                }
            }
            Err(CageError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                io_err.to_string(),
            )))
        }
        Err(other) => Err(other),
    }
}

pub fn append_tool_trace_at(path: &Path, ev: &ToolTraceEvent) -> Result<()> {
    append_tool_trace_sanitized_at(path, ev).map(|_| ())
}

pub(crate) fn append_tool_trace_sanitized_at(
    path: &Path,
    ev: &ToolTraceEvent,
) -> Result<ToolTraceEvent> {
    if let Some(parent) = path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return Err(CageError::SafetyBlocked(
                    "拒绝向符号链接或非目录形态的配置目录写入工具追踪日志".into(),
                ));
            }
        } else {
            fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(pmeta) = fs::symlink_metadata(parent) {
                if !pmeta.file_type().is_symlink() && pmeta.is_dir() {
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }
    }

    #[cfg(unix)]
    let _lock = acquire_trace_lock(path, true)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(
                "拒绝向符号链接或非普通文件写入工具追踪日志".into(),
            ));
        }
    }

    let clean = sanitize_trace_event(ev);
    let line = serde_json::to_string(&clean)?;
    let mut open_opts = OpenOptions::new();
    open_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = open_opts.open(path)?;
    // Single write_all call under O_APPEND prevents two-syscall newline interleaving.
    let payload = format!("{line}\n");
    file.write_all(payload.as_bytes())?;
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    drop(file);

    // Bounded rotation with O_NOFOLLOW and byte budget so multibyte UTF-8 never thrashes rotation.
    if file_len > ROTATE_CHECK_BYTES {
        let mut r_opts = OpenOptions::new();
        r_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            r_opts.custom_flags(libc::O_NOFOLLOW);
        }
        if let Ok(rf) = r_opts.open(path) {
            let mut bytes = Vec::new();
            if rf.take(MAX_SUMMARY_READ_BYTES).read_to_end(&mut bytes).is_ok() {
                let raw = String::from_utf8_lossy(&bytes);
                let valid_lines: Vec<&str> = raw
                    .lines()
                    .filter(|l| serde_json::from_str::<ToolTraceEvent>(l).is_ok())
                    .collect();
                let raw_line_count = raw.lines().filter(|l| !l.trim().is_empty()).count();
                if valid_lines.len() > MAX_TRACE_LINES
                    || raw_line_count != valid_lines.len()
                    || file_len > ROTATE_CHECK_BYTES * 2
                {
                    let mut kept_rev: Vec<&str> = Vec::new();
                    let mut kept_bytes = 0usize;
                    let byte_budget = ROTATE_CHECK_BYTES as usize;
                    for &l in valid_lines.iter().rev() {
                        if kept_rev.len() >= KEEP_TRACE_LINES {
                            break;
                        }
                        if !kept_rev.is_empty() && kept_bytes + l.len() + 1 > byte_budget {
                            break;
                        }
                        kept_bytes += l.len() + 1;
                        kept_rev.push(l);
                    }
                    kept_rev.reverse();
                    let rotated = if kept_rev.is_empty() {
                        String::new()
                    } else {
                        format!("{}\n", kept_rev.join("\n"))
                    };
                    let _ = crate::config::write_private_atomic_file(path, rotated.as_bytes());
                }
            }
        }
    }
    Ok(clean)
}

pub fn read_tool_traces_at(path: &Path, limit: usize) -> Vec<ToolTraceEvent> {
    if let Some(parent) = path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return Vec::new();
            }
        }
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Vec::new();
    }
    #[cfg(unix)]
    let _lock = acquire_trace_lock(path, false).ok().flatten();

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let Ok(mut f) = open_opts.open(path) else {
        return Vec::new();
    };
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let max_read = if limit > 0 && file_len > ROTATE_CHECK_BYTES {
        ((limit as u64).saturating_mul(1024)).clamp(64 * 1024, 512 * 1024)
    } else {
        MAX_SUMMARY_READ_BYTES
    };
    let mut skipped_partial = false;
    if file_len > max_read && f.seek(SeekFrom::End(-(max_read as i64))).is_ok() {
        skipped_partial = true;
    }
    let mut buf = Vec::new();
    if f.take(max_read.saturating_add(64 * 1024))
        .read_to_end(&mut buf)
        .is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let raw = if skipped_partial {
        if let Some(pos) = text.find('\n') {
            text[pos + 1..].to_string()
        } else {
            String::new()
        }
    } else {
        text
    };

    // Preserve reverse file order on equal timestamps so newer recoveries always precede older errors
    let mut indexed: Vec<(usize, ToolTraceEvent)> = raw
        .lines()
        .enumerate()
        .filter_map(|(idx, l)| serde_json::from_str::<ToolTraceEvent>(l).ok().map(|e| (idx, e)))
        .collect();
    indexed.sort_by_key(|(idx, e)| (std::cmp::Reverse(e.timestamp), std::cmp::Reverse(*idx)));
    let mut events: Vec<ToolTraceEvent> = indexed.into_iter().map(|(_, e)| e).collect();
    if limit > 0 {
        events.truncate(limit);
    }
    events
}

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
            ev.cwd.clone().unwrap_or_default(),
            ev.agent.clone(),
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
                *exact_streaks
                    .entry((ev.server.clone(), ev.tool.clone(), ev.args_fingerprint.clone()))
                    .or_insert(0) += 1;
                *tool_streaks.entry(tk).or_insert(0) += 1;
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
                    args_fingerprint: fp,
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

        // 2. Rapid A-B-A-B-A-B ping-pong oscillation (requires errors OR repeated identical args >= 8 turns
        // so normal productive `Read ↔ Edit` across different files never false-fires!)
        let chrono_recent: Vec<&ToolTraceEvent> = part.iter().rev().copied().collect();
        if chrono_recent.len() >= 6 {
            let tail = &chrono_recent[chrono_recent.len().saturating_sub(14)..];
            if tail.len() >= 6 {
                let a = (&tail[tail.len() - 2].server, &tail[tail.len() - 2].tool);
                let b = (&tail[tail.len() - 1].server, &tail[tail.len() - 1].tool);
                let mut run_len = 0usize;
                let mut run_errors = 0usize;
                let mut fp_counts: HashMap<(&str, &str, &str), usize> = HashMap::new();
                if a != b {
                    for idx in (0..tail.len()).rev() {
                        let ev = tail[idx];
                        let cur = (&ev.server, &ev.tool);
                        let expected = if (tail.len() - 1 - idx) & 1 == 0 { b } else { a };
                        if cur == expected {
                            run_len += 1;
                            if ev.status == "error" || ev.status == "blocked" {
                                run_errors += 1;
                            }
                            *fp_counts
                                .entry((ev.server.as_str(), ev.tool.as_str(), ev.args_fingerprint.as_str()))
                                .or_insert(0) += 1;
                        } else {
                            break;
                        }
                    }
                }
                let max_same_fp = fp_counts.values().copied().max().unwrap_or(0);
                let is_true_oscillation =
                    (run_len >= 6 && run_errors >= 1) || (run_len >= 8 && max_same_fp >= 3);
                if is_true_oscillation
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

/// Record a manual reset barrier so active runaway loop circuit-breaker alerts clear immediately.
pub fn record_loop_reset_marker(cwd: Option<&str>, agent: Option<&str>) -> Result<()> {
    let Some(path) = default_trace_path() else {
        return Ok(());
    };
    record_loop_reset_marker_at(&path, cwd, agent)
}

pub fn record_loop_reset_marker_at(
    path: &Path,
    cwd: Option<&str>,
    agent: Option<&str>,
) -> Result<()> {
    let ev = ToolTraceEvent {
        timestamp: Utc::now(),
        source: "operator".into(),
        agent: agent.unwrap_or("*").to_string(),
        server: "cage".into(),
        tool: "loop_reset".into(),
        status: "reset".into(),
        latency_ms: 0,
        response_tokens_est: 0,
        args_fingerprint: String::new(),
        excerpt: "手动解除死循环熔断".into(),
        cwd: cwd
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    };
    append_tool_trace_at(path, &ev)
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

fn ping_pong_matches(alert: &LoopAlert, server: &str, tool: &str) -> bool {
    if let Some((t_a, t_b)) = alert.tool.split_once(" ↔ ") {
        let srv_a = alert.server.as_str();
        let srv_b = alert.secondary_server.as_deref().unwrap_or(srv_a);
        (srv_a.eq_ignore_ascii_case(server) && t_a == tool)
            || (srv_b.eq_ignore_ascii_case(server) && t_b == tool)
    } else {
        alert.server.eq_ignore_ascii_case(server) && alert.tool == tool
    }
}

/// Canonical hook `cwd` extractor shared between PreToolUse (`guard/hook_eval.rs`) and
/// PostToolUse (`trace.rs`) so omitted/empty `cwd` never breaks loop-breaker partition matching.
pub(crate) fn extract_hook_cwd(payload: &serde_json::Value) -> Option<String> {
    payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            payload
                .get("workspace_roots")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.iter().find_map(|x| x.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.display().to_string())
        })
}

/// Canonical `(server, tool)` extractor shared between PreToolUse and PostToolUse hooks.
pub(crate) fn extract_hook_server_and_tool(
    payload: &serde_json::Value,
    tool_name: &str,
    is_cursor_shell: bool,
) -> (String, String) {
    if is_cursor_shell {
        return ("local".to_string(), "Bash".to_string());
    }
    let explicit_server = payload
        .get("server")
        .or_else(|| payload.get("server_name"))
        .or_else(|| payload.get("mcp_server"))
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(s) = explicit_server {
        (s.to_string(), tool_name.to_string())
    } else if let Some(rest) = tool_name.strip_prefix("mcp__") {
        let mut parts = rest.splitn(2, "__");
        let s = parts.next().unwrap_or("mcp").to_string();
        let t = parts.next().unwrap_or(rest).to_string();
        (s, t)
    } else if let Some(rest) = tool_name.strip_prefix("mcp_") {
        let mut parts = rest.splitn(2, '_');
        let s = parts.next().unwrap_or("mcp").to_string();
        let t = parts.next().unwrap_or(rest).to_string();
        (s, t)
    } else {
        ("local".to_string(), tool_name.to_string())
    }
}

fn read_scoped_traces_for_loop_check(
    path: &Path,
    clean_cwd: Option<&str>,
    clean_agent: &str,
    window_secs: i64,
    per_partition_limit: usize,
) -> Vec<ToolTraceEvent> {
    let all = read_tool_traces_at(path, 0);
    if all.is_empty() {
        return Vec::new();
    }
    let cutoff = Utc::now() - ChronoDuration::seconds(window_secs.max(30));
    let mut scoped: Vec<ToolTraceEvent> = all
        .into_iter()
        .filter(|e| {
            if e.timestamp < cutoff {
                return false;
            }
            if e.status == "reset" && e.source == "operator" {
                return true;
            }
            e.status != "loop_blocked"
                && e.cwd.as_deref() == clean_cwd
                && e.agent.eq_ignore_ascii_case(clean_agent)
                && !(e.source == "hook-relay"
                    && ((e.status != "error" && e.status != "blocked")
                        || e.args_fingerprint.trim().is_empty()))
        })
        .collect();
    if per_partition_limit > 0 && scoped.len() > per_partition_limit {
        scoped.truncate(per_partition_limit);
    }
    scoped
}

pub fn active_loop_alert_for_pretool_at(
    path: &Path,
    cwd: Option<&str>,
    agent: &str,
    server: &str,
    tool: &str,
    args_fp: &str,
) -> Option<LoopAlert> {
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
    // Untrusted `hook-relay` events may only trigger exact-args loop breaks, never wildcard
    // empty-fingerprint tool-wide lockouts.
    let only_hook_relay_for_tool = scoped
        .iter()
        .filter(|e| {
            e.server.eq_ignore_ascii_case(&clean_srv)
                && e.tool == clean_tool
                && (e.status == "error" || e.status == "blocked")
        })
        .all(|e| e.source == "hook-relay");

    detect_loop_alerts(&scoped, 300).into_iter().find(|a| {
        if a.kind == "repeated_failure" {
            let fp_matches = if a.args_fingerprint.is_empty() {
                !only_hook_relay_for_tool
            } else {
                a.args_fingerprint == args_fp
            };
            a.server.eq_ignore_ascii_case(&clean_srv) && a.tool == clean_tool && fp_matches
        } else if a.kind == "ping_pong_cycle" {
            ping_pong_matches(a, &clean_srv, &clean_tool)
        } else {
            false
        }
    })
}

/// Record a PostToolUse / PostToolUseFailure / AfterTool / afterShellExecution / afterMCPExecution
/// hook payload into `tool-trace.jsonl` and return a matching LoopAlert if a runaway loop is detected.
pub fn ingest_post_tool_hook(
    raw_stdin: &str,
    event_hint: Option<&str>,
    trace_path: Option<&Path>,
) -> Result<Option<LoopAlert>> {
    let val: serde_json::Value = match serde_json::from_str(raw_stdin) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let hook_ev = event_hint
        .or_else(|| val.get("hook_event_name").and_then(|x| x.as_str()))
        .unwrap_or("PostToolUse");
    let is_cursor_shell = hook_ev.eq_ignore_ascii_case("afterShellExecution")
        || (val.get("tool_name").is_none()
            && val.get("tool").is_none()
            && val.get("command").and_then(|x| x.as_str()).is_some());
    let tool = if is_cursor_shell {
        "Bash".to_string()
    } else {
        val.get("tool_name")
            .or_else(|| val.get("tool"))
            .and_then(|x| x.as_str())
            .unwrap_or("unknown")
            .to_string()
    };
    let cwd = extract_hook_cwd(&val);
    let agent = if val.get("conversation_id").is_some()
        || hook_ev.eq_ignore_ascii_case("afterShellExecution")
        || hook_ev.eq_ignore_ascii_case("afterMCPExecution")
    {
        "Cursor"
    } else if hook_ev.eq_ignore_ascii_case("AfterTool") {
        "Gemini CLI"
    } else if val.get("agent").and_then(|x| x.as_str()) == Some("codex") {
        "Codex CLI"
    } else {
        "Claude Code"
    };

    let (server, clean_tool) = extract_hook_server_and_tool(&val, &tool, is_cursor_shell);

    let input_str = if is_cursor_shell {
        val.get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        val.get("tool_input")
            .or_else(|| val.get("arguments"))
            .or_else(|| val.get("input"))
            .map(|v| v.to_string())
            .unwrap_or_default()
    };
    let resp_str = val
        .get("tool_response")
        .or_else(|| val.get("result"))
        .or_else(|| val.get("output"))
        .or_else(|| val.get("error"))
        .map(|v| v.to_string())
        .unwrap_or_default();
    let exit_nonzero = val
        .get("exit_code")
        .or_else(|| val.get("exitCode"))
        .and_then(|n| n.as_i64())
        .is_some_and(|c| c != 0);
    let has_truthy_error = val.get("error").is_some_and(|e| match e {
        serde_json::Value::Null | serde_json::Value::Bool(false) => false,
        serde_json::Value::String(s) => !s.trim().is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(m) => !m.is_empty(),
        _ => true,
    });
    let is_fail = hook_ev.eq_ignore_ascii_case("PostToolUseFailure")
        || exit_nonzero
        || has_truthy_error
        || val
            .get("status")
            .and_then(|s| s.as_str())
            .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "error" | "failed" | "failure"))
        || val
            .get("tool_response")
            .and_then(|r| r.get("isError").or_else(|| r.get("is_error")))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);

    let ev = ToolTraceEvent {
        timestamp: Utc::now(),
        source: "hook".into(),
        agent: agent.into(),
        server: server.clone(),
        tool: clean_tool.clone(),
        status: if is_fail { "error".into() } else { "ok".into() },
        latency_ms: val
            .get("duration_ms")
            .or_else(|| val.get("duration"))
            .and_then(|n| n.as_u64())
            .unwrap_or(0),
        response_tokens_est: resp_str.chars().count() / 4,
        args_fingerprint: fingerprint_text(&input_str),
        excerpt: sanitize_excerpt(
            if is_fail && !resp_str.is_empty() {
                &resp_str
            } else {
                &input_str
            },
            100,
        ),
        cwd: cwd.clone(),
    };

    let path = match trace_path {
        Some(p) => p.to_path_buf(),
        None => match default_trace_path() {
            Some(p) => p,
            None => return Ok(None),
        },
    };
    let clean = match append_tool_trace_sanitized_at(&path, &ev) {
        Ok(c) => c,
        Err(CageError::Io(ref io_err))
            if io_err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            let c = sanitize_trace_event(&ev);
            if let Ok(val) = serde_json::to_value(&c) {
                let _ = crate::approval::relay_trace_event(&val);
            }
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    let scoped = read_scoped_traces_for_loop_check(
        &path,
        clean.cwd.as_deref(),
        &clean.agent,
        300,
        128,
    );
    let alerts = detect_loop_alerts(&scoped, 300);
    Ok(alerts.into_iter().find(|a| {
        if a.kind == "ping_pong_cycle" {
            ping_pong_matches(a, &clean.server, &clean.tool)
        } else {
            a.server.eq_ignore_ascii_case(&clean.server) && a.tool == clean.tool
        }
    }))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traces_redacts_secrets_and_detects_repeated_failure_and_ping_pong_loops() {
        let dir = std::env::temp_dir().join(format!("cage_trace_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("tool-trace.jsonl");
        let secret = ["sk-", "proj-", "TRACE1234567890abcdef1234567890abcdef"].concat();

        for _ in 0..4 {
            let payload = serde_json::json!({
                "hook_event_name": "PostToolUseFailure",
                "tool_name": "mcp__github__create_issue",
                "tool_input": { "body": format!("token={secret}") },
                "error": "HTTP 401 Unauthorized"
            })
            .to_string();
            let _ = ingest_post_tool_hook(&payload, None, Some(&path)).unwrap();
        }

        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(&secret), "trace leaked raw secret: {raw}");

        let report = summarize_tool_traces_at(&path, 24, 20);
        assert_eq!(report.total_calls, 4);
        assert_eq!(report.error_calls, 4);
        assert_eq!(report.error_rate_pct, 100);
        assert!(!report.loop_alerts.is_empty());
        assert_eq!(report.loop_alerts[0].kind, "repeated_failure");
        assert_eq!(report.loop_alerts[0].server, "github");

        let ok_payload = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "mcp__github__create_issue",
            "tool_input": { "body": "fixed" }
        })
        .to_string();
        assert!(ingest_post_tool_hook(&ok_payload, None, Some(&path)).unwrap().is_none());
        let after_ok = summarize_tool_traces_at(&path, 24, 20);
        assert!(after_ok.loop_alerts.is_empty());

        let path_ok = dir.join("normal.jsonl");
        for i in 0..4 {
            let r = serde_json::json!({
                "hook_event_name": "PostToolUse",
                "cwd": "/tmp/normal",
                "tool_name": "Read",
                "tool_input": { "file_path": format!("src/mod_{i}.rs") }
            })
            .to_string();
            let e = serde_json::json!({
                "hook_event_name": "PostToolUse",
                "cwd": "/tmp/normal",
                "tool_name": "Edit",
                "tool_input": { "file_path": format!("src/mod_{i}.rs"), "new_string": format!("v{i}") }
            })
            .to_string();
            assert!(ingest_post_tool_hook(&r, None, Some(&path_ok)).unwrap().is_none());
            assert!(ingest_post_tool_hook(&e, None, Some(&path_ok)).unwrap().is_none());
        }
        assert!(summarize_tool_traces_at(&path_ok, 24, 20).loop_alerts.is_empty());

        let path_pp = dir.join("pingpong.jsonl");
        let mut last_alert = None;
        for i in 0..3 {
            let e = serde_json::json!({
                "hook_event_name": "PostToolUse",
                "cwd": "/tmp/stuck",
                "tool_name": "Edit",
                "tool_input": { "file_path": "src/app.rs", "new_string": format!("try {i}") }
            })
            .to_string();
            let b = serde_json::json!({
                "hook_event_name": "PostToolUseFailure",
                "cwd": "/tmp/stuck",
                "tool_name": "Bash",
                "tool_input": { "command": "cargo test" },
                "error": "compile failed"
            })
            .to_string();
            let _ = ingest_post_tool_hook(&e, None, Some(&path_pp)).unwrap();
            last_alert = ingest_post_tool_hook(&b, None, Some(&path_pp)).unwrap();
        }
        assert_eq!(last_alert.as_ref().map(|a| a.kind.as_str()), Some("ping_pong_cycle"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave7_trace_reset_and_loop_blocked_prevent_self_lockout_and_power_pretool_brake() {
        let dir = std::env::temp_dir().join(format!("cage_trace_w7_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tool-trace.jsonl");
        let fp = fingerprint_text(r#"{"command":"cargo test"}"#);

        for _ in 0..4 {
            append_tool_trace_at(
                &path,
                &ToolTraceEvent {
                    timestamp: Utc::now(),
                    source: "hook".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "error".into(),
                    latency_ms: 120,
                    response_tokens_est: 40,
                    args_fingerprint: fp.clone(),
                    excerpt: "compile failed".into(),
                    cwd: Some("/tmp/proj".into()),
                },
            )
            .unwrap();
        }
        append_tool_trace_at(
            &path,
            &ToolTraceEvent {
                timestamp: Utc::now(),
                source: "gateway".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "loop_blocked".into(),
                latency_ms: 0,
                response_tokens_est: 0,
                args_fingerprint: fp.clone(),
                excerpt: "loop breaker".into(),
                cwd: Some("/tmp/proj".into()),
            },
        )
        .unwrap();

        let hit = active_loop_alert_for_pretool_at(
            &path,
            Some("/tmp/proj"),
            "Claude Code",
            "local",
            "Bash",
            &fp,
        );
        assert!(hit.is_some());
        assert_eq!(hit.unwrap().repeat_count, 4);

        let other_fp = fingerprint_text(r#"{"command":"cargo check"}"#);
        assert!(active_loop_alert_for_pretool_at(
            &path,
            Some("/tmp/proj"),
            "Claude Code",
            "local",
            "Bash",
            &other_fp
        )
        .is_none());

        record_loop_reset_marker_at(&path, Some("/tmp/proj"), None).unwrap();
        assert!(active_loop_alert_for_pretool_at(
            &path,
            Some("/tmp/proj"),
            "Claude Code",
            "local",
            "Bash",
            &fp
        )
        .is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adversarial_hardening_overflow_invalid_utf8_dlp_and_loop_detection() {
        let dir = std::env::temp_dir().join(format!(
            "cage-trace-adv-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tool-trace.jsonl");

        for _ in 0..2 {
            let pay = serde_json::json!({
                "hook_event_name": "PostToolUse",
                "tool_name": "Bash",
                "tool_input": { "command": "echo hi" },
                "duration_ms": u64::MAX
            })
            .to_string();
            ingest_post_tool_hook(&pay, Some("PostToolUse"), Some(&path)).unwrap();
        }
        let rep = summarize_tool_traces_at(&path, u32::MAX, 10);
        assert_eq!(rep.total_calls, 2);
        assert_eq!(rep.avg_latency_ms, u64::MAX);
        assert_eq!(summarize_tool_traces_at(&path, 0, 10).hours_window, 1);

        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"\xff\xfe bad utf8\n").unwrap();
        drop(f);
        assert_eq!(read_tool_traces_at(&path, 0).len(), 2);

        let path_dlp = dir.join("dlp-trace.jsonl");
        let secret_payloads = [
            (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"PGPASSWORD=\"ProdDbP4ssW0rd99!\" psql"}}"#, "ProdDbP4ssW0rd99!"), // cage-allow-secret
            (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY9876543210 aws s3 ls"}}"#, "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9876543210"), // cage-allow-secret
            (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"MY_API_KEY=Zk9mPq2Rs7Tv4Wx8Yz1Ab3Cd5Ef7Gh90 curl x"}}"#, "Zk9mPq2Rs7Tv4Wx8Yz1Ab3Cd5Ef7Gh90"), // cage-allow-secret
            (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"redis-cli -u redis://:R3d1sS3cr3t99@10.0.0.5:6379"}}"#, "R3d1sS3cr3t99"), // cage-allow-secret
            (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"curl -H 'Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQ5OSE=' https://x"}}"#, "YWRtaW46U3VwZXJTZWNyZXQ5OSE="), // cage-allow-secret
            (r#"{"hook_event_name":"PostToolUseFailure","tool_name":"Read","tool_input":{"path":"k"},"error":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7x9K2mN4pQ8rT1vW3yZ5bC6dF8gH0jL2nP4qR6sU8wX0yA2cE"}"#, "MIIEpAIBAAKCAQEA"), // cage-allow-secret
            (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"echo sk-proj-''AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"}}"#, "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"), // cage-allow-secret
        ];
        for (p, secret) in secret_payloads {
            ingest_post_tool_hook(p, None, Some(&path_dlp)).unwrap();
            let raw = fs::read_to_string(&path_dlp).unwrap();
            assert!(!raw.contains(secret), "trace leaked secret: {secret}");
        }

        let path_err = dir.join("err-false.jsonl");
        for _ in 0..4 {
            ingest_post_tool_hook(
                r#"{"hook_event_name":"PostToolUse","cwd":"/tmp/okws","tool_name":"Read","tool_input":{"path":"a"},"error":false}"#,
                Some("PostToolUse"),
                Some(&path_err),
            )
            .unwrap();
        }
        assert_eq!(summarize_tool_traces_at(&path_err, 1, 10).error_calls, 0);

        let now = Utc::now();
        let path_loop = dir.join("loop.jsonl");
        for ws in ["/tmp/wsA", "/tmp/wsB"] {
            for _ in 0..4 {
                append_tool_trace_at(
                    &path_loop,
                    &ToolTraceEvent {
                        timestamp: now,
                        source: "hook".into(),
                        agent: "Claude Code".into(),
                        server: "local".into(),
                        tool: "Bash".into(),
                        status: "error".into(),
                        latency_ms: 1,
                        response_tokens_est: 1,
                        args_fingerprint: "samefp".into(),
                        excerpt: "err".into(),
                        cwd: Some(ws.into()),
                    },
                )
                .unwrap();
            }
        }
        assert_eq!(summarize_tool_traces_at(&path_loop, 1, 20).loop_alerts.len(), 2);

        append_tool_trace_at(
            &path_loop,
            &ToolTraceEvent {
                timestamp: now,
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "ok".into(),
                latency_ms: 1,
                response_tokens_est: 1,
                args_fingerprint: "samefp".into(),
                excerpt: "recovered".into(),
                cwd: Some("/tmp/wsA".into()),
            },
        )
        .unwrap();
        assert_eq!(summarize_tool_traces_at(&path_loop, 1, 20).loop_alerts.len(), 1);

        let path_pp = dir.join("pp.jsonl");
        for i in 0..6 {
            let (srv, tool, st) = if i % 2 == 0 {
                ("local", "EditFile", "ok")
            } else {
                ("github", "ReadFile", "error")
            };
            append_tool_trace_at(
                &path_pp,
                &ToolTraceEvent {
                    timestamp: now + ChronoDuration::seconds(i),
                    source: "hook".into(),
                    agent: "Claude Code".into(),
                    server: srv.into(),
                    tool: tool.into(),
                    status: st.into(),
                    latency_ms: 1,
                    response_tokens_est: 1,
                    args_fingerprint: format!("fp{i}"),
                    excerpt: "x".into(),
                    cwd: Some("/tmp/ppws".into()),
                },
            )
            .unwrap();
        }
        assert!(active_loop_alert_for_pretool_at(
            &path_pp,
            Some("/tmp/ppws"),
            "Claude Code",
            "local",
            "Read",
            "x"
        )
        .is_none());
        assert!(active_loop_alert_for_pretool_at(
            &path_pp,
            Some("/tmp/ppws"),
            "Claude Code",
            "github",
            "ReadFile",
            "x"
        )
        .is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hook_relay_ok_events_cannot_clear_active_loop_break_streak() {
        let dir = std::env::temp_dir().join(format!("cage_trace_p6_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trace.jsonl");
        let now = Utc::now();

        for i in 0..4 {
            append_tool_trace_at(
                &path,
                &ToolTraceEvent {
                    timestamp: now + ChronoDuration::seconds(i),
                    source: "hook".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "error".into(),
                    latency_ms: 1,
                    response_tokens_est: 1,
                    args_fingerprint: "same-fp".into(),
                    excerpt: "err".into(),
                    cwd: Some("/tmp/ws".into()),
                },
            )
            .unwrap();
        }
        for i in 0..40 {
            append_tool_trace_at(
                &path,
                &ToolTraceEvent {
                    timestamp: now + ChronoDuration::seconds(10 + i),
                    source: "hook-relay".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "ok".into(),
                    latency_ms: 1,
                    response_tokens_est: 1,
                    args_fingerprint: "same-fp".into(),
                    excerpt: "forged ok".into(),
                    cwd: Some("/tmp/ws".into()),
                },
            )
            .unwrap();
        }
        assert!(
            active_loop_alert_for_pretool_at(
                &path,
                Some("/tmp/ws"),
                "Claude Code",
                "local",
                "Bash",
                "same-fp"
            )
            .is_some(),
            "relayed ok filler events must not defeat CAGE-LOOP-BREAK"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase9_hardening_window_eviction_crlf_pem_split_quotes_and_agent_scoped_reset() {
        let dir = std::env::temp_dir().join(format!("cage_trace_p9_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trace.jsonl");
        let now = Utc::now();

        for i in 0..4 {
            append_tool_trace_at(
                &path,
                &ToolTraceEvent {
                    timestamp: now + ChronoDuration::seconds(i),
                    source: "hook".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "error".into(),
                    latency_ms: 1,
                    response_tokens_est: 1,
                    args_fingerprint: "evict-fp".into(),
                    excerpt: "err".into(),
                    cwd: Some("/tmp/ws".into()),
                },
            )
            .unwrap();
        }
        for i in 0..150 {
            append_tool_trace_at(
                &path,
                &ToolTraceEvent {
                    timestamp: now + ChronoDuration::seconds(10 + i),
                    source: "hook-relay".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: if i % 2 == 0 { "loop_blocked".into() } else { "error".into() },
                    latency_ms: 1,
                    response_tokens_est: 1,
                    args_fingerprint: "noise".into(),
                    excerpt: "noise".into(),
                    cwd: Some(if i % 2 == 0 { "/tmp/ws".into() } else { "/tmp/noise".into() }),
                },
            )
            .unwrap();
        }
        assert!(
            active_loop_alert_for_pretool_at(
                &path,
                Some("/tmp/ws"),
                "Claude Code",
                "local",
                "Bash",
                "evict-fp"
            )
            .is_some(),
            "150 noise/loop_blocked events must NOT evict active streak from loop-breaker window"
        );

        record_loop_reset_marker_at(&path, Some("/tmp/ws"), Some("Cursor")).unwrap();
        assert!(
            active_loop_alert_for_pretool_at(
                &path,
                Some("/tmp/ws"),
                "Claude Code",
                "local",
                "Bash",
                "evict-fp"
            )
            .is_some(),
            "resetting Cursor must not clear Claude Code's active alert"
        );
        record_loop_reset_marker_at(&path, Some("/tmp/ws"), Some("Claude Code")).unwrap();
        assert!(
            active_loop_alert_for_pretool_at(
                &path,
                Some("/tmp/ws"),
                "Claude Code",
                "local",
                "Bash",
                "evict-fp"
            )
            .is_none(),
            "resetting Claude Code must clear Claude Code's alert"
        );

        let pem_body = "MIIEpAIBAAKCAQEA7x9K2mN4pQ8rT1vW3yZ5bC6dF8gH0jL2nP4qR6sU8wX0yA2cE";
        let pem_hdr = format!("{}RSA PRIVATE {}-----", "-----BEGIN ", "KEY");
        let crlf_pem = format!("\"{pem_hdr}\\r\\n{pem_body}\"");
        let red_pem = sanitize_excerpt(&crlf_pem, 120);
        assert!(
            !red_pem.contains("MIIEpAIBAAKCAQEA"),
            "CRLF PEM key body must be fully redacted: {red_pem}"
        );

        let split_tok = format!(
            "echo '{}{}'\"{}\"",
            "sk-", "proj-", "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"
        );
        let red_split = sanitize_excerpt(&split_tok, 120);
        assert!(
            !red_split.contains("AbCdEf1234567890"),
            "split-quote secret must be fully redacted: {red_split}"
        );

        #[cfg(unix)]
        {
            let sym_dir = dir.join("sym_lock_test");
            fs::create_dir_all(&sym_dir).unwrap();
            let sym_trace = sym_dir.join("trace.jsonl");
            std::os::unix::fs::symlink("/tmp/nonexistent-trace-lock", sym_dir.join("trace.lock"))
                .unwrap();
            let res = append_tool_trace_at(
                &sym_trace,
                &ToolTraceEvent {
                    timestamp: now,
                    source: "hook".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "ok".into(),
                    latency_ms: 1,
                    response_tokens_est: 1,
                    args_fingerprint: "x".into(),
                    excerpt: "ok".into(),
                    cwd: Some("/tmp/ws".into()),
                },
            );
            assert!(res.is_err(), "symlinked trace.lock must fail closed");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase10c_hook_relay_cannot_trigger_empty_fingerprint_wildcard_lockout() {
        let dir = std::env::temp_dir().join(format!("cage_trace_p10c_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tool-trace.jsonl");
        let now = Utc::now();

        // 5 hook-relay errors with distinct args_fingerprints must NOT wildcard-block unrelated args
        for i in 0..5 {
            append_tool_trace_at(
                &path,
                &ToolTraceEvent {
                    timestamp: now - ChronoDuration::seconds(10 - i),
                    source: "hook-relay".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "error".into(),
                    latency_ms: 10,
                    response_tokens_est: 5,
                    args_fingerprint: format!("fp-{i}"),
                    excerpt: "err".into(),
                    cwd: Some("/tmp/ws-relay".into()),
                },
            )
            .unwrap();
        }
        assert!(
            active_loop_alert_for_pretool_at(
                &path,
                Some("/tmp/ws-relay"),
                "Claude Code",
                "local",
                "Bash",
                "completely-different-fp"
            )
            .is_none(),
            "hook-relay must never cause wildcard empty-fingerprint lockout on unrelated args"
        );

        // 4 hook-relay errors with empty args_fingerprint must also be ignored
        let path2 = dir.join("tool-trace-empty.jsonl");
        for i in 0..4 {
            append_tool_trace_at(
                &path2,
                &ToolTraceEvent {
                    timestamp: now - ChronoDuration::seconds(10 - i),
                    source: "hook-relay".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "error".into(),
                    latency_ms: 10,
                    response_tokens_est: 5,
                    args_fingerprint: String::new(),
                    excerpt: "err".into(),
                    cwd: Some("/tmp/ws-relay".into()),
                },
            )
            .unwrap();
        }
        assert!(active_loop_alert_for_pretool_at(
            &path2,
            Some("/tmp/ws-relay"),
            "Claude Code",
            "local",
            "Bash",
            "any-fp"
        )
        .is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
