use super::*;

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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    // Single write_all call under O_APPEND prevents two-syscall newline interleaving.
    let payload = format!("{line}\n");
    file.write_all(payload.as_bytes())?;
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    drop(file);

    if file_len > ROTATE_TRIGGER_BYTES {
        if let Some(raw) = read_tail_utf8_nofollow(path, MAX_SUMMARY_READ_BYTES) {
            let valid_lines: Vec<&str> = raw
                .lines()
                .filter(|l| serde_json::from_str::<ToolTraceEvent>(l).is_ok())
                .collect();
            let mut kept_rev: Vec<&str> = Vec::new();
            let mut kept_bytes = 0usize;
            for &l in valid_lines.iter().rev() {
                if kept_rev.len() >= KEEP_TRACE_LINES {
                    break;
                }
                if !kept_rev.is_empty() && kept_bytes + l.len() + 1 > KEEP_BYTE_BUDGET {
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
    Ok(clean)
}

fn read_tail_utf8_nofollow_with_flag(path: &Path, max_read: u64) -> Option<(String, bool)> {
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = open_opts.open(path).ok()?;
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut skipped_partial = false;
    if file_len > max_read && f.seek(SeekFrom::End(-(max_read as i64))).is_ok() {
        skipped_partial = true;
    }
    let mut buf = Vec::new();
    f.take(max_read.saturating_add(64 * 1024))
        .read_to_end(&mut buf)
        .ok()?;
    let text = String::from_utf8_lossy(&buf);
    if skipped_partial {
        let trimmed = text
            .find('\n')
            .map(|pos| text[pos + 1..].to_string())
            .unwrap_or_default();
        Some((trimmed, true))
    } else {
        Some((text.into_owned(), false))
    }
}

fn read_tail_utf8_nofollow(path: &Path, max_read: u64) -> Option<String> {
    read_tail_utf8_nofollow_with_flag(path, max_read).map(|(s, _)| s)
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

    let max_read = if limit > 0 && meta.len() > TAIL_READ_THRESHOLD_BYTES {
        ((limit as u64).saturating_mul(1024)).clamp(64 * 1024, 512 * 1024)
    } else {
        MAX_SUMMARY_READ_BYTES
    };
    let Some(raw) = read_tail_utf8_nofollow(path, max_read) else {
        return Vec::new();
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


pub(super) fn read_scoped_traces_for_loop_check(
    path: &Path,
    clean_cwd: Option<&str>,
    clean_agent: &str,
    window_secs: i64,
    per_partition_limit: usize,
) -> Vec<ToolTraceEvent> {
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
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return Vec::new();
    }
    #[cfg(unix)]
    let _lock = acquire_trace_lock(path, false).ok().flatten();

    let cutoff = Utc::now() - ChronoDuration::seconds(window_secs.max(30));
    let mut chunk_bytes = (192 * 1024u64).min(MAX_SUMMARY_READ_BYTES);
    let mut in_window: Vec<(usize, ToolTraceEvent)> = Vec::new();

    loop {
        let Some((raw, truncated_head)) = read_tail_utf8_nofollow_with_flag(path, chunk_bytes)
        else {
            return Vec::new();
        };
        in_window.clear();
        let mut earliest_ts: Option<DateTime<Utc>> = None;
        for (idx, line) in raw.lines().enumerate() {
            let Ok(ev) = serde_json::from_str::<ToolTraceEvent>(line) else {
                continue;
            };
            earliest_ts = Some(match earliest_ts {
                Some(prev) => prev.min(ev.timestamp),
                None => ev.timestamp,
            });
            if ev.timestamp >= cutoff {
                in_window.push((idx, ev));
            }
        }
        if truncated_head
            && chunk_bytes < MAX_SUMMARY_READ_BYTES
            && earliest_ts.is_some_and(|t| t >= cutoff)
        {
            chunk_bytes = chunk_bytes.saturating_mul(4).min(MAX_SUMMARY_READ_BYTES);
            continue;
        }
        break;
    }

    if in_window.is_empty() {
        return Vec::new();
    }
    in_window.sort_by_key(|(idx, e)| (std::cmp::Reverse(e.timestamp), std::cmp::Reverse(*idx)));

    let mut kept = Vec::new();
    let mut trusted_kept = 0usize;
    let mut relayed_kept = 0usize;

    for (_, e) in in_window {
        if e.status == "reset" && e.source == "operator" {
            kept.push(e);
            continue;
        }
        if e.status == "loop_blocked"
            || e.cwd.as_deref() != clean_cwd
            || !e.agent.eq_ignore_ascii_case(clean_agent)
        {
            continue;
        }
        if e.source == "hook-relay" {
            if (e.status == "error" || e.status == "blocked")
                && !e.args_fingerprint.trim().is_empty()
                && (per_partition_limit == 0 || relayed_kept < per_partition_limit)
            {
                relayed_kept += 1;
                kept.push(e);
            }
        } else if per_partition_limit == 0 || trusted_kept < per_partition_limit {
            trusted_kept += 1;
            kept.push(e);
        }
    }
    kept
}

