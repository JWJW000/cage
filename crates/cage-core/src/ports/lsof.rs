use crate::{CageError, Result};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub(super) fn lsof_binary() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/sbin/lsof").is_file() {
            return "/usr/sbin/lsof";
        }
    }
    "lsof"
}

pub(super) fn run_command_stdout_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CageError::Command(format!("Failed to execute {program}: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let reader = thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let mut exceeded = false;
        if let Some(pipe) = stdout_pipe {
            let cap = (max_bytes as u64).saturating_add(1);
            let mut limited = pipe.take(cap);
            let _ = limited.read_to_end(&mut buf);
            if buf.len() > max_bytes {
                buf.truncate(max_bytes);
                exceeded = true;
            }
        }
        (buf, exceeded)
    });

    let started = Instant::now();
    let deadline = started + timeout;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                let poll_ms = if now.saturating_duration_since(started) < Duration::from_millis(30) {
                    1
                } else {
                    5
                };
                thread::sleep(Duration::from_millis(poll_ms));
            }
            Err(_) => {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let (mut bytes, exceeded) = reader.join().unwrap_or_default();
    if timed_out || exceeded {
        truncate_incomplete_trailing_line(&mut bytes);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) fn truncate_incomplete_trailing_line(bytes: &mut Vec<u8>) {
    if bytes.ends_with(b"\n") {
        return;
    }
    if let Some(pos) = bytes.iter().rposition(|&b| b == b'\n') {
        bytes.truncate(pos + 1);
    } else {
        bytes.clear();
    }
}

pub(super) fn run_lsof_listen() -> Result<String> {
    run_command_stdout_bounded(
        lsof_binary(),
        &["-b", "-w", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"],
        Duration::from_secs(3),
        4 * 1024 * 1024,
    )
}

pub(super) fn lookup_cwds_via_lsof_batch(pids: &[u32]) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    if pids.is_empty() {
        return out;
    }
    let pid_list = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let Ok(stdout) = run_command_stdout_bounded(
        lsof_binary(),
        &["-b", "-w", "-a", "-d", "cwd", "-p", &pid_list, "-F", "pn"],
        Duration::from_millis(1500),
        256 * 1024,
    ) else {
        return out;
    };
    let mut cur_pid: Option<u32> = None;
    for line in stdout.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            cur_pid = pid_str.parse::<u32>().ok();
        } else if let Some(path) = line.strip_prefix('n') {
            if let Some(pid) = cur_pid {
                if !path.is_empty() {
                    out.entry(pid).or_insert_with(|| path.to_string());
                }
            }
        }
    }
    out
}

/// Parse `lsof -F pcn` output into (pid, process_name, address, port).
pub(crate) fn parse_lsof_fields(raw: &str) -> Vec<(u32, String, String, u16)> {
    let mut rows = Vec::new();
    let mut cur_pid: Option<u32> = None;
    let mut cur_cmd = String::new();

    for line in raw.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            cur_pid = pid_str.parse::<u32>().ok();
            cur_cmd.clear();
        } else if let Some(cmd) = line.strip_prefix('c') {
            cur_cmd = cmd.to_string();
        } else if let Some(name) = line.strip_prefix('n') {
            if let (Some(pid), Some((addr, port))) = (cur_pid, parse_host_port(name)) {
                rows.push((pid, cur_cmd.clone(), addr, port));
            }
        }
    }
    rows
}

pub(super) fn parse_host_port(name: &str) -> Option<(String, u16)> {
    // Examples: "*:3000", "127.0.0.1:5173", "[::1]:8080", "localhost:5432"
    let first = name.split_whitespace().next().unwrap_or(name);
    let cleaned = first.split("->").next().unwrap_or(first);
    if let Some(rest) = cleaned.strip_prefix('[') {
        let close = rest.find("]:")?;
        let host = &cleaned[..close + 2];
        let port = rest[close + 2..].parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let colon = cleaned.rfind(':')?;
    let host = &cleaned[..colon];
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port = cleaned[colon + 1..].parse::<u16>().ok()?;
    Some((host.to_string(), port))
}

