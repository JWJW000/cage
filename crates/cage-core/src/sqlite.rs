use serde_json::Value;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const MAX_SQLITE_JSON_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SqliteFlags {
    noinit: bool,
    safe: bool,
    nofollow: bool,
    batch: bool,
}

fn find_sqlite3_bin() -> Option<&'static str> {
    [
        "/usr/bin/sqlite3",
        "/opt/homebrew/opt/sqlite/bin/sqlite3",
        "/usr/local/bin/sqlite3",
    ]
    .into_iter()
    .find(|&cand| Path::new(cand).is_file())
}

fn run_bounded_command(
    cmd: &mut Command,
    timeout: Duration,
    max_bytes: usize,
    include_stderr: bool,
    require_success: bool,
) -> Option<Vec<u8>> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if include_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let stderr = if include_stderr {
        child.stderr.take()
    } else {
        None
    };
    let exceeded = Arc::new(AtomicBool::new(false));
    let spawn_pipe_reader = |pipe: Box<dyn Read + Send>, flag: Arc<AtomicBool>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut limited = pipe.take((max_bytes as u64).saturating_add(1));
            let _ = limited.read_to_end(&mut buf);
            if buf.len() > max_bytes {
                flag.store(true, Ordering::Relaxed);
            }
            buf
        })
    };
    let out_handle = spawn_pipe_reader(Box::new(stdout), Arc::clone(&exceeded));
    let err_handle = stderr.map(|s| spawn_pipe_reader(Box::new(s), Arc::clone(&exceeded)));

    let deadline = Instant::now() + timeout;
    let mut poll_ms = 1u64;
    let status = loop {
        let abort = exceeded.load(Ordering::Relaxed);
        let wait_res = if abort { None } else { Some(child.try_wait()) };
        match wait_res {
            Some(Ok(Some(st))) => break Some(st),
            Some(Ok(None)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(10);
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                if let Some(eh) = err_handle {
                    let _ = eh.join();
                }
                return None;
            }
        }
    };

    let mut out = out_handle.join().ok()?;
    let err = match err_handle {
        Some(eh) => eh.join().ok()?,
        None => Vec::new(),
    };
    let max_total = if include_stderr {
        max_bytes.saturating_mul(2)
    } else {
        max_bytes
    };
    if exceeded.load(Ordering::Relaxed) || out.len().saturating_add(err.len()) > max_total {
        return None;
    }
    if require_success && !status.is_some_and(|s| s.success()) {
        return None;
    }
    if include_stderr && !err.is_empty() {
        if !out.is_empty() {
            out.push(b'\n');
        }
        out.extend_from_slice(&err);
    }
    Some(out)
}

fn sqlite_supported_flags(bin: &str) -> SqliteFlags {
    static CAPS: OnceLock<SqliteFlags> = OnceLock::new();
    *CAPS.get_or_init(|| {
        let mut cmd = Command::new(bin);
        cmd.arg("--help");
        let text = run_bounded_command(
            &mut cmd,
            Duration::from_secs(2),
            64 * 1024,
            true,
            false,
        )
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
        SqliteFlags {
            noinit: text.contains("-noinit"),
            safe: text.contains("-safe"),
            nofollow: text.contains("-nofollow"),
            batch: text.contains("-batch"),
        }
    })
}

fn build_hardened_sqlite_readonly_cmd(
    db_path: &Path,
    sql: &str,
) -> std::result::Result<Command, String> {
    let meta = std::fs::symlink_metadata(db_path)
        .map_err(|_| "SQLite 数据库不存在或不可访问".to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("拒绝读取符号链接或非常规 SQLite 数据库".into());
    }
    let canon_db = std::fs::canonicalize(db_path)
        .map_err(|_| "无法解析 SQLite 数据库路径".to_string())?;
    let canon_meta = std::fs::symlink_metadata(&canon_db)
        .map_err(|_| "SQLite 数据库不存在或不可访问".to_string())?;
    if canon_meta.file_type().is_symlink() || !canon_meta.file_type().is_file() {
        return Err("拒绝读取符号链接或非常规 SQLite 数据库".into());
    }
    let bin = find_sqlite3_bin().ok_or_else(|| "未找到 sqlite3 可执行文件".to_string())?;
    let flags = sqlite_supported_flags(bin);
    let mut cmd = Command::new(bin);
    if flags.noinit {
        cmd.arg("-noinit");
    } else {
        cmd.args(["-init", "/dev/null"]);
    }
    if flags.safe {
        cmd.arg("-safe");
    }
    if flags.nofollow {
        cmd.arg("-nofollow");
    }
    if flags.batch {
        cmd.arg("-batch");
    }
    cmd.arg("-readonly")
        .arg("-json")
        .arg("-cmd")
        .arg(".timeout 2000")
        .arg("--")
        .arg(&canon_db)
        .arg(sql);
    Ok(cmd)
}

pub(crate) fn run_sqlite_json_checked(db_path: &Path, sql: &str) -> Option<Vec<Value>> {
    let mut cmd = build_hardened_sqlite_readonly_cmd(db_path, sql).ok()?;
    let stdout = run_bounded_command(
        &mut cmd,
        Duration::from_secs(5),
        MAX_SQLITE_JSON_BYTES,
        false,
        true,
    )?;
    let text = String::from_utf8_lossy(&stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    serde_json::from_str::<Vec<Value>>(trimmed).ok()
}

/// Approximate USD per 1M tokens `(input, output, cache_read, cache_write)` for live session hints.
pub(crate) fn estimate_model_rates(model: &str) -> (f64, f64, f64, f64) {
    let m = model.to_ascii_lowercase();
    if m.contains("opus-4-5") || m.contains("opus-4.5") || m.contains("opus-4-6") || m.contains("opus-4.6") {
        (5.0, 25.0, 0.5, 6.25)
    } else if m.contains("opus") {
        (15.0, 75.0, 1.5, 18.75)
    } else if m.contains("haiku") {
        (1.0, 5.0, 0.1, 1.25)
    } else if m.contains("sonnet") || m.contains("claude") {
        (3.0, 15.0, 0.3, 3.75)
    } else if m.contains("gpt-5") || m.contains("codex") {
        (2.0, 8.0, 0.2, 0.0)
    } else if m.contains("o3") || m.contains("o4") || m.contains("gpt-4") {
        (2.5, 10.0, 0.25, 0.0)
    } else if m.contains("gemini-2.5-flash") || m.contains("flash") {
        (0.3, 2.5, 0.03, 0.0)
    } else if m.contains("gemini") {
        (1.25, 10.0, 0.125, 0.0)
    } else if m.contains("deepseek") {
        (0.28, 0.42, 0.028, 0.0)
    } else {
        (2.0, 8.0, 0.2, 0.0)
    }
}
