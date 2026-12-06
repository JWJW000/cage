use super::ingest::truncate_chars;
use super::{
    attention_events_path, ensure_private_parent_dir, reject_symlink_path,
    sanitize_single_line_field, AttentionEvent, KEEP_ATTENTION_EVENTS,
    MAX_ATTENTION_KEPT_BYTES, MAX_ATTENTION_READ_BYTES, MAX_ATTENTION_ROTATE_BYTES,
};
use crate::guard::redact_secrets_in_text;
use crate::{CageError, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
struct AttentionFileLock {
    file: File,
}

fn reject_non_regular_or_symlink(path: &Path, label: &str) -> Result<()> {
    reject_symlink_path(path, label)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝访问符号链接或非常规{label}：{}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
impl AttentionFileLock {
    fn acquire(path: &Path, exclusive: bool) -> Result<Self> {
        ensure_private_parent_dir(path)?;
        reject_non_regular_or_symlink(path, "事件日志")?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attention-events.jsonl");
        let lock_path = path.with_file_name(format!("{file_name}.lock"));
        reject_non_regular_or_symlink(&lock_path, "锁文件")?;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)?;
        if !file.metadata()?.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝使用非常规锁文件：{}",
                lock_path.display()
            )));
        }
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        let op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, op) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(CageError::Io(err));
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for AttentionFileLock {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        unsafe {
            let _ = libc::flock(fd, libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
struct AttentionFileLock;

#[cfg(not(unix))]
impl AttentionFileLock {
    fn acquire(_path: &Path, _exclusive: bool) -> Result<Self> {
        Ok(Self)
    }
}


pub fn append_attention_event(event: &AttentionEvent) -> Result<()> {
    let Some(path) = attention_events_path() else {
        return Ok(());
    };
    append_attention_event_at(&path, event)
}

pub fn append_attention_event_at(path: &Path, event: &AttentionEvent) -> Result<()> {
    ensure_private_parent_dir(path)?;
    let _lock = AttentionFileLock::acquire(path, true)?;
    reject_non_regular_or_symlink(path, "事件日志")?;

    let mut sanitized = event.clone();
    let clean_agent = sanitize_single_line_field(&sanitized.agent, 64);
    sanitized.agent = if clean_agent.is_empty() {
        "Agent".to_string()
    } else {
        clean_agent
    };
    let clean_project = sanitize_single_line_field(&sanitized.project, 128);
    sanitized.project = if clean_project.is_empty() {
        "Workspace".to_string()
    } else {
        clean_project
    };
    sanitized.cwd = sanitized
        .cwd
        .as_deref()
        .map(|c| sanitize_single_line_field(c, 512))
        .filter(|s| !s.is_empty());
    sanitized.message = truncate_chars(&redact_secrets_in_text(&sanitized.message), 240);

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝写入非常规事件日志：{}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    let line = serde_json::to_string(&sanitized)?;
    file.write_all(format!("{line}\n").as_bytes())?;
    file.flush()?;

    if file.metadata().map(|m| m.len()).unwrap_or(0) > MAX_ATTENTION_ROTATE_BYTES {
        drop(file);
        if let Ok(events) = read_all_chronological_checked(path) {
            let mut keep_start = events.len().saturating_sub(KEEP_ATTENTION_EVENTS);
            let mut kept_bytes = 0usize;
            let mut byte_start = events.len();
            for (idx, ev) in events[keep_start..].iter().enumerate().rev() {
                let line_len = serde_json::to_string(ev)
                    .map(|s| s.len() + 1)
                    .unwrap_or(256);
                if kept_bytes > 0 && kept_bytes + line_len > MAX_ATTENTION_KEPT_BYTES {
                    break;
                }
                kept_bytes += line_len;
                byte_start = keep_start + idx;
            }
            if byte_start < events.len() {
                keep_start = byte_start;
            }
            let _ = rewrite_atomic(path, &events[keep_start..]);
        }
    }
    Ok(())
}

fn read_all_chronological_checked(path: &Path) -> Result<Vec<AttentionEvent>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CageError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝读取符号链接或非常规事件日志：{}",
                    path.display()
                )));
            }
        }
    }
    let Some(mut file) = crate::system::open_regular_nofollow(path) else {
        return Err(CageError::SafetyBlocked(format!(
            "无法安全读取事件日志：{}",
            path.display()
        )));
    };
    let file_len = file.metadata()?.len();
    let mut bytes = Vec::new();
    let truncated_head = if file_len > MAX_ATTENTION_READ_BYTES {
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::End(-(MAX_ATTENTION_READ_BYTES as i64)))?;
        file.take(MAX_ATTENTION_READ_BYTES).read_to_end(&mut bytes)?;
        true
    } else {
        use std::io::Read;
        file.take(MAX_ATTENTION_READ_BYTES).read_to_end(&mut bytes)?;
        false
    };
    let slice = if truncated_head {
        match bytes.iter().position(|&b| b == b'\n') {
            Some(pos) => &bytes[pos + 1..],
            None => &bytes[..],
        }
    } else {
        &bytes[..]
    };
    let text = String::from_utf8_lossy(slice);
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<AttentionEvent>(line).ok())
        .collect())
}

fn read_all_chronological(path: &Path) -> Vec<AttentionEvent> {
    if !matches!(fs::symlink_metadata(path), Ok(m) if !m.file_type().is_symlink() && m.is_file()) {
        return Vec::new();
    }
    let Ok(_lock) = AttentionFileLock::acquire(path, false) else {
        return Vec::new();
    };
    read_all_chronological_checked(path).unwrap_or_default()
}

fn rewrite_atomic(path: &Path, events: &[AttentionEvent]) -> Result<()> {
    ensure_private_parent_dir(path)?;
    reject_non_regular_or_symlink(path, "事件日志")?;
    let mut buf = String::new();
    for ev in events {
        let line = serde_json::to_string(ev)?;
        buf.push_str(&line);
        buf.push('\n');
    }
    crate::config::write_private_atomic_file(path, buf.as_bytes())
}

pub fn read_attention_events(limit: usize) -> Vec<AttentionEvent> {
    match attention_events_path() {
        Some(p) => read_attention_events_at(&p, limit),
        None => Vec::new(),
    }
}

pub fn read_attention_events_at(path: &Path, limit: usize) -> Vec<AttentionEvent> {
    let mut events = read_all_chronological(path);
    events.reverse();
    if limit > 0 {
        events.truncate(limit);
    }
    events
}

pub fn list_attention_events(limit: Option<usize>) -> Vec<AttentionEvent> {
    read_attention_events(limit.unwrap_or(0))
}

pub fn count_unacknowledged_attention_events() -> usize {
    match attention_events_path() {
        Some(p) => count_unacknowledged_attention_events_at(&p),
        None => 0,
    }
}

pub fn count_unacknowledged_attention_events_at(path: &Path) -> usize {
    read_all_chronological(path)
        .into_iter()
        .filter(|e| !e.acknowledged)
        .count()
}

pub fn acknowledge_attention_event(id: &str) -> Result<bool> {
    let Some(path) = attention_events_path() else {
        return Ok(false);
    };
    acknowledge_attention_event_at(&path, id)
}

pub fn acknowledge_attention_event_at(path: &Path, id: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(CageError::Io(e)),
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝修改符号链接或非常规事件日志：{}",
                path.display()
            )));
        }
        Ok(_) => {}
    }
    let target = id.trim();
    if target.is_empty() {
        return Ok(false);
    }
    let _lock = AttentionFileLock::acquire(path, true)?;
    let mut events = read_all_chronological_checked(path)?;
    let mut found = false;
    for ev in &mut events {
        if ev.id == target {
            ev.acknowledged = true;
            found = true;
        }
    }
    if !found {
        return Ok(false);
    }
    rewrite_atomic(path, &events)?;
    Ok(true)
}

pub fn clear_attention_events(acknowledged_only: bool) -> Result<usize> {
    let Some(path) = attention_events_path() else {
        return Ok(0);
    };
    clear_attention_events_at(&path, acknowledged_only)
}

pub fn clear_attention_events_at(path: &Path, acknowledged_only: bool) -> Result<usize> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(CageError::Io(e)),
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝清理符号链接或非常规事件日志：{}",
                path.display()
            )));
        }
        Ok(_) => {}
    }
    let _lock = AttentionFileLock::acquire(path, true)?;
    let events = read_all_chronological_checked(path)?;
    let total = events.len();
    let retained: Vec<AttentionEvent> = if acknowledged_only {
        events.into_iter().filter(|e| !e.acknowledged).collect()
    } else {
        Vec::new()
    };
    let removed = total.saturating_sub(retained.len());
    rewrite_atomic(path, &retained)?;
    Ok(removed)
}

