use crate::guard::redact_secrets_in_text;
use crate::system::{detect_installed_apps_cached, open_dir_in_app, InstalledApp};
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::hash_map::RandomState;
use std::fs::{self, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionKind {
    ApprovalWait,
    TaskCompleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttentionEvent {
    pub id: String,
    pub agent: String,
    pub event_type: AttentionKind,
    pub project: String,
    pub message: String,
    #[serde(default)]
    pub cwd: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub acknowledged: bool,
}

static ID_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_ATTENTION_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ATTENTION_ROTATE_BYTES: u64 = 512 * 1024;
const MAX_ATTENTION_KEPT_BYTES: usize = 256 * 1024;
const KEEP_ATTENTION_EVENTS: usize = 800;

fn reject_symlink_path(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝访问符号链接 {label}：{}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn ensure_private_parent_dir(path: &Path) -> Result<()> {
    crate::system::ensure_non_symlink_parent_dirs(path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        use std::os::unix::fs::PermissionsExt;
        let is_cage_dir = parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("cage"));
        if is_cage_dir {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

fn sanitize_single_line_field(raw: &str, max_chars: usize) -> String {
    let stripped: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let redacted = redact_secrets_in_text(stripped.trim());
    truncate_chars(&redacted, max_chars)
}

#[cfg(unix)]
struct AttentionFileLock {
    file: File,
}

#[cfg(unix)]
impl AttentionFileLock {
    fn acquire(path: &Path, exclusive: bool) -> Result<Self> {
        ensure_private_parent_dir(path)?;
        reject_symlink_path(path, "事件日志")?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attention-events.jsonl");
        let lock_path = path.with_file_name(format!("{file_name}.lock"));
        reject_symlink_path(&lock_path, "锁文件")?;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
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

fn next_attention_id() -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let now_ns = Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_else(|| Utc::now().timestamp_micros().saturating_mul(1000)) as u64;
    let pid = std::process::id();
    let mix = RandomState::new().hash_one((now_ns, pid, seq)) & 0xffff;
    format!("attn-{now_ns:x}-{pid:x}-{mix:04x}")
}

pub fn attention_events_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("attention-events.jsonl"))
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
    reject_symlink_path(path, "事件日志")?;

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
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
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
    reject_symlink_path(path, "事件日志")?;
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

pub fn try_ingest_hook_payload(
    raw_stdin: &str,
    event_hint: Option<&str>,
) -> Result<Option<AttentionEvent>> {
    let Some(path) = attention_events_path() else {
        return Ok(None);
    };
    try_ingest_hook_payload_at(raw_stdin, event_hint, &path)
}

pub fn try_ingest_hook_payload_at(
    raw_stdin: &str,
    event_hint: Option<&str>,
    path: &Path,
) -> Result<Option<AttentionEvent>> {
    let explicit_hint = event_hint.map(str::trim).filter(|s| !s.is_empty());

    let payload: Value = if raw_stdin.trim().is_empty() {
        if explicit_hint.is_some() {
            json!({})
        } else {
            return Ok(None);
        }
    } else {
        serde_json::from_str(raw_stdin)?
    };
    try_ingest_hook_value_at(&payload, explicit_hint, path)
}

pub(crate) fn try_ingest_hook_value(
    payload: &Value,
    event_hint: Option<&str>,
    path_override: Option<&Path>,
) -> Result<Option<AttentionEvent>> {
    match path_override {
        Some(p) => try_ingest_hook_value_at(payload, event_hint, p),
        None => {
            let Some(path) = attention_events_path() else {
                return Ok(None);
            };
            try_ingest_hook_value_at(payload, event_hint, &path)
        }
    }
}

pub(crate) fn try_ingest_hook_value_at(
    payload: &Value,
    event_hint: Option<&str>,
    path: &Path,
) -> Result<Option<AttentionEvent>> {
    let explicit_hint = event_hint.map(str::trim).filter(|s| !s.is_empty());

    let has_exec_fields = payload.get("command").is_some()
        || payload.get("tool_name").is_some()
        || payload.get("tool").is_some()
        || payload.get("tool_input").is_some()
        || payload.get("arguments").is_some();

    let raw_event = explicit_hint.or_else(|| {
        payload
            .get("hook_event_name")
            .or_else(|| payload.get("event"))
            .or_else(|| payload.get("hook_event"))
            .or_else(|| if has_exec_fields { None } else { payload.get("type") })
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });

    let inferred_cursor_stop = raw_event.is_none()
        && payload.get("conversation_id").is_some()
        && (payload.get("status").is_some() || payload.get("loop_count").is_some())
        && !has_exec_fields;

    let Some(ev_name) = raw_event.or(if inferred_cursor_stop {
        Some("stop")
    } else {
        None
    }) else {
        return Ok(None);
    };

    if matches!(
        ev_name.to_ascii_lowercase().as_str(),
        "pretooluse" | "beforetool" | "beforeshellexecution" | "beforemcpexecution"
    ) {
        return Ok(None);
    }

    let ev_lower = ev_name.to_ascii_lowercase();
    // Never let lifecycle attention events short-circuit an active executable tool/command payload
    // unless `explicit_hint` explicitly requested lifecycle ingestion or the event is PermissionRequest.
    if has_exec_fields
        && explicit_hint.is_none()
        && !matches!(ev_lower.as_str(), "permissionrequest" | "permission_request" | "approval_wait")
    {
        return Ok(None);
    }

    let kind = match ev_lower.as_str() {
        "permissionrequest" | "permission_request" | "approval_wait" => AttentionKind::ApprovalWait,
        "notification" => {
            let notif_type = payload
                .get("notification_type")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if notif_type.eq_ignore_ascii_case("auth_success") {
                return Ok(None);
            }
            AttentionKind::ApprovalWait
        }
        "stop" | "sessionend" | "session_end" | "afteragent" | "agent-turn-complete"
        | "task_completed" => AttentionKind::TaskCompleted,
        _ => return Ok(None),
    };

    let agent = infer_agent(payload, ev_name);
    let cwd = extract_cwd(payload);
    let project = cwd
        .as_deref()
        .and_then(|c| Path::new(c).file_name().and_then(|n| n.to_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Workspace")
        .to_string();

    let raw_msg = payload
        .get("message")
        .or_else(|| payload.get("last-assistant-message"))
        .or_else(|| payload.get("last_assistant_message"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| match kind {
            AttentionKind::ApprovalWait => {
                if let Some(tool) = payload
                    .get("tool_name")
                    .or_else(|| payload.get("tool"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    format!("等待审批 · {tool}")
                } else {
                    "等待审批确认".to_string()
                }
            }
            AttentionKind::TaskCompleted => "任务已完成".to_string(),
        });

    let clean_agent = sanitize_single_line_field(&agent, 64);
    let clean_project = sanitize_single_line_field(&project, 128);
    let clean_cwd = cwd
        .as_deref()
        .map(|c| sanitize_single_line_field(c, 512))
        .filter(|s| !s.is_empty());

    let event = AttentionEvent {
        id: next_attention_id(),
        agent: if clean_agent.is_empty() {
            "Agent".to_string()
        } else {
            clean_agent
        },
        event_type: kind,
        project: if clean_project.is_empty() {
            "Workspace".to_string()
        } else {
            clean_project
        },
        message: truncate_chars(&redact_secrets_in_text(&raw_msg), 240),
        cwd: clean_cwd,
        timestamp: Utc::now(),
        acknowledged: false,
    };

    append_attention_event_at(path, &event)?;
    Ok(Some(event))
}

fn infer_agent(payload: &Value, ev_name: &str) -> String {
    if let Some(explicit) = payload
        .get("agent")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return explicit.to_string();
    }
    if ev_name.eq_ignore_ascii_case("AfterAgent") {
        return "Gemini CLI".to_string();
    }
    if ev_name.eq_ignore_ascii_case("agent-turn-complete") {
        return "Codex CLI".to_string();
    }
    if ev_name == "stop"
        || payload.get("conversation_id").is_some()
        || payload.get("cursor_version").is_some()
    {
        return "Cursor".to_string();
    }
    if let Some(tp) = payload.get("transcript_path").and_then(|v| v.as_str()) {
        if tp.contains(".codex") {
            return "Codex CLI".to_string();
        }
        if tp.contains(".gemini") {
            return "Gemini CLI".to_string();
        }
    }
    "Claude Code".to_string()
}

fn extract_cwd(payload: &Value) -> Option<String> {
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
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

pub fn pick_focus_bundle_id(agent: &str, apps: &[InstalledApp]) -> String {
    let lower = agent.to_ascii_lowercase();
    let preferred: Vec<&str> = if lower.contains("cursor") {
        vec!["com.todesktop.230313mzl4w4u92"]
    } else if lower.contains("antigravity") {
        vec!["com.google.antigravity"]
    } else if lower.contains("windsurf") {
        vec!["com.exafunction.windsurf"]
    } else if lower.contains("vscode") || lower.contains("cline") || lower.contains("roo") {
        vec!["com.microsoft.VSCode"]
    } else if lower.contains("zed") {
        vec!["dev.zed.Zed"]
    } else {
        vec![
            "com.googlecode.iterm2",
            "dev.warp.Warp-Stable",
            "com.mitchellh.ghostty",
            "com.apple.Terminal",
            "com.todesktop.230313mzl4w4u92",
            "com.microsoft.VSCode",
            "com.google.antigravity",
            "dev.zed.Zed",
            "com.exafunction.windsurf",
        ]
    };

    for bid in preferred {
        if apps.iter().any(|a| a.bundle_id == bid) {
            return bid.to_string();
        }
    }
    "com.apple.Terminal".to_string()
}

pub fn focus_attention_target(agent: &str, cwd: Option<&str>) -> Result<String> {
    let apps = detect_installed_apps_cached();
    let bundle_id = pick_focus_bundle_id(agent, &apps);
    if let Some(dir) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
        if Path::new(dir).is_dir() {
            return open_dir_in_app(&bundle_id, dir);
        }
    }
    let status = Command::new("/usr/bin/open")
        .args(["-b", &bundle_id])
        .status()
        .map_err(|e| CageError::Command(format!("聚焦目标应用失败: {e}")))?;
    if !status.success() {
        return Err(CageError::Command(format!(
            "聚焦目标应用失败 (exit {:?})",
            status.code()
        )));
    }
    Ok(format!("已聚焦 {bundle_id}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn temp_jsonl_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cage-attn-test-{}-{}",
            std::process::id(),
            next_attention_id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn ingests_permission_request_with_tool_name_and_stop_events() {
        let path = temp_jsonl_path("attn.jsonl");
        let perm = r#"{"hook_event_name":"PermissionRequest","cwd":"/tmp/demo-app","tool_name":"Bash","tool_input":{"command":"npm publish"},"message":"Approve npm publish"}"#;
        let ev1 = try_ingest_hook_payload_at(perm, None, &path)
            .unwrap()
            .expect("PermissionRequest should record attention event");
        assert_eq!(ev1.event_type, AttentionKind::ApprovalWait);
        assert_eq!(ev1.agent, "Claude Code");
        assert_eq!(ev1.project, "demo-app");
        assert!(!ev1.acknowledged);

        let stop = r#"{"hook_event_name":"Stop","cwd":"/tmp/demo-app"}"#;
        let ev2 = try_ingest_hook_payload_at(stop, None, &path)
            .unwrap()
            .expect("Stop should record task_completed");
        assert_eq!(ev2.event_type, AttentionKind::TaskCompleted);

        let cursor_stop = r#"{"conversation_id":"abc","workspace_roots":["/tmp/cursor-proj"]}"#;
        let ev3 = try_ingest_hook_payload_at(cursor_stop, Some("stop"), &path)
            .unwrap()
            .expect("Cursor stop should record");
        assert_eq!(ev3.agent, "Cursor");
        assert_eq!(ev3.project, "cursor-proj");
        assert_eq!(ev3.event_type, AttentionKind::TaskCompleted);

        let gemini_after = r#"{"hook_event_name":"AfterAgent","cwd":"/tmp/gem"}"#;
        let ev4 = try_ingest_hook_payload_at(gemini_after, None, &path)
            .unwrap()
            .unwrap();
        assert_eq!(ev4.agent, "Gemini CLI");
        assert_eq!(ev4.event_type, AttentionKind::TaskCompleted);

        let codex_turn = r#"{"type":"agent-turn-complete","cwd":"/tmp/cdx","last-assistant-message":"Done"}"#;
        let ev5 = try_ingest_hook_payload_at(codex_turn, None, &path)
            .unwrap()
            .unwrap();
        assert_eq!(ev5.agent, "Codex CLI");
        assert_eq!(ev5.message, "Done");

        let pre = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
        assert!(try_ingest_hook_payload_at(pre, None, &path)
            .unwrap()
            .is_none());

        let auth = r#"{"hook_event_name":"Notification","notification_type":"auth_success"}"#;
        assert!(try_ingest_hook_payload_at(auth, None, &path)
            .unwrap()
            .is_none());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn infers_cursor_stop_without_hook_event_name_and_respects_stop_hint() {
        let path = temp_jsonl_path("cursor-stop.jsonl");

        // Cursor stop payload without hook_event_name (with conversation_id + status/loop_count)
        let cursor_no_event = r#"{"conversation_id":"conv-2","status":"completed","loop_count":0,"workspace_roots":["/tmp/cur2"]}"#;
        let ev1 = try_ingest_hook_payload_at(cursor_no_event, None, &path)
            .unwrap()
            .expect("Cursor stop payload without hook_event_name should be inferred");
        assert_eq!(ev1.agent, "Cursor");
        assert_eq!(ev1.project, "cur2");
        assert_eq!(ev1.event_type, AttentionKind::TaskCompleted);

        // Cursor stop payload via explicit `cage hook stop` hint (even without status/loop_count)
        let cursor_hint = r#"{"conversation_id":"conv-3","workspace_roots":["/tmp/cur3"]}"#;
        let ev2 = try_ingest_hook_payload_at(cursor_hint, Some("stop"), &path)
            .unwrap()
            .expect("Cursor stop with event hint should be recorded");
        assert_eq!(ev2.agent, "Cursor");
        assert_eq!(ev2.project, "cur3");
        assert_eq!(ev2.event_type, AttentionKind::TaskCompleted);

        // Unrelated empty or shell payloads without event_hint must not record attention events
        assert!(try_ingest_hook_payload_at("{}", None, &path)
            .unwrap()
            .is_none());
        assert!(try_ingest_hook_payload_at(r#"{"command":"ls","conversation_id":"c1","status":"ok"}"#, None, &path)
            .unwrap()
            .is_none());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn burst_events_have_unique_ids_and_redacted_secrets() {
        let path = temp_jsonl_path("burst.jsonl");
        let secret = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWx12");
        for i in 0..20 {
            let payload = json!({
                "hook_event_name": "PermissionRequest",
                "cwd": "/tmp/项目测试",
                "message": format!("Run #{i} with key {secret}"),
            })
            .to_string();
            let ev = try_ingest_hook_payload_at(&payload, None, &path)
                .unwrap()
                .unwrap();
            assert!(!ev.message.contains(&secret));
            assert!(ev.message.contains("••••"));
            assert_eq!(ev.project, "项目测试");
        }
        let events = read_attention_events_at(&path, 0);
        assert_eq!(events.len(), 20);
        let ids: HashSet<String> = events.iter().map(|e| e.id.clone()).collect();
        assert_eq!(ids.len(), 20);
        assert_eq!(count_unacknowledged_attention_events_at(&path), 20);

        let target_id = events[0].id.clone();
        assert!(acknowledge_attention_event_at(&path, &target_id).unwrap());
        assert!(!acknowledge_attention_event_at(&path, "missing-id").unwrap());
        assert_eq!(count_unacknowledged_attention_events_at(&path), 19);

        let cleared_acked = clear_attention_events_at(&path, true).unwrap();
        assert_eq!(cleared_acked, 1);
        assert_eq!(read_attention_events_at(&path, 0).len(), 19);

        let cleared_all = clear_attention_events_at(&path, false).unwrap();
        assert_eq!(cleared_all, 19);
        assert_eq!(read_attention_events_at(&path, 0).len(), 0);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn pick_focus_bundle_id_prefers_matching_ide_or_terminal() {
        let apps = vec![
            InstalledApp {
                id: "cursor".into(),
                name: "Cursor".into(),
                kind: "ide".into(),
                bundle_id: "com.todesktop.230313mzl4w4u92".into(),
                app_path: "/Applications/Cursor.app".into(),
            },
            InstalledApp {
                id: "vscode".into(),
                name: "VS Code".into(),
                kind: "ide".into(),
                bundle_id: "com.microsoft.VSCode".into(),
                app_path: "/Applications/Visual Studio Code.app".into(),
            },
            InstalledApp {
                id: "iterm2".into(),
                name: "iTerm2".into(),
                kind: "terminal".into(),
                bundle_id: "com.googlecode.iterm2".into(),
                app_path: "/Applications/iTerm.app".into(),
            },
        ];
        assert_eq!(
            pick_focus_bundle_id("Cursor", &apps),
            "com.todesktop.230313mzl4w4u92"
        );
        assert_eq!(
            pick_focus_bundle_id("Cline", &apps),
            "com.microsoft.VSCode"
        );
        assert_eq!(
            pick_focus_bundle_id("Claude Code", &apps),
            "com.googlecode.iterm2"
        );
    }

    #[test]
    fn gap5_concurrent_append_ack_clear_and_reads_never_drop_events_or_corrupt_jsonl() {
        let path = temp_jsonl_path("concurrent-flock.jsonl");
        let writer_count = 8usize;
        let events_per_writer = 15usize;

        // Phase 1: pure concurrent appends across 8 threads -> zero lost writes
        std::thread::scope(|sc| {
            for w in 0..writer_count {
                let p = path.clone();
                sc.spawn(move || {
                    for i in 0..events_per_writer {
                        let ev = AttentionEvent {
                            id: next_attention_id(),
                            timestamp: Utc::now(),
                            agent: "Claude Code".into(),
                            event_type: AttentionKind::TaskCompleted,
                            project: format!("proj-{w}"),
                            cwd: Some(format!("/tmp/proj-{w}")),
                            message: format!("msg {w}-{i}"),
                            acknowledged: false,
                        };
                        append_attention_event_at(&p, &ev).unwrap();
                    }
                });
            }
        });

        let all = read_attention_events_at(&path, 0);
        assert_eq!(
            all.len(),
            writer_count * events_per_writer,
            "concurrent appends lost events: got {}",
            all.len()
        );
        let ids: HashSet<String> = all.iter().map(|e| e.id.clone()).collect();
        assert_eq!(ids.len(), writer_count * events_per_writer);

        // Phase 2: concurrent readers, ackers, and writers do not corrupt JSONL or drop new unacked events
        let pre_ids: Vec<String> = all.iter().take(20).map(|e| e.id.clone()).collect();
        std::thread::scope(|sc| {
            for idx in 0..4usize {
                let p = path.clone();
                let slice_ids: Vec<String> = pre_ids[idx * 5..(idx + 1) * 5].to_vec();
                sc.spawn(move || {
                    for id in slice_ids {
                        let _ = acknowledge_attention_event_at(&p, &id).unwrap();
                        let _ = read_attention_events_at(&p, 50);
                    }
                });
            }
            for w in 0..4usize {
                let p = path.clone();
                sc.spawn(move || {
                    for i in 0..10usize {
                        let ev = AttentionEvent {
                            id: next_attention_id(),
                            timestamp: Utc::now(),
                            agent: "Codex CLI".into(),
                            event_type: AttentionKind::ApprovalWait,
                            project: format!("live-{w}"),
                            cwd: Some(format!("/tmp/live-{w}")),
                            message: format!("phase2-{w}-{i}"),
                            acknowledged: false,
                        };
                        append_attention_event_at(&p, &ev).unwrap();
                    }
                });
            }
        });

        let raw = fs::read_to_string(&path).unwrap();
        for (ln, line) in raw.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            serde_json::from_str::<AttentionEvent>(line)
                .unwrap_or_else(|e| panic!("corrupt JSONL line {}: {line} ({e})", ln + 1));
        }
        let final_events = read_attention_events_at(&path, 0);
        assert_eq!(
            final_events.len(),
            writer_count * events_per_writer + 40,
            "lost events during concurrent ack/append phase"
        );
        let phase2_count = final_events
            .iter()
            .filter(|e| e.message.starts_with("phase2-"))
            .count();
        assert_eq!(phase2_count, 40);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn phase8_attention_enforces_0600_symlink_refusal_whitespace_hint_redaction_and_utf8_safety() {
        let dir = std::env::temp_dir().join(format!("cage-attn-p8-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("attention-events.jsonl");

        let bypass_payload = r#"{"hook_event_name":"Stop","command":"rm -rf /"}"#;
        assert!(try_ingest_hook_payload_at(bypass_payload, Some(""), &path)
            .unwrap()
            .is_none());
        assert!(try_ingest_hook_payload_at(bypass_payload, Some("   "), &path)
            .unwrap()
            .is_none());

        let secret = format!("{}{}", "sk-ant-api03-", "AttnSecretLeak1234567890abcdef");
        let ev = AttentionEvent {
            id: next_attention_id(),
            agent: format!("Claude {secret}\nEvil"),
            event_type: AttentionKind::ApprovalWait,
            project: format!("proj-{secret}"),
            message: format!("run {secret}"),
            cwd: Some(format!("/tmp/{secret}")),
            timestamp: Utc::now(),
            acknowledged: false,
        };
        append_attention_event_at(&path, &ev).unwrap();
        let stored = read_attention_events_at(&path, 10);
        assert_eq!(stored.len(), 1);
        assert!(!stored[0].agent.contains("AttnSecretLeak"));
        assert!(!stored[0].agent.contains('\n'));
        assert!(!stored[0].project.contains("AttnSecretLeak"));
        assert!(!stored[0].message.contains("AttnSecretLeak"));
        assert!(!stored[0].cwd.as_deref().unwrap_or("").contains("AttnSecretLeak"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m1 = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(m1, 0o600, "append must create 0600 log, got {m1:o}");
            acknowledge_attention_event_at(&path, &stored[0].id).unwrap();
            let m2 = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(m2, 0o600, "rewrite must preserve 0600 log, got {m2:o}");

            let victim = dir.join("victim.txt");
            fs::write(&victim, "KEEP\n").unwrap();
            let sym = dir.join("sym.jsonl");
            std::os::unix::fs::symlink(&victim, &sym).unwrap();
            assert!(append_attention_event_at(&sym, &ev).is_err());
            assert!(clear_attention_events_at(&sym, true).is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP\n");
        }

        let unacked = AttentionEvent {
            id: "keep-me-unacked".into(),
            agent: "Codex".into(),
            event_type: AttentionKind::ApprovalWait,
            project: "demo".into(),
            message: "still pending".into(),
            cwd: None,
            timestamp: Utc::now(),
            acknowledged: false,
        };
        append_attention_event_at(&path, &unacked).unwrap();
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&[0xff, 0xfe, b'\n']).unwrap();
        }
        let removed = clear_attention_events_at(&path, true).unwrap();
        assert_eq!(removed, 1);
        let after = read_attention_events_at(&path, 10);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, "keep-me-unacked");

        let bloat_path = dir.join("bloat.jsonl");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&bloat_path)
            .unwrap();
        let junk = format!("{}\n", "X".repeat(4096));
        for _ in 0..140 {
            f.write_all(junk.as_bytes()).unwrap();
        }
        drop(f);
        assert!(fs::metadata(&bloat_path).unwrap().len() > MAX_ATTENTION_ROTATE_BYTES);
        append_attention_event_at(&bloat_path, &unacked).unwrap();
        let compacted_len = fs::metadata(&bloat_path).unwrap().len();
        assert!(
            compacted_len <= MAX_ATTENTION_KEPT_BYTES as u64,
            "rotation failed to compact corrupt bloat: {compacted_len} bytes"
        );
        let kept = read_attention_events_at(&bloat_path, 10);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].id, "keep-me-unacked");

        let tail_path = dir.join("over4mb.jsonl");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tail_path)
                .unwrap();
            let big_pad = format!("{}\n", "Z".repeat(4096));
            for _ in 0..1100 {
                f.write_all(big_pad.as_bytes()).unwrap();
            }
        }
        assert!(fs::metadata(&tail_path).unwrap().len() > MAX_ATTENTION_READ_BYTES);
        let newest = AttentionEvent {
            id: "tail-newest-event".into(),
            agent: "Claude".into(),
            event_type: AttentionKind::ApprovalWait,
            project: "demo".into(),
            message: "tail must survive".into(),
            cwd: None,
            timestamp: Utc::now(),
            acknowledged: false,
        };
        append_attention_event_at(&tail_path, &newest).unwrap();
        let tail_kept = read_attention_events_at(&tail_path, 10);
        assert_eq!(tail_kept.len(), 1);
        assert_eq!(
            tail_kept[0].id, "tail-newest-event",
            "tail event must survive >4MiB log rotation"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
