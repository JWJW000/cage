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
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
struct AttentionFileLock {
    file: File,
}

#[cfg(unix)]
impl AttentionFileLock {
    fn acquire(path: &Path, exclusive: bool) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attention-events.jsonl");
        let lock_path = path.with_file_name(format!("{file_name}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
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
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _lock = AttentionFileLock::acquire(path, true)?;
    let mut sanitized = event.clone();
    sanitized.message = truncate_chars(&redact_secrets_in_text(&sanitized.message), 240);
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let line = serde_json::to_string(&sanitized)?;
    file.write_all(format!("{line}\n").as_bytes())?;
    file.flush()?;
    Ok(())
}

fn read_all_chronological_unlocked(path: &Path) -> Vec<AttentionEvent> {
    if !path.exists() {
        return Vec::new();
    }
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<AttentionEvent>(line).ok())
        .collect()
}

fn read_all_chronological(path: &Path) -> Vec<AttentionEvent> {
    if !path.exists() {
        return Vec::new();
    }
    let Ok(_lock) = AttentionFileLock::acquire(path, false) else {
        return Vec::new();
    };
    read_all_chronological_unlocked(path)
}

fn rewrite_atomic(path: &Path, events: &[AttentionEvent]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attention-events.jsonl");
    let tmp = path.with_file_name(format!("{file_name}.tmp.{pid}.{seq}"));

    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        let mut buf = String::new();
        for ev in events {
            let line = serde_json::to_string(ev)?;
            buf.push_str(&line);
            buf.push('\n');
        }
        f.write_all(buf.as_bytes())?;
        f.flush()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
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
    if !path.exists() {
        return Ok(false);
    }
    let target = id.trim();
    if target.is_empty() {
        return Ok(false);
    }
    let _lock = AttentionFileLock::acquire(path, true)?;
    let mut events = read_all_chronological_unlocked(path);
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
    if !path.exists() {
        return Ok(0);
    }
    let _lock = AttentionFileLock::acquire(path, true)?;
    let events = read_all_chronological_unlocked(path);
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
    let payload: Value = if raw_stdin.trim().is_empty() {
        if event_hint.map(str::trim).filter(|s| !s.is_empty()).is_some() {
            json!({})
        } else {
            return Ok(None);
        }
    } else {
        serde_json::from_str(raw_stdin)?
    };

    let has_exec_fields = payload.get("command").is_some()
        || payload.get("tool_name").is_some()
        || payload.get("tool").is_some()
        || payload.get("tool_input").is_some()
        || payload.get("arguments").is_some();

    let raw_event = event_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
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
    // unless `event_hint` explicitly requested lifecycle ingestion or the event is PermissionRequest.
    if has_exec_fields
        && event_hint.is_none()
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

    let agent = infer_agent(&payload, ev_name);
    let cwd = extract_cwd(&payload);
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

    let event = AttentionEvent {
        id: next_attention_id(),
        agent,
        event_type: kind,
        project,
        message: truncate_chars(&redact_secrets_in_text(&raw_msg), 240),
        cwd,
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
    Command::new("/usr/bin/open")
        .args(["-b", &bundle_id])
        .spawn()
        .map_err(|e| CageError::Command(format!("聚焦目标应用失败: {e}")))?;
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
}
