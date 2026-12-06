use super::store::append_attention_event_at;
use super::{
    attention_events_path, next_attention_id, sanitize_single_line_field, AttentionEvent,
    AttentionKind,
};
use crate::guard::redact_secrets_in_text;
use crate::Result;
use chrono::Utc;
use serde_json::{json, Value};
use std::path::Path;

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

pub(super) fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

