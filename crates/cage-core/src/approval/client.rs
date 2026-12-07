use super::socket::{
    read_line_bounded_with_deadline, validate_socket_path, verify_peer_uid,
    verify_socket_parent_safe,
};
use super::{
    default_approval_admin_socket_path, default_approval_socket_path,
    resolve_admin_token_for_socket, ApprovalDecision, ApprovalDecisionMessage,
    ApprovalListResponse, ApprovalWireMessage, PendingApprovalRequest, MAX_APPROVAL_LINE_BYTES,
};
use crate::{CageError, Result};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

pub fn request_interactive_approval(
    req: &PendingApprovalRequest,
    timeout: Duration,
) -> Result<Option<ApprovalDecisionMessage>> {
    let Some(sock) = default_approval_socket_path() else {
        return Ok(None);
    };
    request_interactive_approval_at(&sock, req, timeout)
}

pub fn request_interactive_approval_at(
    sock_path: &Path,
    req: &PendingApprovalRequest,
    timeout: Duration,
) -> Result<Option<ApprovalDecisionMessage>> {
    validate_socket_path(sock_path)?;
    verify_socket_parent_safe(sock_path, false)?;

    let Ok(meta) = fs::symlink_metadata(sock_path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝连接符号链接形式的审批 Socket".into(),
        ));
    }

    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    verify_peer_uid(&stream)?;

    let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
    let read_deadline = Instant::now() + timeout;

    let mut sanitized_req = req.clone();
    sanitized_req.agent = crate::guard::redact_secrets_in_text(&sanitized_req.agent);
    sanitized_req.project = crate::guard::redact_secrets_in_text(&sanitized_req.project);
    sanitized_req.cwd = sanitized_req
        .cwd
        .map(|c| crate::guard::redact_secrets_in_text(&c));
    sanitized_req.tool_name = crate::guard::redact_secrets_in_text(&sanitized_req.tool_name);
    sanitized_req.summary = crate::guard::redact_secrets_in_text(&sanitized_req.summary);
    sanitized_req.rule_verdict = sanitized_req
        .rule_verdict
        .map(|v| crate::guard::redact_secrets_in_text(&v));

    let wire = ApprovalWireMessage::Request {
        payload: sanitized_req,
    };
    let line = format!("{}\n", serde_json::to_string(&wire)?);
    if line.len() > MAX_APPROVAL_LINE_BYTES {
        return Err(CageError::SafetyBlocked(
            "审批请求体超出 IPC 帧长度上限".into(),
        ));
    }
    if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
        return Ok(None);
    }

    match read_line_bounded_with_deadline(&mut stream, MAX_APPROVAL_LINE_BYTES, read_deadline) {
        Ok(resp_line) => {
            let trimmed = resp_line.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let val: serde_json::Value = serde_json::from_str(trimmed)?;
            if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
                let err_msg = val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("审批通道拒绝请求");
                return Err(CageError::SafetyBlocked(format!(
                    "审批通道拒绝请求：{err_msg}"
                )));
            }
            let msg: ApprovalDecisionMessage = serde_json::from_value(val)?;
            if msg.request_id != req.request_id {
                return Err(CageError::SafetyBlocked(
                    "审批响应 request_id 与当前请求不匹配".into(),
                ));
            }
            Ok(Some(msg))
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(Some(ApprovalDecisionMessage {
                request_id: req.request_id.clone(),
                decision: ApprovalDecision::Timeout,
                reason: Some("审批通道等待超时，已降级为终端确认".into()),
                timeout_source: Some(super::ApprovalTimeoutSource::ClientReadTimeout),
            }))
        }
        Err(_) => Ok(None),
    }
}

pub fn send_approval_resolution(
    request_id: &str,
    decision: ApprovalDecision,
    reason: Option<&str>,
) -> Result<bool> {
    let Some(sock) = default_approval_admin_socket_path() else {
        return Ok(false);
    };
    let token = resolve_admin_token_for_socket(&sock);
    send_approval_resolution_with_token_at(&sock, request_id, decision, reason, token.as_deref())
}

pub fn send_approval_resolution_at(
    sock_path: &Path,
    request_id: &str,
    decision: ApprovalDecision,
    reason: Option<&str>,
) -> Result<bool> {
    send_approval_resolution_with_token_at(sock_path, request_id, decision, reason, None)
}

pub fn send_approval_resolution_with_token_at(
    sock_path: &Path,
    request_id: &str,
    decision: ApprovalDecision,
    reason: Option<&str>,
    token: Option<&str>,
) -> Result<bool> {
    validate_socket_path(sock_path)?;
    verify_socket_parent_safe(sock_path, false)?;
    let clean_id = request_id.trim();
    if clean_id.is_empty()
        || clean_id.len() > 128
        || !clean_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(CageError::SafetyBlocked("非法的审批 request_id".into()));
    }

    let Ok(meta) = fs::symlink_metadata(sock_path) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝连接符号链接形式的审批 Socket".into(),
        ));
    }

    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    verify_peer_uid(&stream)?;

    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));

    let wire = ApprovalWireMessage::Resolve {
        request_id: clean_id.to_string(),
        decision,
        reason: reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty()),
        token: token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()),
    };
    let line = format!("{}\n", serde_json::to_string(&wire)?);
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    match read_line_bounded_with_deadline(
        &mut stream,
        MAX_APPROVAL_LINE_BYTES,
        Instant::now() + Duration::from_millis(500),
    ) {
        Ok(ack) if !ack.trim().is_empty() => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(ack.trim()) {
                if let Some(ok) = v.get("ok").and_then(|b| b.as_bool()) {
                    if !ok {
                        if let Some(err) = v
                            .get("error")
                            .and_then(|e| e.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            return Err(CageError::SafetyBlocked(err.to_string()));
                        }
                    }
                    return Ok(ok);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

pub fn list_pending_approvals() -> Result<Vec<PendingApprovalRequest>> {
    let Some(sock) = default_approval_admin_socket_path() else {
        return Ok(Vec::new());
    };
    let token = resolve_admin_token_for_socket(&sock);
    list_pending_approvals_with_token_at(&sock, token.as_deref())
}

pub fn list_pending_approvals_at(sock_path: &Path) -> Result<Vec<PendingApprovalRequest>> {
    list_pending_approvals_with_token_at(sock_path, None)
}

pub fn list_pending_approvals_with_token_at(
    sock_path: &Path,
    token: Option<&str>,
) -> Result<Vec<PendingApprovalRequest>> {
    validate_socket_path(sock_path)?;
    verify_socket_parent_safe(sock_path, false)?;

    let Ok(meta) = fs::symlink_metadata(sock_path) else {
        return Ok(Vec::new());
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝连接符号链接形式的审批 Socket".into(),
        ));
    }

    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(_) => return Ok(Vec::new()),
    };
    verify_peer_uid(&stream)?;

    let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));

    let wire = ApprovalWireMessage::List {
        token: token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()),
    };
    let line = format!("{}\n", serde_json::to_string(&wire)?);
    if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
        return Ok(Vec::new());
    }

    match read_line_bounded_with_deadline(
        &mut stream,
        MAX_APPROVAL_LINE_BYTES,
        Instant::now() + Duration::from_millis(300),
    ) {
        Ok(resp_line) => {
            let trimmed = resp_line.trim();
            if trimmed.is_empty() {
                return Ok(Vec::new());
            }
            let resp: ApprovalListResponse = serde_json::from_str(trimmed)?;
            if resp.ok == Some(false)
                || resp
                    .error
                    .as_deref()
                    .is_some_and(|msg| !msg.trim().is_empty())
            {
                return Err(CageError::SafetyBlocked(
                    resp.error
                        .filter(|e| !e.trim().is_empty())
                        .unwrap_or_else(|| "审批管理通道拒绝访问".into()),
                ));
            }
            Ok(resp.pending)
        }
        Err(_) => Ok(Vec::new()),
    }
}

/// Relay a sanitized guard or tool-trace event over the hook-facing `approval.sock`
/// when running inside a read-only `~/.config/cage` Seatbelt sandbox.
fn relay_telemetry_wire_at(sock_path: &Path, wire: &ApprovalWireMessage) -> bool {
    if validate_socket_path(sock_path).is_err()
        || verify_socket_parent_safe(sock_path, false).is_err()
    {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(sock_path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    let Ok(mut stream) = UnixStream::connect(sock_path) else {
        return false;
    };
    if verify_peer_uid(&stream).is_err() {
        return false;
    }
    let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
    let Ok(line) = serde_json::to_string(wire) else {
        return false;
    };
    if line.len() + 1 > 4 * 1024 {
        return false;
    }
    if stream.write_all(format!("{line}\n").as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }
    matches!(
        read_line_bounded_with_deadline(
            &mut stream,
            4 * 1024,
            Instant::now() + Duration::from_millis(80),
        ),
        Ok(ack)
            if serde_json::from_str::<serde_json::Value>(ack.trim())
                .ok()
                .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
                == Some(true)
    )
}

pub fn relay_guard_event(event: &serde_json::Value) -> bool {
    let Some(sock) = default_approval_socket_path() else {
        return false;
    };
    relay_telemetry_wire_at(
        &sock,
        &ApprovalWireMessage::RecordGuardEvent {
            event: event.clone(),
        },
    )
}

pub fn relay_trace_event(event: &serde_json::Value) -> bool {
    let Some(sock) = default_approval_socket_path() else {
        return false;
    };
    relay_telemetry_wire_at(
        &sock,
        &ApprovalWireMessage::RecordTraceEvent {
            event: event.clone(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;

    #[test]
    fn resolve_with_server_error_propagates_safety_blocked() {
        let dir = std::env::temp_dir().join(format!("cage_appr_err_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sock = dir.join("admin.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                let _ = stream.write_all(b"{\"ok\":false,\"error\":\"invalid admin token\"}\n");
                let _ = stream.flush();
            }
        });
        let err = send_approval_resolution_with_token_at(
            &sock,
            "req1234567890",
            ApprovalDecision::Allow,
            None,
            Some("wrong-token"),
        )
        .unwrap_err();
        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(err, CageError::SafetyBlocked(ref msg) if msg.contains("invalid admin token")),
            "expected SafetyBlocked on server error, got {err:?}"
        );
    }
}
