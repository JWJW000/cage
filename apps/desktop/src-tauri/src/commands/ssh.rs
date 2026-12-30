use super::{cancelled_ipc_error, err_to_ipc, make_connect_phase_hook};
use crate::AppState;
use base64::Engine as _;
use bastion_core::keychain;
use bastion_core::ssh::telemetry::{self, ServerTelemetry};
use bastion_core::ssh::{
    ActiveTunnelInfo, ConnectHooks, ConnectRequest, LazyPasswordResolver, SessionSummary,
};
use bastion_core::vault::{self, TunnelSpec};
use bastion_core::BastionError;
use std::sync::Arc;
use tauri::{AppHandle, State};

pub(crate) fn clamp_terminal_dims(cols: u32, rows: u32) -> (u32, u32) {
    (cols.clamp(20, 500), rows.clamp(8, 200))
}

pub(crate) fn decode_terminal_write_payload(
    data: Option<String>,
    data_b64: Option<String>,
) -> Result<Option<Vec<u8>>, BastionError> {
    if let Some(text) = data {
        Ok(Some(text.into_bytes()))
    } else if let Some(b64) = data_b64 {
        base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .map(Some)
            .map_err(|e| BastionError::InvalidInput(format!("base64 解码失败: {e}")))
    } else {
        Ok(None)
    }
}

#[tauri::command]
pub async fn cancel_connect(
    connect_id: String,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    Ok(state.active_connects.cancel(&connect_id).await)
}

#[tauri::command]
pub async fn connect_ssh(
    app: AppHandle,
    req: ConnectRequest,
    save_password_to_keychain: Option<bool>,
    connect_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<SessionSummary, String> {
    let keychain_key = req.host_id.clone().or_else(|| {
        req.name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|n| format!("ssh-config::{n}"))
    });
    let auth_lower = req.auth_kind.trim().to_ascii_lowercase();
    let has_inline_password = !req.password.as_deref().unwrap_or("").is_empty();

    // Defer persisting the password to macOS Keychain until SSH auth actually succeeds.
    let pending_keychain_save = if has_inline_password && save_password_to_keychain.unwrap_or(false)
    {
        match (keychain_key.clone(), req.password.clone()) {
            (Some(kid), Some(pw)) => Some((kid, pw)),
            _ => None,
        }
    } else {
        None
    };

    // Never block TCP dial / SSH handshake on macOS Keychain subprocesses:
    // - "password" mode: prefetch Keychain concurrently with DNS + TCP + KEX (0ms critical path).
    // - "auto" mode: resolve Keychain lazily ONLY if pubkey/agent auth fails (0ms for key/agent hosts).
    let resolve_password: Option<LazyPasswordResolver> = if !has_inline_password {
        if let Some(kid) = keychain_key.clone() {
            if auth_lower == "password" {
                let prefetch = tokio::task::spawn_blocking(move || keychain::get_host_password(&kid));
                let slot = Arc::new(tokio::sync::Mutex::new(Some(prefetch)));
                Some(Arc::new(move || {
                    let slot = Arc::clone(&slot);
                    Box::pin(async move {
                        let handle = slot.lock().await.take();
                        match handle {
                            Some(h) => h.await.ok().flatten(),
                            None => None,
                        }
                    })
                }))
            } else if !matches!(auth_lower.as_str(), "key" | "agent") {
                Some(Arc::new(move || {
                    let kid = kid.clone();
                    Box::pin(async move {
                        tokio::task::spawn_blocking(move || keychain::get_host_password(&kid))
                            .await
                            .ok()
                            .flatten()
                    })
                }))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let on_phase = make_connect_phase_hook(&app, connect_id.as_ref());
    let hooks = ConnectHooks {
        on_phase,
        resolve_password,
    };

    let ssh_reg = Arc::clone(&state.ssh);
    let output_tx = state.output_tx.clone();
    let exit_tx = state.exit_tx.clone();
    let task = tokio::spawn(async move {
        ssh_reg
            .connect_with_shell_with_hooks(req, output_tx, exit_tx, hooks)
            .await
    });

    let connect_token = if let Some(ref cid) = connect_id {
        Some(
            state
                .active_connects
                .register(cid, task.abort_handle())
                .await,
        )
    } else {
        None
    };

    let join_res = task.await;

    if let (Some(ref cid), Some(tok)) = (&connect_id, connect_token) {
        state.active_connects.finish(cid, tok).await;
    }

    let summary = match join_res {
        Ok(Ok(summary)) => summary,
        Ok(Err(e)) => return Err(err_to_ipc(e)),
        Err(e) if e.is_cancelled() => return Err(cancelled_ipc_error()),
        Err(e) => return Err(err_to_ipc(BastionError::Ssh(format!("连接任务异常: {e}")))),
    };

    if let Ok(entry) = state.ssh.get(&summary.session_id).await {
        entry.session.spawn_prewarm_sftp();
    }

    if let Some((kid, pw)) = pending_keychain_save {
        let _ = tokio::task::spawn_blocking(move || keychain::save_host_password(&kid, &pw)).await;
    }

    // Auto-start any saved tunnels bound to this host_id in the background so terminal opens immediately
    if let Some(hid) = summary.host_id.clone() {
        let ssh_reg = Arc::clone(&state.ssh);
        let sid = summary.session_id.clone();
        tokio::spawn(async move {
            let auto_tunnels = tokio::task::spawn_blocking(move || {
                vault::load_vault()
                    .tunnels
                    .into_iter()
                    .filter(|t| t.host_id == hid && t.auto_start)
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default();

            if !auto_tunnels.is_empty() {
                if let Ok(entry) = ssh_reg.get(&sid).await {
                    for t in auto_tunnels {
                        let _ = ssh_reg
                            .tunnels
                            .start_tunnel(sid.clone(), Arc::clone(&entry.session), t)
                            .await;
                    }
                }
            }
        });
    }

    Ok(summary)
}

#[tauri::command]
pub async fn open_local_shell(
    cols: u16,
    rows: u16,
    cwd: Option<String>,
    state: State<'_, AppState>,
) -> Result<SessionSummary, String> {
    state
        .local_pty
        .spawn_shell(
            cols,
            rows,
            cwd,
            state.output_tx.clone(),
            state.exit_tx.clone(),
        )
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn disconnect_session(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if state.desktop.has(&session_id).await {
        state
            .desktop
            .disconnect(&session_id)
            .await
            .map_err(err_to_ipc)
    } else if state.local_pty.has(&session_id).await {
        state
            .local_pty
            .close(&session_id)
            .await
            .map_err(err_to_ipc)
    } else {
        state.ssh.disconnect(&session_id).await.map_err(err_to_ipc)
    }
}

#[tauri::command]
pub async fn terminal_write(
    session_id: String,
    data: Option<String>,
    data_b64: Option<String>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let Some(bytes) = decode_terminal_write_payload(data, data_b64).map_err(err_to_ipc)? else {
        return Ok(());
    };

    if session_id.starts_with("local-") {
        state
            .local_pty
            .write(&session_id, &bytes)
            .await
            .map_err(err_to_ipc)
    } else {
        state
            .ssh
            .write(&session_id, &bytes)
            .await
            .map_err(err_to_ipc)
    }
}

#[tauri::command]
pub async fn terminal_resize(
    session_id: String,
    cols: u32,
    rows: u32,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let (clamped_cols, clamped_rows) = clamp_terminal_dims(cols, rows);
    if session_id.starts_with("local-") {
        let c = u16::try_from(clamped_cols).unwrap_or(120);
        let r = u16::try_from(clamped_rows).unwrap_or(32);
        state
            .local_pty
            .resize(&session_id, c, r)
            .await
            .map_err(err_to_ipc)
    } else {
        state
            .ssh
            .resize(&session_id, clamped_cols, clamped_rows)
            .await
            .map_err(err_to_ipc)
    }
}

#[tauri::command]
pub async fn poll_server_telemetry(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<ServerTelemetry, String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    telemetry::poll_server_telemetry(&entry.session)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn start_tunnel(
    session_id: String,
    spec: TunnelSpec,
    state: State<'_, AppState>,
) -> Result<ActiveTunnelInfo, String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    state
        .ssh
        .tunnels
        .start_tunnel(session_id, Arc::clone(&entry.session), spec)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn stop_tunnel(tunnel_id: String, state: State<'_, AppState>) -> Result<(), String> {
    state.ssh.tunnels.stop_tunnel(&tunnel_id).await;
    Ok(())
}

#[tauri::command]
pub async fn list_active_tunnels(
    state: State<'_, AppState>,
) -> Result<Vec<ActiveTunnelInfo>, String> {
    Ok(state.ssh.tunnels.list_active().await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_resize_dimensions_are_clamped() {
        assert_eq!(clamp_terminal_dims(0, 0), (20, 8));
        assert_eq!(clamp_terminal_dims(120, 40), (120, 40));
        assert_eq!(clamp_terminal_dims(9999, 9999), (500, 200));
    }

    #[test]
    fn terminal_write_payload_decodes_utf8_and_base64_safely() {
        assert_eq!(decode_terminal_write_payload(None, None).unwrap(), None);
        assert_eq!(
            decode_terminal_write_payload(Some("ls -la\n".into()), None).unwrap(),
            Some(b"ls -la\n".to_vec())
        );
        assert_eq!(
            decode_terminal_write_payload(None, Some("aGVsbG8=".into())).unwrap(),
            Some(b"hello".to_vec())
        );
        assert!(decode_terminal_write_payload(None, Some("!!!not-b64!!!".into())).is_err());
    }
}
