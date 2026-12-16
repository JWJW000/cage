use super::{cancelled_ipc_error, err_to_ipc, make_connect_phase_hook};
use crate::AppState;
use bastion_core::desktop::{DesktopConnectRequest, DesktopFrameSender, DesktopInputEvent};
use bastion_core::keychain;
use bastion_core::peer::PeerConnectRequest;
use bastion_core::ssh::{ConnectHooks, LazyPasswordResolver, SessionSummary};
use bastion_core::BastionError;
use std::sync::Arc;
use tauri::{AppHandle, State};

#[tauri::command]
pub async fn connect_desktop(
    app: AppHandle,
    req: DesktopConnectRequest,
    save_password_to_keychain: Option<bool>,
    connect_id: Option<String>,
    on_frame: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
    state: State<'_, AppState>,
) -> Result<SessionSummary, String> {
    let keychain_key = req.host_id.clone();
    let has_inline_password = !req.password.as_deref().unwrap_or("").is_empty();

    // Defer persisting the password to macOS Keychain until RDP/VNC auth succeeds.
    let pending_keychain_save = if has_inline_password && save_password_to_keychain.unwrap_or(false)
    {
        match (keychain_key.clone(), req.password.clone()) {
            (Some(kid), Some(pw)) => Some((kid, pw)),
            _ => None,
        }
    } else {
        None
    };

    let resolve_password: Option<LazyPasswordResolver> = if !has_inline_password {
        keychain_key.map(|kid| {
            let prefetch = tokio::task::spawn_blocking(move || keychain::get_host_password(&kid));
            let slot = Arc::new(tokio::sync::Mutex::new(Some(prefetch)));
            Arc::new(move || {
                let slot = Arc::clone(&slot);
                Box::pin(async move {
                    let handle = slot.lock().await.take();
                    match handle {
                        Some(h) => h.await.ok().flatten(),
                        None => None,
                    }
                }) as std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>
            }) as LazyPasswordResolver
        })
    } else {
        None
    };

    let on_phase = make_connect_phase_hook(&app, connect_id.as_ref());
    let hooks = ConnectHooks {
        on_phase,
        resolve_password,
    };

    let frame_tx: DesktopFrameSender = Arc::new(move |bytes: Vec<u8>| {
        on_frame
            .send(tauri::ipc::InvokeResponseBody::Raw(bytes))
            .is_ok()
    });

    let existing_tunnel = if let Some(tid) = req
        .tunnel_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        state.ssh.get(tid).await.ok().map(|e| Arc::clone(&e.session))
    } else {
        None
    };

    let desktop_reg = Arc::clone(&state.desktop);
    let exit_tx = state.exit_tx.clone();
    let task = tokio::spawn(async move {
        desktop_reg
            .connect_with_hooks_and_tunnel(req, frame_tx, exit_tx, hooks, existing_tunnel)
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
        Err(e) => {
            return Err(err_to_ipc(BastionError::Desktop(format!(
                "连接任务异常: {e}"
            ))))
        }
    };

    if let Some((kid, pw)) = pending_keychain_save {
        let _ = tokio::task::spawn_blocking(move || keychain::save_host_password(&kid, &pw)).await;
    }

    Ok(summary)
}

#[tauri::command]
pub async fn connect_peer_desktop(
    app: AppHandle,
    req: PeerConnectRequest,
    connect_id: Option<String>,
    on_frame: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
    state: State<'_, AppState>,
) -> Result<SessionSummary, String> {
    let on_phase = make_connect_phase_hook(&app, connect_id.as_ref());
    let hooks = ConnectHooks {
        on_phase,
        resolve_password: None,
    };

    let frame_tx: DesktopFrameSender = Arc::new(move |bytes: Vec<u8>| {
        on_frame
            .send(tauri::ipc::InvokeResponseBody::Raw(bytes))
            .is_ok()
    });

    let desktop_reg = Arc::clone(&state.desktop);
    let exit_tx = state.exit_tx.clone();
    let task = tokio::spawn(async move {
        desktop_reg
            .connect_peer_with_hooks(req, frame_tx, exit_tx, hooks)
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

    match join_res {
        Ok(Ok(summary)) => Ok(summary),
        Ok(Err(e)) => Err(err_to_ipc(e)),
        Err(e) if e.is_cancelled() => Err(cancelled_ipc_error()),
        Err(e) => Err(err_to_ipc(BastionError::Desktop(format!(
            "连接任务异常: {e}"
        )))),
    }
}

#[tauri::command]
pub async fn desktop_send_input(
    session_id: String,
    event: DesktopInputEvent,
    state: State<'_, AppState>,
) -> Result<(), String> {
    state
        .desktop
        .send_input(&session_id, event)
        .await
        .map_err(err_to_ipc)
}
