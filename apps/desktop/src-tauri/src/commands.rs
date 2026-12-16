use crate::AppState;
use base64::Engine as _;
use bastion_core::desktop::{DesktopConnectRequest, DesktopFrameSender, DesktopInputEvent};
use bastion_core::keychain;
use bastion_core::peer::{
    DiscoveredPeer, GithubDeviceStartResult, LocalStreamPermissions, PeerConnectRequest,
    PeerGithubPollResponse, PeerHostConfigUpdate, PeerRuntimeStatus,
};
use bastion_core::ssh::sftp::{self, SftpDirListing, SftpEntry};
use bastion_core::ssh::telemetry::{self, ServerTelemetry};
use bastion_core::ssh::{
    ActiveTunnelInfo, ConnectHooks, ConnectRequest, LazyPasswordResolver, SessionSummary,
};
use bastion_core::ssh_config::{self, LocalSshKeyInfo, SshConfigHostInput};
use bastion_core::vault::{self, BastionSettings, CommandSnippet, HostProfile, TunnelSpec};
use bastion_core::{load_workspace_bootstrap, BastionError, WorkspaceBootstrap};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tauri::{AppHandle, Emitter, State};

pub(crate) const MAX_SFTP_DIR_LIMIT: usize = 20_000;
pub(crate) const MAX_SFTP_WRITE_BYTES: usize = 4 * 1024 * 1024;
static NEXT_TRANSFER_ID: AtomicU64 = AtomicU64::new(1);
static MONO_FONTS_CACHE: OnceLock<Vec<MonoFontOption>> = OnceLock::new();

fn clamp_sftp_limit(limit: Option<usize>, default_limit: usize) -> usize {
    limit.unwrap_or(default_limit).clamp(1, MAX_SFTP_DIR_LIMIT)
}

fn validate_sftp_write_size(byte_len: usize) -> Result<(), BastionError> {
    if byte_len > MAX_SFTP_WRITE_BYTES {
        return Err(BastionError::InvalidInput(
            "文件体积超过 4 MiB 在线编辑上限".into(),
        ));
    }
    Ok(())
}

fn next_transfer_id(prefix: &str) -> String {
    let seq = NEXT_TRANSFER_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

fn resolve_macos_privacy_url(pane: &str) -> Result<&'static str, BastionError> {
    match pane.trim() {
        "screen_recording" => {
            Ok("x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture")
        }
        "accessibility" => {
            Ok("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
        }
        _ => Err(BastionError::SafetyBlocked(
            "仅支持打开系统屏幕录制或辅助功能设置".into(),
        )),
    }
}

fn validate_external_url(url: &str) -> Result<&str, BastionError> {
    let clean = url.trim();
    if clean.len() > 2048
        || clean.chars().any(char::is_control)
        || !(clean.starts_with("https://") || clean.starts_with("http://"))
    {
        return Err(BastionError::SafetyBlocked(
            "仅允许打开 http:// 或 https:// 链接".into(),
        ));
    }
    Ok(clean)
}

fn validate_local_port(port: u16) -> Result<String, BastionError> {
    if port == 0 {
        return Err(BastionError::InvalidInput("无效端口号".into()));
    }
    Ok(format!("http://127.0.0.1:{port}"))
}

#[cfg(target_os = "macos")]
async fn spawn_and_reap_open(args: Vec<String>) -> Result<(), String> {
    let mut child = tokio::process::Command::new("/usr/bin/open")
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| err_to_ipc(BastionError::Io(e)))?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(())
}

fn err_to_ipc(err: BastionError) -> String {
    err.to_structured_json().to_string()
}

#[tauri::command]
pub async fn get_bootstrap() -> Result<WorkspaceBootstrap, String> {
    tokio::task::spawn_blocking(load_workspace_bootstrap)
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(format!("加载配置失败: {e}"))))
}

#[tauri::command]
pub async fn upsert_host(
    host: HostProfile,
    password: Option<String>,
    clear_password: Option<bool>,
) -> Result<HostProfile, String> {
    tokio::task::spawn_blocking(move || {
        let saved = vault::upsert_host(host).map_err(err_to_ipc)?;

        if clear_password.unwrap_or(false) {
            let _ = keychain::delete_host_password(&saved.id);
        } else if let Some(pw) = password {
            if !pw.is_empty() {
                keychain::save_host_password(&saved.id, &pw).map_err(err_to_ipc)?;
            }
        }

        let mut out = saved;
        out.has_saved_password = keychain::has_host_password(&out.id);
        Ok(out)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_host(host_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        vault::delete_host(&host_id).map_err(err_to_ipc)?;
        let _ = keychain::delete_host_password(&host_id);
        Ok(())
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn upsert_ssh_config_host(
    input: SshConfigHostInput,
    password: Option<String>,
    clear_password: Option<bool>,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let old_key = input
            .original_alias
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|a| format!("ssh-config::{a}"));
        let new_key = format!("ssh-config::{}", input.alias.trim());
        ssh_config::upsert_ssh_config_host(&input).map_err(err_to_ipc)?;
        if clear_password.unwrap_or(false) {
            let _ = keychain::delete_host_password(&new_key);
            if let Some(ref ok) = old_key {
                if ok != &new_key {
                    let _ = keychain::delete_host_password(ok);
                }
            }
        } else if let Some(pw) = password {
            if !pw.is_empty() {
                keychain::save_host_password(&new_key, &pw).map_err(err_to_ipc)?;
                if let Some(ref ok) = old_key {
                    if ok != &new_key {
                        let _ = keychain::delete_host_password(ok);
                    }
                }
            }
        } else if let Some(ref ok) = old_key {
            if ok != &new_key {
                if let Some(existing_pw) = keychain::get_host_password(ok) {
                    keychain::save_host_password(&new_key, &existing_pw).map_err(err_to_ipc)?;
                    let _ = keychain::delete_host_password(ok);
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_ssh_config_host(
    alias: String,
    config_file: Option<String>,
) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        let removed =
            ssh_config::delete_ssh_config_host(&alias, config_file.as_deref()).map_err(err_to_ipc)?;
        if removed {
            let _ = keychain::delete_host_password(&format!("ssh-config::{}", alias.trim()));
        }
        Ok(removed)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[derive(serde::Serialize)]
pub struct SshConfigRawDoc {
    pub path: String,
    pub content: String,
}

#[tauri::command]
pub async fn read_ssh_config_raw(config_file: Option<String>) -> Result<SshConfigRawDoc, String> {
    tokio::task::spawn_blocking(move || {
        let (path, content) =
            ssh_config::read_ssh_config_raw(config_file.as_deref()).map_err(err_to_ipc)?;
        Ok(SshConfigRawDoc { path, content })
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn write_ssh_config_raw(
    config_file: Option<String>,
    content: String,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        ssh_config::write_ssh_config_raw(config_file.as_deref(), &content).map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn upsert_tunnel(spec: TunnelSpec) -> Result<TunnelSpec, String> {
    tokio::task::spawn_blocking(move || vault::upsert_tunnel(spec).map_err(err_to_ipc))
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_tunnel(tunnel_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        vault::delete_tunnel(&tunnel_id)
            .map(|_| ())
            .map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn upsert_snippet(snippet: CommandSnippet) -> Result<CommandSnippet, String> {
    tokio::task::spawn_blocking(move || vault::upsert_snippet(snippet).map_err(err_to_ipc))
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_snippet(snippet_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        vault::delete_snippet(&snippet_id)
            .map(|_| ())
            .map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn save_settings(settings: BastionSettings) -> Result<BastionSettings, String> {
    tokio::task::spawn_blocking(move || vault::save_settings(settings).map_err(err_to_ipc))
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectPhasePayload {
    pub connect_id: String,
    pub phase: String,
    pub detail: Option<String>,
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

    let on_phase = connect_id.as_ref().map(|cid| {
        let app_handle = app.clone();
        let cid = cid.clone();
        Arc::new(move |evt: bastion_core::ssh::ConnectPhaseEvent| {
            let _ = app_handle.emit(
                "bastion://connect-phase",
                &ConnectPhasePayload {
                    connect_id: cid.clone(),
                    phase: evt.phase,
                    detail: evt.detail,
                },
            );
        }) as bastion_core::ssh::ConnectPhaseCallback
    });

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
        Err(e) if e.is_cancelled() => {
            return Err(
                serde_json::json!({
                    "code": "CANCELLED",
                    "message": "已取消连接",
                })
                .to_string(),
            );
        }
        Err(e) => return Err(err_to_ipc(BastionError::Ssh(format!("连接任务异常: {e}")))),
    };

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

    let on_phase = connect_id.as_ref().map(|cid| {
        let app_handle = app.clone();
        let cid = cid.clone();
        Arc::new(move |evt: bastion_core::ssh::ConnectPhaseEvent| {
            let _ = app_handle.emit(
                "bastion://connect-phase",
                &ConnectPhasePayload {
                    connect_id: cid.clone(),
                    phase: evt.phase,
                    detail: evt.detail,
                },
            );
        }) as bastion_core::ssh::ConnectPhaseCallback
    });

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
        Err(e) if e.is_cancelled() => {
            return Err(serde_json::json!({
                "code": "CANCELLED",
                "message": "已取消连接",
            })
            .to_string())
        }
        Err(e) => return Err(err_to_ipc(BastionError::Desktop(format!("连接任务异常: {e}")))),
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
    let on_phase = connect_id.as_ref().map(|cid| {
        let app_handle = app.clone();
        let cid = cid.clone();
        Arc::new(move |evt: bastion_core::ssh::ConnectPhaseEvent| {
            let _ = app_handle.emit(
                "bastion://connect-phase",
                &ConnectPhasePayload {
                    connect_id: cid.clone(),
                    phase: evt.phase,
                    detail: evt.detail,
                },
            );
        }) as bastion_core::ssh::ConnectPhaseCallback
    });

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
        Err(e) if e.is_cancelled() => Err(serde_json::json!({
            "code": "CANCELLED",
            "message": "已取消连接",
        })
        .to_string()),
        Err(e) => Err(err_to_ipc(BastionError::Desktop(format!("连接任务异常: {e}")))),
    }
}

#[tauri::command]
pub async fn get_peer_status(
    check_permissions: Option<bool>,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    Ok(state.peer.status(check_permissions.unwrap_or(false)).await)
}

#[tauri::command]
pub async fn update_peer_config(
    patch: PeerHostConfigUpdate,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    state.peer.update_config(patch).await.map_err(err_to_ipc)
}

#[tauri::command]
pub async fn discover_peers(state: State<'_, AppState>) -> Result<Vec<DiscoveredPeer>, String> {
    state.peer.discover_peers().await.map_err(err_to_ipc)
}

#[tauri::command]
pub async fn respond_peer_approval(
    request_id: String,
    allow: bool,
    remember: bool,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    Ok(state.peer.respond_approval(&request_id, allow, remember).await)
}

#[tauri::command]
pub async fn revoke_trusted_peer(
    pubkey_b64: String,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    state
        .peer
        .revoke_trusted_peer(&pubkey_b64)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn disconnect_incoming_peers(state: State<'_, AppState>) -> Result<usize, String> {
    Ok(state.peer.disconnect_all_incoming().await)
}

#[tauri::command]
pub async fn request_local_stream_permissions() -> Result<LocalStreamPermissions, String> {
    tokio::task::spawn_blocking(bastion_core::peer::request_local_stream_permissions)
        .await
        .map_err(|e| err_to_ipc(BastionError::Desktop(e.to_string())))
}

#[tauri::command]
pub async fn setup_local_stream_signer() -> Result<LocalStreamPermissions, String> {
    tokio::task::spawn_blocking(bastion_core::peer::setup_local_macos_signer)
        .await
        .map_err(|e| err_to_ipc(BastionError::Desktop(e.to_string())))?
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_account_register(
    relay_addr: String,
    username: String,
    password: String,
    invite_code: String,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    state
        .peer
        .register_account(relay_addr, username, password, invite_code)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_account_login(
    relay_addr: String,
    username: String,
    password: String,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    state
        .peer
        .login_account(relay_addr, username, password)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_account_logout(state: State<'_, AppState>) -> Result<PeerRuntimeStatus, String> {
    state.peer.logout_account().await.map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_github_device_start(
    relay_addr: String,
    invite_code: String,
    state: State<'_, AppState>,
) -> Result<GithubDeviceStartResult, String> {
    state
        .peer
        .github_device_start(relay_addr, invite_code)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_github_device_poll(
    relay_addr: String,
    flow_id: String,
    state: State<'_, AppState>,
) -> Result<PeerGithubPollResponse, String> {
    state
        .peer
        .github_device_poll(relay_addr, flow_id)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn open_macos_privacy_pane(pane: String) -> Result<(), String> {
    let url = resolve_macos_privacy_url(&pane).map_err(err_to_ipc)?;
    #[cfg(target_os = "macos")]
    {
        spawn_and_reap_open(vec![url.to_string()]).await?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = url;
    }
    Ok(())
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
    let bytes = if let Some(text) = data {
        text.into_bytes()
    } else if let Some(b64) = data_b64 {
        base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .map_err(|e| err_to_ipc(BastionError::InvalidInput(format!("base64 解码失败: {e}"))))?
    } else {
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
    if session_id.starts_with("local-") {
        let c = u16::try_from(cols.clamp(20, 500)).unwrap_or(120);
        let r = u16::try_from(rows.clamp(8, 200)).unwrap_or(32);
        state
            .local_pty
            .resize(&session_id, c, r)
            .await
            .map_err(err_to_ipc)
    } else {
        state
            .ssh
            .resize(&session_id, cols.clamp(20, 500), rows.clamp(8, 200))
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
pub async fn sftp_list_dir(
    session_id: String,
    path: String,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<SftpDirListing, String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let lim = clamp_sftp_limit(limit, sftp::DEFAULT_DIR_LIMIT);
    sftp::list_dir_limited(&entry.session, &path, lim)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_search_dir(
    session_id: String,
    path: String,
    query: String,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<SftpDirListing, String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let lim = clamp_sftp_limit(limit, sftp::DEFAULT_SEARCH_LIMIT);
    sftp::search_dir(&entry.session, &path, &query, lim)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_stat_entry(
    session_id: String,
    remote_path: String,
    state: State<'_, AppState>,
) -> Result<SftpEntry, String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::stat_entry(&entry.session, &remote_path)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_read_text(
    session_id: String,
    remote_path: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::read_text_file(&entry.session, &remote_path, 2 * 1024 * 1024)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_write_text(
    session_id: String,
    remote_path: String,
    content: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    validate_sftp_write_size(content.len()).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::write_text_file(&entry.session, &remote_path, &content)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_upload(
    app: AppHandle,
    session_id: String,
    local_path: String,
    remote_path: String,
    state: State<'_, AppState>,
) -> Result<u64, String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let transfer_id = next_transfer_id("up");
    sftp::upload_file(
        &entry.session,
        &PathBuf::from(local_path),
        &remote_path,
        transfer_id,
        |progress| {
            let _ = app.emit("bastion://sftp-progress", &progress);
        },
    )
    .await
    .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_download(
    app: AppHandle,
    session_id: String,
    remote_path: String,
    local_path: String,
    state: State<'_, AppState>,
) -> Result<u64, String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let transfer_id = next_transfer_id("down");
    sftp::download_file(
        &entry.session,
        &remote_path,
        &PathBuf::from(local_path),
        transfer_id,
        |progress| {
            let _ = app.emit("bastion://sftp-progress", &progress);
        },
    )
    .await
    .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_mkdir(
    session_id: String,
    remote_path: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::mkdir(&entry.session, &remote_path)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_rename(
    session_id: String,
    old_path: String,
    new_path: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::rename(&entry.session, &old_path, &new_path)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_delete(
    session_id: String,
    remote_path: String,
    is_dir: bool,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::remove_entry(&entry.session, &remote_path, is_dir)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_chmod(
    session_id: String,
    remote_path: String,
    mode: u32,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::chmod(&entry.session, &remote_path, mode)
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

#[tauri::command]
pub async fn pick_private_key_file() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = tokio::task::spawn_blocking(|| {
            Command::new("/usr/bin/osascript")
                .args([
                    "-e",
                    r#"POSIX path of (choose file with prompt "选择 SSH 私钥" invisibles true)"#,
                ])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if p.is_empty() {
            Ok(None)
        } else {
            Ok(Some(p))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

#[tauri::command]
pub async fn import_ssh_key_file(
    source_path: String,
    name: Option<String>,
) -> Result<LocalSshKeyInfo, String> {
    tokio::task::spawn_blocking(move || {
        ssh_config::import_private_key_file(std::path::Path::new(&source_path), name.as_deref())
            .map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn import_ssh_key_content(
    name: String,
    content: String,
) -> Result<LocalSshKeyInfo, String> {
    tokio::task::spawn_blocking(move || {
        ssh_config::import_private_key_content(&name, &content).map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_managed_ssh_key(path: String) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || ssh_config::delete_managed_ssh_key(&path).map_err(err_to_ipc))
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MonoFontOption {
    pub label: String,
    pub value: String,
}

fn scan_mono_fonts() -> Vec<MonoFontOption> {
    let mut dirs_to_scan: Vec<PathBuf> = vec![
        PathBuf::from("/System/Library/Fonts"),
        PathBuf::from("/Library/Fonts"),
    ];
    if let Some(home) = dirs::home_dir() {
        dirs_to_scan.push(home.join("Library/Fonts"));
    }

    let mut filenames = Vec::new();
    for dir in dirs_to_scan {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    filenames.push(name.to_ascii_lowercase());
                }
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    if let Ok(sub_entries) = std::fs::read_dir(entry.path()) {
                        for sub in sub_entries.flatten() {
                            if let Some(sub_name) = sub.file_name().to_str() {
                                filenames.push(sub_name.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }
    }

    let has_font = |needle: &str| filenames.iter().any(|f| f.contains(needle));

    let mut out = vec![MonoFontOption {
        label: "SF Mono".into(),
        value: "ui-monospace, \"SF Mono\", Menlo, monospace".into(),
    }];

    let candidates: &[(&str, &str, &str)] = &[
        (
            "jetbrainsmononerdfontmono",
            "JetBrainsMono Nerd Font Mono",
            "\"JetBrainsMono Nerd Font Mono\", \"JetBrainsMono Nerd Font\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "jetbrainsmononerdfont",
            "JetBrainsMono Nerd Font",
            "\"JetBrainsMono Nerd Font\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "jetbrainsmono",
            "JetBrains Mono",
            "\"JetBrains Mono\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "firacodenerdfont",
            "FiraCode Nerd Font",
            "\"FiraCode Nerd Font\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "firacode",
            "Fira Code",
            "\"Fira Code\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "meslolgs",
            "MesloLGS NF",
            "\"MesloLGS NF\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "maplemono",
            "Maple Mono",
            "\"Maple Mono\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "cascadia",
            "Cascadia Code",
            "\"Cascadia Code\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "hack",
            "Hack",
            "\"Hack\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "iosevka",
            "Iosevka",
            "\"Iosevka\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "sourcecodepro",
            "Source Code Pro",
            "\"Source Code Pro\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "ibmplexmono",
            "IBM Plex Mono",
            "\"IBM Plex Mono\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
    ];

    for (needle, label, value) in candidates {
        if has_font(needle) {
            out.push(MonoFontOption {
                label: (*label).into(),
                value: (*value).into(),
            });
        }
    }

    out.push(MonoFontOption {
        label: "Menlo".into(),
        value: "Menlo, Monaco, monospace".into(),
    });
    out
}

#[tauri::command]
pub async fn list_mono_fonts() -> Result<Vec<MonoFontOption>, String> {
    if let Some(cached) = MONO_FONTS_CACHE.get() {
        return Ok(cached.clone());
    }
    tokio::task::spawn_blocking(|| MONO_FONTS_CACHE.get_or_init(scan_mono_fonts).clone())
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))
}

#[tauri::command]
pub async fn pick_local_files() -> Result<Vec<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = tokio::task::spawn_blocking(|| {
            Command::new("/usr/bin/osascript")
                .args([
                    "-e",
                    r#"set chosenFiles to choose file with prompt "选择上传文件" with multiple selections allowed"#,
                    "-e",
                    r#"set outText to """#,
                    "-e",
                    "repeat with f in chosenFiles",
                    "-e",
                    r#"set outText to outText & POSIX path of f & linefeed"#,
                    "-e",
                    "end repeat",
                    "-e",
                    "return outText",
                ])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(Vec::new());
        }
        let paths = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Ok(paths)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(Vec::new())
    }
}

#[tauri::command]
pub async fn open_external_url(url: String) -> Result<(), String> {
    let clean = validate_external_url(&url).map_err(err_to_ipc)?;
    #[cfg(target_os = "macos")]
    {
        spawn_and_reap_open(vec!["--".into(), clean.to_string()]).await?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = clean;
    }
    Ok(())
}

#[tauri::command]
pub async fn pick_local_file() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = tokio::task::spawn_blocking(|| {
            Command::new("/usr/bin/osascript")
                .args(["-e", "POSIX path of (choose file)"])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if p.is_empty() {
            Ok(None)
        } else {
            Ok(Some(p))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

#[tauri::command]
pub async fn pick_local_save_path(default_name: String) -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let sanitized: String = default_name
            .chars()
            .filter(|c| !matches!(c, '/' | '\\' | '\0' | '\n' | '\r'))
            .take(128)
            .collect();
        let safe_name = if sanitized.is_empty() {
            "download.bin".to_string()
        } else {
            sanitized
        };
        let out = tokio::task::spawn_blocking(move || {
            Command::new("/usr/bin/osascript")
                .args([
                    "-e",
                    "on run argv",
                    "-e",
                    "POSIX path of (choose file name default name (item 1 of argv))",
                    "-e",
                    "end run",
                    "--",
                    &safe_name,
                ])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if p.is_empty() {
            Ok(None)
        } else {
            Ok(Some(p))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = default_name;
        Ok(None)
    }
}

#[tauri::command]
pub async fn open_local_url(port: u16) -> Result<(), String> {
    let url = validate_local_port(port).map_err(err_to_ipc)?;
    #[cfg(target_os = "macos")]
    {
        spawn_and_reap_open(vec![url]).await?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = url;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ActiveConnectRegistry;

    #[test]
    fn open_local_url_rejects_zero_port() {
        assert!(validate_local_port(0).is_err());
        assert_eq!(
            validate_local_port(8080).unwrap(),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn open_external_url_blocks_non_http_schemes() {
        assert!(validate_external_url("file:///etc/passwd").is_err());
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("ssh://root@1.2.3.4").is_err());
        assert!(validate_external_url("https://example.com\nfoo").is_err());
        assert_eq!(
            validate_external_url("  https://example.com/a  ").unwrap(),
            "https://example.com/a"
        );
    }

    #[test]
    fn privacy_pane_whitelist_rejects_arbitrary_values() {
        assert!(resolve_macos_privacy_url("screen_recording").is_ok());
        assert!(resolve_macos_privacy_url("accessibility").is_ok());
        assert!(resolve_macos_privacy_url("full_disk").is_err());
    }

    #[test]
    fn sftp_limit_and_write_size_are_clamped() {
        assert_eq!(clamp_sftp_limit(None, 2_000), 2_000);
        assert_eq!(clamp_sftp_limit(Some(0), 2_000), 1);
        assert_eq!(clamp_sftp_limit(Some(500), 2_000), 500);
        assert_eq!(clamp_sftp_limit(Some(999_999), 2_000), MAX_SFTP_DIR_LIMIT);

        assert!(validate_sftp_write_size(0).is_ok());
        assert!(validate_sftp_write_size(MAX_SFTP_WRITE_BYTES).is_ok());
        assert!(validate_sftp_write_size(MAX_SFTP_WRITE_BYTES + 1).is_err());
    }

    #[test]
    fn transfer_ids_are_strictly_unique() {
        let a = next_transfer_id("up");
        let b = next_transfer_id("up");
        let c = next_transfer_id("down");
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert!(a.starts_with("up-"));
        assert!(c.starts_with("down-"));
    }

    #[tokio::test]
    async fn active_connects_stale_finish_does_not_remove_newer_handle() {
        let reg = ActiveConnectRegistry::default();
        let t1 =
            tokio::spawn(async { tokio::time::sleep(std::time::Duration::from_secs(60)).await });
        let tok1 = reg.register("cid-1", t1.abort_handle()).await;

        let t2 =
            tokio::spawn(async { tokio::time::sleep(std::time::Duration::from_secs(60)).await });
        let tok2 = reg.register("cid-1", t2.abort_handle()).await;
        assert_ne!(tok1, tok2);

        // Previous task must be aborted when replaced
        let t1_res = t1.await;
        assert!(t1_res.is_err() && t1_res.unwrap_err().is_cancelled());

        // Stale task calling finish(tok1) must NOT remove newer task (tok2)
        assert!(!reg.finish("cid-1", tok1).await);

        // Cancelling cid-1 must still abort newer task t2
        assert!(reg.cancel("cid-1").await);
        let t2_res = t2.await;
        assert!(t2_res.is_err() && t2_res.unwrap_err().is_cancelled());

        // Subsequent finish(tok2) returns false cleanly
        assert!(!reg.finish("cid-1", tok2).await);
    }
}
