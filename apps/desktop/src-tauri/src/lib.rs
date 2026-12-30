mod commands;
mod tray;
mod updater;

use base64::Engine as _;
use bastion_core::desktop::DesktopSessionRegistry;
use bastion_core::local_pty::LocalPtyRegistry;
use bastion_core::peer::{PeerHostEvent, PeerHostManager};
use bastion_core::ssh::{SshSessionRegistry, TerminalExitEvent, TerminalOutputChunk};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager, RunEvent};
use tokio::sync::mpsc;

const BULK_COALESCE_WINDOW: Duration = Duration::from_millis(8);
const COALESCE_MAX_BYTES: usize = 64 * 1024;
const FLOOD_WINDOW: Duration = Duration::from_millis(24);
const FLOOD_BYTE_THRESHOLD: usize = 4 * 1024;

#[derive(Default)]
pub struct ActiveConnectRegistry {
    next_token: AtomicU64,
    map: tokio::sync::Mutex<HashMap<String, (u64, tokio::task::AbortHandle)>>,
}

impl ActiveConnectRegistry {
    pub async fn register(&self, connect_id: &str, abort: tokio::task::AbortHandle) -> u64 {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed) + 1;
        let mut map = self.map.lock().await;
        if let Some((_, prev)) = map.insert(connect_id.to_string(), (token, abort)) {
            prev.abort();
        }
        token
    }

    pub async fn finish(&self, connect_id: &str, token: u64) -> bool {
        let mut map = self.map.lock().await;
        if map.get(connect_id).is_some_and(|(t, _)| *t == token) {
            map.remove(connect_id);
            true
        } else {
            false
        }
    }

    pub async fn cancel(&self, connect_id: &str) -> bool {
        let mut map = self.map.lock().await;
        if let Some((_, abort)) = map.remove(connect_id) {
            abort.abort();
            true
        } else {
            false
        }
    }

    pub async fn abort_all(&self) {
        let mut map = self.map.lock().await;
        for (_, (_, abort)) in map.drain() {
            abort.abort();
        }
    }
}

pub struct AppState {
    pub ssh: Arc<SshSessionRegistry>,
    pub local_pty: Arc<LocalPtyRegistry>,
    pub desktop: Arc<DesktopSessionRegistry>,
    pub peer: Arc<PeerHostManager>,
    pub output_tx: mpsc::UnboundedSender<TerminalOutputChunk>,
    pub exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    pub active_connects: Arc<ActiveConnectRegistry>,
}

pub(crate) async fn shutdown_all_services(state: &AppState) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        state.active_connects.abort_all().await;
        state.peer.disconnect_all_incoming().await;
        state.desktop.disconnect_all().await;
        state.local_pty.close_all().await;
        state.ssh.disconnect_all().await;
    })
    .await;
}

struct PendingSessionBuf {
    raw_bytes: Vec<u8>,
}

struct SessionTraffic {
    window_start: Instant,
    bytes_in_window: usize,
}

/// Byte-volume-aware zero-latency terminal IPC forwarder:
/// - Interactive typing, held Backspace, and Tab completion (< 4 KB / 24ms):
///   immediately drains any already-queued chunks via `try_recv()` into one atomic
///   frame and emits with 0ms timer stall (eliminates split ANSI erase/redraw flicker).
/// - High-throughput output floods (`cat`, `find`, `docker logs` >= 4 KB / 24ms):
///   engages 8ms / 64 KB batching so WebView stays silky smooth and Ctrl+C stays instant.
async fn run_coalesced_output_forwarder(
    handle: tauri::AppHandle,
    mut rx: mpsc::UnboundedReceiver<TerminalOutputChunk>,
) {
    let mut pending: HashMap<String, PendingSessionBuf> = HashMap::new();
    let mut traffic: HashMap<String, SessionTraffic> = HashMap::new();
    let mut ticker = tokio::time::interval(BULK_COALESCE_WINDOW);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let flush_session = |sid: &str, bytes: Vec<u8>, handle: &tauri::AppHandle| {
        if bytes.is_empty() {
            return;
        }
        let data_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let _ = handle.emit(
            "bastion://term-data",
            &TerminalOutputChunk {
                session_id: sid.to_string(),
                data_b64,
            },
        );
    };

    loop {
        tokio::select! {
            maybe = rx.recv() => {
                let Some(first) = maybe else {
                    for (sid, buf) in pending.drain() {
                        flush_session(&sid, buf.raw_bytes, &handle);
                    }
                    break;
                };

                // Fast-path for single interactive keystroke/echo chunk: avoid redundant base64 decode+re-encode!
                let mut raw_chunks: Vec<TerminalOutputChunk> = Vec::with_capacity(4);
                raw_chunks.push(first);
                while raw_chunks.len() < 64 {
                    match rx.try_recv() {
                        Ok(more) => raw_chunks.push(more),
                        Err(_) => break,
                    }
                }

                let now = Instant::now();
                let mut accounted_single = false;
                if raw_chunks.len() == 1 {
                    let chunk = raw_chunks.pop().unwrap();
                    let approx_bytes = (chunk.data_b64.len() * 3) / 4;
                    let stat = traffic.entry(chunk.session_id.clone()).or_insert(SessionTraffic {
                        window_start: now,
                        bytes_in_window: 0,
                    });
                    if now.duration_since(stat.window_start) >= FLOOD_WINDOW {
                        stat.window_start = now;
                        stat.bytes_in_window = 0;
                    }
                    stat.bytes_in_window = stat.bytes_in_window.saturating_add(approx_bytes);
                    let is_flood = pending.contains_key(&chunk.session_id)
                        || stat.bytes_in_window >= FLOOD_BYTE_THRESHOLD;
                    if !is_flood {
                        let _ = handle.emit("bastion://term-data", &chunk);
                        continue;
                    }
                    accounted_single = true;
                    raw_chunks.push(chunk);
                }

                // Multi-chunk or flood path: merge contiguous frames for the same session atomically
                let mut batch: Vec<(String, Vec<u8>)> = Vec::with_capacity(raw_chunks.len());
                for chunk in raw_chunks {
                    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&chunk.data_b64) else {
                        continue;
                    };
                    if let Some((last_sid, last_bytes)) = batch.last_mut() {
                        if *last_sid == chunk.session_id {
                            last_bytes.extend_from_slice(&decoded);
                            continue;
                        }
                    }
                    batch.push((chunk.session_id, decoded));
                }

                for (sid, decoded) in batch {
                    let stat = traffic.entry(sid.clone()).or_insert(SessionTraffic {
                        window_start: now,
                        bytes_in_window: 0,
                    });
                    if !accounted_single {
                        if now.duration_since(stat.window_start) >= FLOOD_WINDOW {
                            stat.window_start = now;
                            stat.bytes_in_window = 0;
                        }
                        stat.bytes_in_window = stat.bytes_in_window.saturating_add(decoded.len());
                    }

                    let is_flood = pending.contains_key(&sid)
                        || stat.bytes_in_window >= FLOOD_BYTE_THRESHOLD;

                    if !is_flood {
                        flush_session(&sid, decoded, &handle);
                        continue;
                    }

                    let entry = pending
                        .entry(sid.clone())
                        .or_insert_with(|| PendingSessionBuf {
                            raw_bytes: Vec::with_capacity(decoded.len().max(4096)),
                        });
                    entry.raw_bytes.extend_from_slice(&decoded);

                    if entry.raw_bytes.len() >= COALESCE_MAX_BYTES {
                        let bytes = std::mem::take(&mut entry.raw_bytes);
                        pending.remove(&sid);
                        flush_session(&sid, bytes, &handle);
                    }
                }

                if traffic.len() > 64 {
                    traffic.retain(|_, s| now.duration_since(s.window_start) < Duration::from_secs(60));
                }
            }
            _ = ticker.tick(), if !pending.is_empty() => {
                let drained: Vec<(String, PendingSessionBuf)> = pending.drain().collect();
                for (sid, buf) in drained {
                    flush_session(&sid, buf.raw_bytes, &handle);
                }
            }
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let (output_tx, output_rx) = mpsc::unbounded_channel::<TerminalOutputChunk>();
    let (exit_tx, mut exit_rx) = mpsc::unbounded_channel::<TerminalExitEvent>();

    let ssh_reg = Arc::new(SshSessionRegistry::new());
    let local_pty_reg = Arc::new(LocalPtyRegistry::new());
    let desktop_reg = Arc::new(DesktopSessionRegistry::new());
    let peer_mgr = Arc::new(PeerHostManager::new());
    let active_connects = Arc::new(ActiveConnectRegistry::default());

    let state = AppState {
        ssh: Arc::clone(&ssh_reg),
        local_pty: Arc::clone(&local_pty_reg),
        desktop: Arc::clone(&desktop_reg),
        peer: Arc::clone(&peer_mgr),
        output_tx,
        exit_tx,
        active_connects: Arc::clone(&active_connects),
    };

    let setup_peer = Arc::clone(&peer_mgr);
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(state)
        .manage(updater::PendingUpdateState::default())
        .on_window_event(|window, event| {
            #[cfg(target_os = "macos")]
            if window.label() == "main" {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (window, event);
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            let _ = tray::setup_app_menu(&handle);
            let _ = tray::setup_tray(&handle);

            let out_handle = handle.clone();
            tauri::async_runtime::spawn(run_coalesced_output_forwarder(out_handle, output_rx));

            let exit_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Some(evt) = exit_rx.recv().await {
                    let _ = exit_handle.emit("bastion://term-exit", &evt);
                }
            });

            let peer_handle = handle.clone();
            let peer_bg = Arc::clone(&setup_peer);
            tauri::async_runtime::spawn(async move {
                peer_bg
                    .set_event_callback(Arc::new(move |evt: PeerHostEvent| match evt {
                        PeerHostEvent::IncomingApproval(req) => {
                            tray::reveal_main_window(&peer_handle);
                            let _ = peer_handle.emit("bastion://peer-incoming-approval", &req);
                        }
                        PeerHostEvent::StatusChanged => {
                            let _ = peer_handle.emit("bastion://peer-status-changed", ());
                        }
                    }))
                    .await;
                peer_bg.start_background_services().await;
            });

            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap,
            commands::upsert_host,
            commands::delete_host,
            commands::upsert_ssh_config_host,
            commands::delete_ssh_config_host,
            commands::read_ssh_config_raw,
            commands::write_ssh_config_raw,
            commands::upsert_tunnel,
            commands::delete_tunnel,
            commands::upsert_snippet,
            commands::delete_snippet,
            commands::save_settings,
            commands::connect_ssh,
            commands::connect_desktop,
            commands::connect_peer_desktop,
            commands::desktop_send_input,
            commands::get_peer_status,
            commands::update_peer_config,
            commands::discover_peers,
            commands::respond_peer_approval,
            commands::revoke_trusted_peer,
            commands::disconnect_incoming_peers,
            commands::request_local_stream_permissions,
            commands::setup_local_stream_signer,
            commands::peer_account_register,
            commands::peer_account_login,
            commands::peer_account_logout,
            commands::peer_github_device_start,
            commands::peer_github_device_poll,
            commands::open_macos_privacy_pane,
            commands::cancel_connect,
            commands::open_local_shell,
            commands::disconnect_session,
            commands::terminal_write,
            commands::terminal_resize,
            commands::poll_server_telemetry,
            commands::sftp_list_dir,
            commands::sftp_search_dir,
            commands::sftp_stat_entry,
            commands::sftp_read_text,
            commands::sftp_write_text,
            commands::sftp_upload,
            commands::sftp_download,
            commands::sftp_transfer_batch,
            commands::sftp_mkdir,
            commands::sftp_rename,
            commands::sftp_delete,
            commands::sftp_chmod,
            commands::start_tunnel,
            commands::stop_tunnel,
            commands::list_active_tunnels,
            commands::pick_private_key_file,
            commands::import_ssh_key_file,
            commands::import_ssh_key_content,
            commands::delete_managed_ssh_key,
            commands::pick_local_file,
            commands::pick_local_files,
            commands::pick_local_folder,
            commands::pick_local_save_path,
            commands::list_mono_fonts,
            commands::open_local_url,
            commands::open_external_url,
            updater::get_app_version,
            updater::check_for_updates,
            updater::install_pending_update,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Bastion desktop");

    app.run(move |app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => {
            tray::reveal_main_window(app_handle);
        }
        RunEvent::Exit => {
            if let Some(state) = app_handle.try_state::<AppState>() {
                tauri::async_runtime::block_on(shutdown_all_services(&state));
            }
        }
        _ => {}
    });
}
