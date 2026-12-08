mod commands;
mod tray;

use base64::Engine as _;
use bastion_core::local_pty::LocalPtyRegistry;
use bastion_core::ssh::{SshSessionRegistry, TerminalExitEvent, TerminalOutputChunk};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager, RunEvent};
use tokio::sync::mpsc;

const COALESCE_WINDOW: Duration = Duration::from_millis(12);
const COALESCE_MAX_BYTES: usize = 64 * 1024;
const BURST_THRESHOLD: Duration = Duration::from_millis(16);

pub struct AppState {
    pub ssh: Arc<SshSessionRegistry>,
    pub local_pty: Arc<LocalPtyRegistry>,
    pub output_tx: mpsc::UnboundedSender<TerminalOutputChunk>,
    pub exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
}

struct PendingSessionBuf {
    raw_bytes: Vec<u8>,
}

/// Adaptive terminal IPC forwarder:
/// - Interactive typing (idle session): 0ms added latency, emitted immediately.
/// - Heavy output bursts (`cat`, `find`, `docker logs`): coalesces chunks per session into
///   at most one emit per 12ms or 64KB, cutting WebView IPC overhead by 10x-100x.
async fn run_coalesced_output_forwarder(
    handle: tauri::AppHandle,
    mut rx: mpsc::UnboundedReceiver<TerminalOutputChunk>,
) {
    let mut pending: HashMap<String, PendingSessionBuf> = HashMap::new();
    let mut last_emit: HashMap<String, Instant> = HashMap::new();
    let mut ticker = tokio::time::interval(COALESCE_WINDOW);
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
                let Some(chunk) = maybe else {
                    for (sid, buf) in pending.drain() {
                        flush_session(&sid, buf.raw_bytes, &handle);
                    }
                    break;
                };
                let now = Instant::now();
                let is_burst = pending.contains_key(&chunk.session_id)
                    || last_emit
                        .get(&chunk.session_id)
                        .is_some_and(|t| now.duration_since(*t) < BURST_THRESHOLD);

                if !is_burst {
                    last_emit.insert(chunk.session_id.clone(), now);
                    let _ = handle.emit("bastion://term-data", &chunk);
                    continue;
                }

                let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&chunk.data_b64) else {
                    continue;
                };
                let entry = pending
                    .entry(chunk.session_id.clone())
                    .or_insert_with(|| PendingSessionBuf {
                        raw_bytes: Vec::with_capacity(decoded.len().max(4096)),
                    });
                entry.raw_bytes.extend_from_slice(&decoded);

                if entry.raw_bytes.len() >= COALESCE_MAX_BYTES {
                    let bytes = std::mem::take(&mut entry.raw_bytes);
                    pending.remove(&chunk.session_id);
                    last_emit.insert(chunk.session_id.clone(), now);
                    flush_session(&chunk.session_id, bytes, &handle);
                }
            }
            _ = ticker.tick(), if !pending.is_empty() => {
                let now = Instant::now();
                let drained: Vec<(String, PendingSessionBuf)> = pending.drain().collect();
                for (sid, buf) in drained {
                    last_emit.insert(sid.clone(), now);
                    flush_session(&sid, buf.raw_bytes, &handle);
                }
                if last_emit.len() > 64 {
                    last_emit.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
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

    let state = AppState {
        ssh: Arc::clone(&ssh_reg),
        local_pty: Arc::clone(&local_pty_reg),
        output_tx,
        exit_tx,
    };

    let app = tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            let handle = app.handle().clone();
            let _ = tray::setup_tray(&handle);

            let out_handle = handle.clone();
            tauri::async_runtime::spawn(run_coalesced_output_forwarder(out_handle, output_rx));

            let exit_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Some(evt) = exit_rx.recv().await {
                    let _ = exit_handle.emit("bastion://term-exit", &evt);
                }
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
            commands::save_host_password,
            commands::delete_host_password,
            commands::upsert_tunnel,
            commands::delete_tunnel,
            commands::upsert_snippet,
            commands::delete_snippet,
            commands::save_settings,
            commands::connect_ssh,
            commands::open_local_shell,
            commands::disconnect_session,
            commands::terminal_write,
            commands::terminal_resize,
            commands::list_active_sessions,
            commands::poll_server_telemetry,
            commands::sftp_list_dir,
            commands::sftp_read_text,
            commands::sftp_write_text,
            commands::sftp_upload,
            commands::sftp_download,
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
            commands::pick_local_save_path,
            commands::open_local_url,
            commands::reveal_in_finder,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Bastion desktop");

    app.run(move |_app_handle, event| {
        if matches!(event, RunEvent::Exit) {
            let ssh = Arc::clone(&ssh_reg);
            let pty = Arc::clone(&local_pty_reg);
            tauri::async_runtime::block_on(async move {
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    pty.close_all().await;
                    ssh.disconnect_all().await;
                })
                .await;
            });
        }
    });
}
