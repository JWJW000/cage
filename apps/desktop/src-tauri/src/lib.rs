mod commands;
mod tray;

use bastion_core::local_pty::LocalPtyRegistry;
use bastion_core::ssh::{SshSessionRegistry, TerminalExitEvent, TerminalOutputChunk};
use std::sync::Arc;
use tauri::{Emitter, Manager};
use tokio::sync::mpsc;

pub struct AppState {
    pub ssh: Arc<SshSessionRegistry>,
    pub local_pty: Arc<LocalPtyRegistry>,
    pub output_tx: mpsc::UnboundedSender<TerminalOutputChunk>,
    pub exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let (output_tx, mut output_rx) = mpsc::unbounded_channel::<TerminalOutputChunk>();
    let (exit_tx, mut exit_rx) = mpsc::unbounded_channel::<TerminalExitEvent>();

    let state = AppState {
        ssh: Arc::new(SshSessionRegistry::new()),
        local_pty: Arc::new(LocalPtyRegistry::new()),
        output_tx,
        exit_tx,
    };

    tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            let handle = app.handle().clone();
            let _ = tray::setup_tray(&handle);

            let out_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Some(chunk) = output_rx.recv().await {
                    let _ = out_handle.emit("bastion://term-data", &chunk);
                }
            });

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
            commands::pick_local_file,
            commands::pick_local_save_path,
            commands::open_local_url,
            commands::reveal_in_finder,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Bastion desktop");
}
