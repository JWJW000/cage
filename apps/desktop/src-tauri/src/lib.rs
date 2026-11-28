mod license;

use cage_core::audit::{run_audit, AuditReport};
use cage_core::cost::{analyze_costs, CostReport};
use cage_core::guard::{
    claude_hook_status, evaluate_command, install_claude_hook, GuardVerdict, HookInstallResult,
    HookStatus,
};
use cage_core::mcp::{list_mcp_servers, toggle_mcp_server, ManagedMcpServer, McpActionResult};
use cage_core::ports::{kill_port, scan_ports, KillResult, PortEntry};
use cage_core::{collect_status, StatusSnapshot};
use license::LicenseState;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

#[tauri::command]
fn get_status() -> StatusSnapshot {
    let cwd = std::env::current_dir().ok();
    collect_status(cwd.as_deref())
}

#[tauri::command]
fn get_ports(show_all: bool) -> Result<Vec<PortEntry>, String> {
    scan_ports(!show_all).map_err(|e| e.to_string())
}

#[tauri::command]
fn release_port(port: u16, dry_run: bool, force: bool) -> Result<KillResult, String> {
    kill_port(port, dry_run, force).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_cost(days: Option<u32>) -> CostReport {
    analyze_costs(days)
}

#[tauri::command]
fn get_audit() -> AuditReport {
    let cwd = std::env::current_dir().ok();
    run_audit(cwd.as_deref())
}

#[tauri::command]
fn get_mcp_servers() -> Vec<ManagedMcpServer> {
    list_mcp_servers()
}

#[tauri::command]
fn set_mcp_enabled(
    source_id: String,
    name: String,
    enabled: bool,
    dry_run: bool,
) -> Result<McpActionResult, String> {
    toggle_mcp_server(&source_id, &name, enabled, dry_run).map_err(|e| e.to_string())
}

#[tauri::command]
fn check_guard_command(command: String) -> GuardVerdict {
    evaluate_command(&command)
}

#[tauri::command]
fn get_guard_status() -> HookStatus {
    claude_hook_status()
}

#[tauri::command]
fn install_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    install_claude_hook(dry_run, None).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_license() -> LicenseState {
    license::load_license()
}

#[tauri::command]
fn activate_license_key(key: String) -> Result<LicenseState, String> {
    license::activate_license(&key)
}

#[tauri::command]
fn clear_license_key() -> Result<LicenseState, String> {
    license::deactivate_license()
}

fn toggle_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        if win.is_visible().unwrap_or(false) {
            let _ = win.hide();
        } else {
            let _ = win.show();
            let _ = win.set_focus();
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "Open Cage Dashboard", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Cage", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            let tray_bytes = include_bytes!("../icons/tray-icon.png");
            let tray_img = Image::from_bytes(tray_bytes)?;

            let mut builder = TrayIconBuilder::new()
                .icon(tray_img)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Cage — Runtime Guardian")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_main_window(tray.app_handle());
                    }
                });

            #[cfg(target_os = "macos")]
            {
                builder = builder.icon_as_template(true);
            }

            let _tray = builder.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Keep Cage alive in the menubar when user closes the window
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_ports,
            release_port,
            get_cost,
            get_audit,
            get_mcp_servers,
            set_mcp_enabled,
            check_guard_command,
            get_guard_status,
            install_guard,
            get_license,
            activate_license_key,
            clear_license_key
        ])
        .run(tauri::generate_context!())
        .expect("error while running Cage desktop application");
}
