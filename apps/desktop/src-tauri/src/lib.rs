mod license;

use cage_core::audit::{
    docker_container_action, docker_prune_stopped, fix_file_permissions, fix_gitignore_env,
    run_audit_multi, AuditReport,
};
use cage_core::cost::{analyze_costs, CostReport};
use cage_core::guard::{
    claude_hook_status, evaluate_command, install_claude_hook, read_guard_events,
    uninstall_claude_hook, GuardEvent, GuardVerdict, HookInstallResult, HookStatus,
};
use cage_core::mcp::{
    list_mcp_servers, sync_mcp_servers, toggle_mcp_server, ManagedMcpServer, McpActionResult,
    McpSyncResult,
};
use cage_core::ports::{kill_port, scan_ports, KillResult, PortEntry};
use cage_core::{collect_status, StatusSnapshot};
use license::LicenseState;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};

const TRAY_ID: &str = "cage-tray";

fn format_tray_title(today_usd: f64, dev_ports: usize, has_high_risk: bool) -> String {
    let cost = if today_usd >= 0.01 {
        format!("${today_usd:.2}")
    } else if today_usd > 0.0 {
        format!("${today_usd:.3}")
    } else {
        "$0".to_string()
    };
    let alert = if has_high_risk { " !" } else { "" };
    format!(" {cost} · {dev_ports}p{alert}")
}

fn update_tray_from_snapshot(app: &AppHandle, snap: &StatusSnapshot) {
    let has_high = snap.audit.findings.iter().any(|f| {
        matches!(
            f.severity,
            cage_core::audit::Severity::Critical | cage_core::audit::Severity::High
        )
    });
    let title = format_tray_title(snap.today_cost_usd, snap.dev_port_count, has_high);
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_title(Some(title));
    }
}

#[tauri::command]
fn get_status(app: AppHandle) -> StatusSnapshot {
    let cwd = std::env::current_dir().ok();
    let snap = collect_status(cwd.as_deref());
    update_tray_from_snapshot(&app, &snap);
    snap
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
    let mut dirs_to_check: Vec<PathBuf> = Vec::new();
    if let Ok(ports) = scan_ports(true) {
        for p in ports {
            if let Some(c) = p.cwd {
                let pb = PathBuf::from(c);
                if pb.exists() {
                    dirs_to_check.push(pb);
                }
            }
        }
    }
    run_audit_multi(&dirs_to_check)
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
fn sync_mcp(from_id: String, to_id: String, dry_run: bool) -> Result<McpSyncResult, String> {
    sync_mcp_servers(&from_id, &to_id, dry_run).map_err(|e| e.to_string())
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
fn uninstall_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    uninstall_claude_hook(dry_run).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_guard_events(limit: usize) -> Vec<GuardEvent> {
    read_guard_events(limit.clamp(1, 100))
}

#[tauri::command]
fn fix_audit_permissions(target: String) -> Result<String, String> {
    fix_file_permissions(&target).map_err(|e| e.to_string())
}

#[tauri::command]
fn fix_audit_gitignore(repo_dir: String) -> Result<String, String> {
    fix_gitignore_env(&repo_dir).map_err(|e| e.to_string())
}

#[tauri::command]
fn docker_action(id: String, action: String) -> Result<String, String> {
    docker_container_action(&id, &action).map_err(|e| e.to_string())
}

#[tauri::command]
fn docker_prune() -> Result<String, String> {
    docker_prune_stopped().map_err(|e| e.to_string())
}

#[tauri::command]
fn open_local_url(port: u16) -> Result<String, String> {
    let url = format!("http://localhost:{port}");
    Command::new("open")
        .arg(&url)
        .spawn()
        .map_err(|e| format!("无法打开浏览器: {e}"))?;
    Ok(format!("已在默认浏览器打开 {url}"))
}

#[tauri::command]
fn open_folder(path: String) -> Result<String, String> {
    let pb = PathBuf::from(&path);
    if !pb.exists() {
        return Err(format!("目录不存在: {path}"));
    }
    Command::new("open")
        .arg(&pb)
        .spawn()
        .map_err(|e| format!("无法打开访达目录: {e}"))?;
    Ok(format!("已在访达中打开 {path}"))
}

#[tauri::command]
fn open_in_terminal(path: String) -> Result<String, String> {
    let pb = PathBuf::from(&path);
    if !pb.exists() {
        return Err(format!("目录不存在: {path}"));
    }
    Command::new("open")
        .args(["-a", "Terminal", &path])
        .spawn()
        .map_err(|e| format!("无法打开终端: {e}"))?;
    Ok(format!("已在终端中打开 {path}"))
}

#[tauri::command]
fn kill_process_pid(pid: u32) -> Result<String, String> {
    if pid <= 1 {
        return Err("拒绝终止系统核心进程".into());
    }
    let st = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .map_err(|e| format!("终止进程失败: {e}"))?;
    if !st.success() {
        return Err(format!("向 PID {pid} 发送 SIGTERM 失败"));
    }
    Ok(format!("已向 PID {pid} 发送 SIGTERM"))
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

fn toggle_main_window(app: &AppHandle) {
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
            let show_item = MenuItem::with_id(app, "show", "打开 Cage 面板", true, None::<&str>)?;
            let refresh_item = MenuItem::with_id(app, "refresh", "立即刷新菜单栏状态", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 Cage", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &refresh_item, &sep, &quit_item])?;

            let tray_bytes = include_bytes!("../icons/tray-icon.png");
            let tray_img = Image::from_bytes(tray_bytes)?;

            let mut builder = TrayIconBuilder::with_id(TRAY_ID)
                .icon(tray_img)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Cage — 本地开发运行时守护者")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "refresh" => {
                        let handle = app.clone();
                        thread::spawn(move || {
                            let snap = collect_status(None);
                            update_tray_from_snapshot(&handle, &snap);
                        });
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

            // Background lightweight 45s ticker to keep the menubar HUD live even when window is hidden
            let bg_handle = app.handle().clone();
            thread::spawn(move || loop {
                let snap = collect_status(None);
                update_tray_from_snapshot(&bg_handle, &snap);
                thread::sleep(Duration::from_secs(45));
            });

            Ok(())
        })
        .on_window_event(|window, event| {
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
            sync_mcp,
            check_guard_command,
            get_guard_status,
            install_guard,
            uninstall_guard,
            get_guard_events,
            fix_audit_permissions,
            fix_audit_gitignore,
            docker_action,
            docker_prune,
            open_local_url,
            open_folder,
            open_in_terminal,
            kill_process_pid,
            get_license,
            activate_license_key,
            clear_license_key
        ])
        .run(tauri::generate_context!())
        .expect("error while running Cage desktop application");
}
