use crate::approval_bridge::cleanup_approval_socket_on_exit;
use crate::commands::spawn_blocking_res;
use crate::tray::{expand_tilde_path, show_main_window_impl, update_tray_from_summary};
use cage_core::config::{
    load_config, update_config_atomic_with, validate_and_normalize_config, CageConfig,
};
use cage_core::guard::{
    install_cage_cli_to_path as core_install_cage_cli_to_path, resolve_cage_cli_bin,
};
use cage_core::ports::{kill_port, KillResult};
use cage_core::system::{
    autostart_status, open_dir_in_app, resolve_preferred_terminal, set_autostart,
};
use cage_core::updater::{
    check_for_updates, install_latest_update, spawn_relaunch_helper, AppUpdateInfo,
    AppUpdateInstallResult,
};
use cage_core::{collect_tray_summary, TraySummary};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use tauri::{AppHandle, Emitter};

static INSTALL_UPDATE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct UpdateInstallGuard;
impl Drop for UpdateInstallGuard {
    fn drop(&mut self) {
        INSTALL_UPDATE_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

pub(crate) const MACOS_BUNDLE_EXTENSIONS: &[&str] = &[
    "app",
    "workflow",
    "action",
    "pkg",
    "mpkg",
    "scptd",
    "prefpane",
    "saver",
    "bundle",
    "framework",
    "plugin",
    "xpc",
    "kext",
    "dext",
    "appex",
    "xcodeproj",
    "xcworkspace",
    "playground",
    "rtfd",
];

fn is_macos_bundle_or_package_dir(canon: &Path) -> bool {
    let has_bundle_ext = canon
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            MACOS_BUNDLE_EXTENSIONS
                .iter()
                .any(|b| ext.eq_ignore_ascii_case(b))
        });
    if has_bundle_ext {
        return true;
    }
    canon.join("Contents").join("Info.plist").exists()
        || canon.join("Contents").join("PkgInfo").exists()
}

pub(crate) fn resolve_safe_open_folder_target(path: &str) -> Result<(PathBuf, bool), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err("路径不能为空或包含非法控制字符".into());
    }
    if Path::new(trimmed)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err("路径禁止包含 `..` 目录跳转".into());
    }
    let pb = expand_tilde_path(trimmed);
    if !pb.exists() {
        return Err(format!("路径不存在: {path}"));
    }
    let canon = fs::canonicalize(&pb).map_err(|e| format!("无法解析路径: {e}"))?;
    let is_plain_dir = canon.is_dir() && !is_macos_bundle_or_package_dir(&canon);
    Ok((canon, is_plain_dir))
}

fn run_macos_open(args: &[&std::ffi::OsStr], action: &str) -> Result<(), String> {
    let status = Command::new("/usr/bin/open")
        .args(args)
        .status()
        .map_err(|e| format!("无法{action}: {e}"))?;
    if !status.success() {
        return Err(format!("{action}失败（退出码 {:?}）", status.code()));
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn open_main_window(app: AppHandle, action: Option<String>) -> Result<(), String> {
    show_main_window_impl(&app);
    if let Some(act) = action.filter(|v| !v.trim().is_empty()) {
        let _ = app.emit("cage://action", act);
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn open_worktree_terminal(
    worktree_path: String,
    terminal_id: Option<String>,
) -> Result<String, String> {
    spawn_blocking_res("打开工作区终端失败", move || -> Result<String, String> {
        let expanded = expand_tilde_path(worktree_path.trim());
        if !expanded.is_dir() {
            return Err(format!("目录不存在：{}", expanded.display()));
        }
        let cfg = load_config();
        let pref = terminal_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(cfg.preferred_terminal.as_str());
        let bundle = resolve_preferred_terminal(pref)
            .map(|a| a.bundle_id)
            .unwrap_or_else(|| "com.apple.Terminal".to_string());
        open_dir_in_app(&bundle, &expanded.display().to_string()).map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub(crate) async fn open_folder(path: String) -> Result<String, String> {
    spawn_blocking_res("打开文件夹失败", move || {
        let (canon, is_plain_dir) = resolve_safe_open_folder_target(&path)?;
        if is_plain_dir {
            run_macos_open(
                &[
                    std::ffi::OsStr::new("-b"),
                    std::ffi::OsStr::new("com.apple.finder"),
                    canon.as_os_str(),
                ],
                "打开路径",
            )?;
        } else {
            run_macos_open(&[std::ffi::OsStr::new("-R"), canon.as_os_str()], "打开路径")?;
        }
        Ok::<_, String>(format!("已打开 {path}"))
    })
    .await
}

#[tauri::command]
pub(crate) async fn open_local_url(port: u16) -> Result<String, String> {
    if port == 0 {
        return Err("无效端口号：0".into());
    }
    spawn_blocking_res("打开浏览器失败", move || {
        let url = format!("http://localhost:{port}");
        run_macos_open(&[std::ffi::OsStr::new(&url)], "打开浏览器")?;
        Ok::<_, String>(format!("已在默认浏览器打开 {url}"))
    })
    .await
}

pub(crate) fn validate_external_https_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("仅允许打开安全的 HTTPS 外部链接".into());
    };
    if rest.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("仅允许打开安全的 HTTPS 外部链接".into());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("仅允许打开安全的 HTTPS 外部链接".into());
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((v6, after)) = after_bracket.split_once(']') else {
            return Err("仅允许打开安全的 HTTPS 外部链接".into());
        };
        if v6.is_empty() || !v6.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
            return Err("仅允许打开安全的 HTTPS 外部链接".into());
        }
        if let Some(port) = after.strip_prefix(':') {
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
                return Err("仅允许打开安全的 HTTPS 外部链接".into());
            }
        } else if !after.is_empty() {
            return Err("仅允许打开安全的 HTTPS 外部链接".into());
        }
        v6
    } else {
        let (h, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if let Some(port) = port_opt {
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
                return Err("仅允许打开安全的 HTTPS 外部链接".into());
            }
        }
        if h.is_empty()
            || h.starts_with('.')
            || h.ends_with('.')
            || h.contains("..")
            || !h
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        {
            return Err("仅允许打开安全的 HTTPS 外部链接".into());
        }
        h
    };
    if host.is_empty() {
        return Err("仅允许打开安全的 HTTPS 外部链接".into());
    }
    Ok(trimmed.to_string())
}

#[tauri::command]
pub(crate) async fn open_external_url(url: String) -> Result<String, String> {
    let safe_url = validate_external_https_url(&url)?;
    spawn_blocking_res("打开链接失败", move || {
        run_macos_open(&[std::ffi::OsStr::new(&safe_url)], "打开链接")?;
        Ok::<_, String>("已在默认浏览器打开链接".into())
    })
    .await
}

#[tauri::command]
pub(crate) async fn release_port(
    port: u16,
    dry_run: bool,
    force: bool,
) -> Result<KillResult, String> {
    spawn_blocking_res("释放端口失败", move || kill_port(port, dry_run, force)).await
}

#[tauri::command]
pub(crate) async fn get_config() -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(load_config)
        .await
        .map_err(|e| format!("读取配置失败: {e}"))
}

#[tauri::command]
pub(crate) async fn update_config(
    app: AppHandle,
    config: CageConfig,
) -> Result<CageConfig, String> {
    let (validated, summary) = spawn_blocking_res(
        "保存配置失败",
        move || -> Result<(CageConfig, TraySummary), String> {
            let validated = update_config_atomic_with(|disk_cfg| {
                let normalized = validate_and_normalize_config(&config)?;
                *disk_cfg = normalized.clone();
                Ok((true, normalized))
            })
            .map_err(|e| e.to_string())?;
            Ok((validated, collect_tray_summary()))
        },
    )
    .await?;
    update_tray_from_summary(&app, &summary);
    Ok(validated)
}

#[tauri::command]
pub(crate) async fn get_autostart() -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(autostart_status)
        .await
        .map_err(|e| format!("读取开机自启状态失败: {e}"))
}

#[tauri::command]
pub(crate) async fn update_autostart(enabled: bool) -> Result<String, String> {
    spawn_blocking_res("更新开机自启失败", move || set_autostart(enabled, None)).await
}

#[tauri::command]
pub(crate) async fn install_cage_cli_to_path() -> Result<String, String> {
    spawn_blocking_res("安装 CLI 失败", core_install_cage_cli_to_path).await
}

#[tauri::command]
pub(crate) async fn get_cage_cli_path() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        resolve_cage_cli_bin().map(|p| p.display().to_string())
    })
    .await
    .map_err(|e| format!("定位 CLI 路径失败: {e}"))
}

#[tauri::command]
pub(crate) async fn check_app_update() -> Result<AppUpdateInfo, String> {
    spawn_blocking_res("检查更新失败", check_for_updates).await
}

#[tauri::command]
pub(crate) async fn install_app_update(
    app: AppHandle,
    dry_run: bool,
) -> Result<AppUpdateInstallResult, String> {
    if !dry_run
        && INSTALL_UPDATE_IN_FLIGHT
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
    {
        return Err("正在安装更新，请勿重复操作".into());
    }
    let _guard = (!dry_run).then_some(UpdateInstallGuard);
    let res = spawn_blocking_res("安装更新失败", move || install_latest_update(dry_run)).await?;

    if res.should_relaunch && !dry_run {
        let relaunch_target = res.target_path.clone();
        let handle = app.clone();
        thread::spawn(move || {
            let _held_guard = _guard;
            thread::sleep(Duration::from_millis(600));
            cleanup_approval_socket_on_exit();
            spawn_relaunch_helper(&relaunch_target);
            handle.exit(0);
        });
    }

    Ok(res)
}

#[tauri::command]
pub(crate) async fn pick_directory_dialog() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        spawn_blocking_res("打开目录选择器失败", || -> Result<Option<String>, String> {
            let out = Command::new("/usr/bin/osascript")
                .args([
                    "-e",
                    "POSIX path of (choose folder with prompt \"选择本地 Git 仓库目录\")",
                ])
                .output()
                .map_err(|e| format!("无法调用系统目录选择器: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("cancel") {
                    return Ok(None);
                }
                return Err(stderr.trim().to_string());
            }
            let picked = String::from_utf8_lossy(&out.stdout)
                .trim()
                .trim_end_matches('/')
                .to_string();
            if picked.is_empty() {
                Ok(None)
            } else {
                Ok(Some(picked))
            }
        })
        .await
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}
