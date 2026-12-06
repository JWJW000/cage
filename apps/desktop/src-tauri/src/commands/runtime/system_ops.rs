use crate::approval_bridge::cleanup_approval_socket_on_exit;
use crate::commands::{spawn_blocking_invalidating_doctor, spawn_blocking_res};
use crate::tray::{expand_tilde_path, update_tray_from_summary};
use cage_core::audit::{docker_container_action, docker_prune_stopped};
use cage_core::cleaner::{clean_caches, scan_caches, CleanResult, CleanerReport};
use cage_core::config::{load_config, CageConfig};
use cage_core::guard::{
    install_cage_cli_to_path as core_install_cage_cli_to_path, resolve_cage_cli_bin,
};
use cage_core::memory::invalidate_memory_cache;
use cage_core::orphans::{
    cleanup_orphan_processes as core_cleanup_orphan_processes,
    scan_orphan_processes_cached as core_scan_orphan_processes_cached, OrphanCleanupResult,
    OrphanProcess,
};
use cage_core::ports::{kill_port, scan_ports_cached, KillResult, PortEntry};
use cage_core::system::{
    autostart_status, detect_installed_apps, open_dir_in_app, safe_kill_managed_pid,
    send_macos_notification_with_sound, set_autostart, InstalledApp,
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
use tauri::AppHandle;

static INSTALL_UPDATE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct UpdateInstallGuard;
impl Drop for UpdateInstallGuard {
    fn drop(&mut self) {
        INSTALL_UPDATE_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub(crate) async fn get_ports(show_all: bool) -> Result<Vec<PortEntry>, String> {
    spawn_blocking_res("端口扫描异常", move || {
        scan_ports_cached(!show_all, Duration::from_secs(3))
    })
    .await
}

#[tauri::command]
pub(crate) async fn release_port(
    port: u16,
    dry_run: bool,
    force: bool,
) -> Result<KillResult, String> {
    spawn_blocking_res("释放端口异常", move || kill_port(port, dry_run, force)).await
}

#[tauri::command]
pub(crate) async fn scan_dev_caches() -> Result<CleanerReport, String> {
    tauri::async_runtime::spawn_blocking(scan_caches)
        .await
        .map_err(|e| format!("扫描缓存异常: {e}"))
}

#[tauri::command]
pub(crate) async fn clean_dev_caches(
    ids: Vec<String>,
    dry_run: bool,
) -> Result<CleanResult, String> {
    spawn_blocking_res("清理缓存异常", move || clean_caches(&ids, dry_run)).await
}

#[tauri::command]
pub(crate) async fn docker_action(id: String, action: String) -> Result<String, String> {
    spawn_blocking_res("Docker 操作异常", move || docker_container_action(&id, &action)).await
}

#[tauri::command]
pub(crate) async fn docker_prune() -> Result<String, String> {
    spawn_blocking_res("Docker 清理异常", docker_prune_stopped).await
}

#[tauri::command]
pub(crate) async fn get_installed_apps() -> Result<Vec<InstalledApp>, String> {
    tauri::async_runtime::spawn_blocking(detect_installed_apps)
        .await
        .map_err(|e| format!("检测已安装应用异常: {e}"))
}

#[tauri::command]
pub(crate) async fn open_in_app(bundle_id: String, path: String) -> Result<String, String> {
    spawn_blocking_res("打开应用线程异常", move || {
        let expanded = expand_tilde_path(&path).to_string_lossy().into_owned();
        open_dir_in_app(&bundle_id, &expanded)
    })
    .await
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
pub(crate) async fn open_local_url(port: u16) -> Result<String, String> {
    if port == 0 {
        return Err("无效端口号：0".into());
    }
    spawn_blocking_res("打开浏览器线程异常", move || {
        let url = format!("http://localhost:{port}");
        run_macos_open(&[std::ffi::OsStr::new(&url)], "打开浏览器")?;
        Ok::<_, String>(format!("已在默认浏览器打开 {url}"))
    })
    .await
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
    "slidesaver",
    "bundle",
    "framework",
    "plugin",
    "xpc",
    "kext",
    "dext",
    "appex",
    "service",
    "qlgenerator",
    "mdimporter",
    "component",
    "osax",
    "menu",
    "docktileplugin",
    "monitorpanel",
    "importer",
    "colorpicker",
    "clr",
    "tdtheme",
    "vst",
    "vst3",
    "audiounit",
    "sparsebundle",
    "sparseimage",
    "xcodeproj",
    "xcworkspace",
    "playground",
    "rtfd",
    "key",
    "pages",
    "numbers",
    "band",
    "logicx",
    "fcpbundle",
    "photoslibrary",
    "aplibrary",
    "savedsearch",
    "cannedsearch",
];

pub(crate) fn is_macos_bundle_or_package_dir(canon: &Path) -> bool {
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

#[tauri::command]
pub(crate) async fn open_folder(path: String) -> Result<String, String> {
    spawn_blocking_res("打开路径线程异常", move || {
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
pub(crate) async fn open_in_terminal(path: String) -> Result<String, String> {
    spawn_blocking_res("打开终端线程异常", move || {
        let expanded = expand_tilde_path(&path).to_string_lossy().into_owned();
        open_dir_in_app("com.apple.Terminal", &expanded)
    })
    .await
}

#[tauri::command]
pub(crate) async fn kill_process_pid(pid: u32) -> Result<String, String> {
    spawn_blocking_res("终止进程线程异常", move || safe_kill_managed_pid(pid)).await
}

#[tauri::command]
pub(crate) async fn get_config() -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(|| load_config().masked_for_output())
        .await
        .map_err(|e| format!("读取配置失败: {e}"))
}

#[tauri::command]
pub(crate) async fn update_config(
    app: AppHandle,
    mut config: CageConfig,
) -> Result<CageConfig, String> {
    let (masked_validated, summary) = spawn_blocking_res(
        "保存配置失败",
        move || -> Result<(CageConfig, TraySummary), String> {
            let (prev, validated) = cage_core::config::update_config_atomic_with(|disk_cfg| {
                let prev = disk_cfg.clone();
                if !prev.llm_hub.providers.is_empty() && config.llm_hub.providers.is_empty() {
                    config.llm.enabled = false;
                    config.llm.api_key.clear();
                    config.llm.base_url.clear();
                    config.llm.model.clear();
                    config.llm_hub.default_model = None;
                    config.llm_hub.audit_model = None;
                    config.llm_hub.fallback_model = None;
                }
                config.try_restore_masked_secrets_from(&prev)?;
                let validated = cage_core::config::validate_and_normalize_config(&config)?;
                *disk_cfg = validated.clone();
                Ok((true, (prev, validated)))
            })
            .map_err(|e| e.to_string())?;
            if prev.memory_watch_roots != validated.memory_watch_roots {
                invalidate_memory_cache();
            }
            let pricing_changed = prev.disable_cache_discount != validated.disable_cache_discount
                || prev.custom_model_pricing != validated.custom_model_pricing;
            if pricing_changed {
                cage_core::sessions::invalidate_sessions_cache();
            }
            if prev.block_limit_usd != validated.block_limit_usd
                || prev.monthly_budget_usd != validated.monthly_budget_usd
                || pricing_changed
            {
                crate::commands::refresh_budget_cache_snapshot(&validated);
            }
            Ok((validated.masked_for_output(), collect_tray_summary()))
        },
    )
    .await?;
    update_tray_from_summary(&app, &summary);
    Ok(masked_validated)
}

#[tauri::command]
pub(crate) async fn get_autostart() -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(autostart_status)
        .await
        .map_err(|e| format!("读取自启状态异常: {e}"))
}

#[tauri::command]
pub(crate) async fn update_autostart(enabled: bool) -> Result<String, String> {
    spawn_blocking_res("更新开机自启线程异常", move || set_autostart(enabled, None)).await
}

#[tauri::command]
pub(crate) async fn test_notification() -> Result<String, String> {
    spawn_blocking_res("发送测试通知线程异常", || {
        let cfg = load_config();
        send_macos_notification_with_sound(
            "Cage 安全护栏测试",
            "本地桌面通知已就绪",
            "当 AI Agent 触发高危拦截或达到预算阈值时，将第一时间在此提醒。",
            cfg.notify_sound,
        )
        .map_err(|e| e.to_string())?;
        Ok::<_, String>("已发送测试系统通知".into())
    })
    .await
}

#[tauri::command]
pub(crate) async fn install_cage_cli_to_path() -> Result<String, String> {
    spawn_blocking_invalidating_doctor("安装 CLI 线程异常", true, core_install_cage_cli_to_path)
        .await
}

#[tauri::command]
pub(crate) async fn get_cage_cli_path() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        resolve_cage_cli_bin().map(|p| p.display().to_string())
    })
    .await
    .map_err(|e| format!("定位 CLI 路径异常: {e}"))
}

#[tauri::command]
pub(crate) async fn check_app_update() -> Result<AppUpdateInfo, String> {
    spawn_blocking_res("检查更新线程异常", check_for_updates).await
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
    spawn_blocking_res("打开链接线程异常", move || {
        run_macos_open(&[std::ffi::OsStr::new(&safe_url)], "打开链接")?;
        Ok::<_, String>("已在默认浏览器打开链接".into())
    })
    .await
}

#[tauri::command]
pub(crate) async fn scan_orphan_processes() -> Result<Vec<OrphanProcess>, String> {
    tauri::async_runtime::spawn_blocking(|| core_scan_orphan_processes_cached(Duration::from_secs(5)))
        .await
        .map_err(|e| format!("扫描孤儿进程异常: {e}"))
}

#[tauri::command]
pub(crate) async fn cleanup_orphan_processes(
    pids: Option<Vec<u32>>,
    dry_run: bool,
) -> Result<OrphanCleanupResult, String> {
    spawn_blocking_res("清理孤儿进程异常", move || {
        core_cleanup_orphan_processes(pids, dry_run)
    })
    .await
}
