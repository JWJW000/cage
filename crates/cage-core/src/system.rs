use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{Disks, System};

type TtlCache<T> = OnceLock<Mutex<Option<(Instant, T)>>>;

static PERSISTENT_SYS: OnceLock<Mutex<(System, bool)>> = OnceLock::new();
static APPS_CACHE: TtlCache<Vec<InstalledApp>> = OnceLock::new();
static AUTOSTART_CACHE: TtlCache<bool> = OnceLock::new();

pub fn invalidate_apps_cache() {
    if let Ok(mut g) = APPS_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        *g = None;
    }
}

pub fn invalidate_autostart_cache() {
    if let Ok(mut g) = AUTOSTART_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        *g = None;
    }
}

pub fn detect_installed_apps_cached() -> Vec<InstalledApp> {
    if let Ok(g) = APPS_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        if let Some((ts, ref apps)) = *g {
            if ts.elapsed() < Duration::from_secs(60) {
                return apps.clone();
            }
        }
    }
    let apps = detect_installed_apps();
    if let Ok(mut g) = APPS_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        *g = Some((Instant::now(), apps.clone()));
    }
    apps
}

pub fn autostart_status_cached() -> bool {
    if let Ok(g) = AUTOSTART_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        if let Some((ts, val)) = *g {
            if ts.elapsed() < Duration::from_secs(60) {
                return val;
            }
        }
    }
    let val = autostart_status();
    if let Ok(mut g) = AUTOSTART_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        *g = Some((Instant::now(), val));
    }
    val
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub memory_percent: f32,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_free_bytes: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub kind: String, // "ide" | "terminal"
    pub bundle_id: String,
    pub app_path: String,
}

/// Sample live CPU%, memory pressure, and root disk space.
/// Reuses a persistent `sysinfo::System` so warm calls return immediately (0ms sleep) with accurate CPU delta.
pub fn sample_system_metrics() -> SystemMetrics {
    let lock = PERSISTENT_SYS.get_or_init(|| Mutex::new((System::new(), false)));
    let (cpu_percent, memory_total_bytes, memory_used_bytes) = if let Ok(mut guard) = lock.lock() {
        let (ref mut sys, ref mut warmed) = *guard;
        sys.refresh_memory();
        sys.refresh_cpu_usage();
        if !*warmed {
            thread::sleep(Duration::from_millis(60));
            sys.refresh_cpu_usage();
            *warmed = true;
        }
        (sys.global_cpu_usage(), sys.total_memory(), sys.used_memory())
    } else {
        (0.0, 0, 0)
    };
    let memory_percent = if memory_total_bytes > 0 {
        (memory_used_bytes as f64 / memory_total_bytes as f64 * 100.0) as f32
    } else {
        0.0
    };

    let disks = Disks::new_with_refreshed_list();
    let (disk_total_bytes, disk_free_bytes) = disks
        .iter()
        .find(|d| d.mount_point() == Path::new("/"))
        .or_else(|| disks.iter().next())
        .map(|d| (d.total_space(), d.available_space()))
        .unwrap_or((0, 0));
    let disk_used_bytes = disk_total_bytes.saturating_sub(disk_free_bytes);

    SystemMetrics {
        cpu_percent,
        memory_used_bytes,
        memory_total_bytes,
        memory_percent,
        disk_used_bytes,
        disk_total_bytes,
        disk_free_bytes,
        uptime_secs: System::uptime(),
    }
}

/// Detect installed developer editors and terminals on macOS using exact verified CFBundleIdentifiers.
pub fn detect_installed_apps() -> Vec<InstalledApp> {
    let candidates = [
        ("antigravity", "Antigravity", "ide", "com.google.antigravity", "Antigravity.app"),
        ("cursor", "Cursor", "ide", "com.todesktop.230313mzl4w4u92", "Cursor.app"),
        ("vscode", "VS Code", "ide", "com.microsoft.VSCode", "Visual Studio Code.app"),
        ("zed", "Zed", "ide", "dev.zed.Zed", "Zed.app"),
        ("windsurf", "Windsurf", "ide", "com.exafunction.windsurf", "Windsurf.app"),
        ("iterm2", "iTerm2", "terminal", "com.googlecode.iterm2", "iTerm.app"),
        ("warp", "Warp", "terminal", "dev.warp.Warp-Stable", "Warp.app"),
        ("ghostty", "Ghostty", "terminal", "com.mitchellh.ghostty", "Ghostty.app"),
        ("terminal", "终端", "terminal", "com.apple.Terminal", "Terminal.app"),
    ];

    let home_apps = dirs::home_dir().map(|h| h.join("Applications"));
    let mut found = Vec::new();

    for (id, name, kind, bundle_id, app_bundle) in candidates {
        let sys_path = PathBuf::from("/Applications").join(app_bundle);
        let util_path = PathBuf::from("/System/Applications/Utilities").join(app_bundle);
        let user_path = home_apps.as_ref().map(|a| a.join(app_bundle));

        let resolved = if sys_path.exists() {
            Some(sys_path)
        } else if util_path.exists() {
            Some(util_path)
        } else {
            user_path.filter(|up| up.exists())
        };

        if let Some(p) = resolved {
            found.push(InstalledApp {
                id: id.into(),
                name: name.into(),
                kind: kind.into(),
                bundle_id: bundle_id.into(),
                app_path: p.display().to_string(),
            });
        }
    }

    found
}

/// Open a directory in a verified macOS IDE or terminal (including Warp's required URL scheme).
pub fn open_dir_in_app(bundle_id: &str, dir: &str) -> Result<String> {
    let pb = PathBuf::from(dir);
    if !pb.exists() {
        return Err(CageError::NotFound(format!("目录不存在: {dir}")));
    }

    // Strict allowlist of bundle IDs
    let allowed = [
        "com.google.antigravity",
        "com.todesktop.230313mzl4w4u92",
        "com.microsoft.VSCode",
        "dev.zed.Zed",
        "com.exafunction.windsurf",
        "com.googlecode.iterm2",
        "dev.warp.Warp-Stable",
        "com.mitchellh.ghostty",
        "com.apple.Terminal",
    ];
    if !allowed.contains(&bundle_id) {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的应用标识: {bundle_id}"
        )));
    }

    if bundle_id == "dev.warp.Warp-Stable" {
        let encoded = percent_encode_path(dir);
        let uri = format!("warp://action/new_tab?path={encoded}");
        Command::new("/usr/bin/open")
            .arg(&uri)
            .spawn()
            .map_err(|e| CageError::Command(format!("打开 Warp 失败: {e}")))?;
        return Ok(format!("已在 Warp 中打开 {dir}"));
    }

    Command::new("/usr/bin/open")
        .args(["-b", bundle_id, dir])
        .spawn()
        .map_err(|e| CageError::Command(format!("打开应用失败: {e}")))?;
    Ok(format!("已打开目录 {dir}"))
}

fn percent_encode_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

const LAUNCH_AGENT_LABEL: &str = "dev.cageapp.desktop";

fn launch_agent_plist_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join("Library")
            .join("LaunchAgents")
            .join(format!("{LAUNCH_AGENT_LABEL}.plist"))
    })
}

fn current_uid() -> String {
    Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "501".into())
}

/// Check macOS LaunchAgent autostart status (also respects manual disable in System Settings).
pub fn autostart_status() -> bool {
    let plist = match launch_agent_plist_path() {
        Some(p) if p.exists() => p,
        _ => return false,
    };
    let _ = plist;
    let uid = current_uid();
    if let Ok(out) = Command::new("/bin/launchctl")
        .args(["print-disabled", &format!("gui/{uid}")])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let disabled_marker = format!("\"{LAUNCH_AGENT_LABEL}\" => disabled");
        if stdout.contains(&disabled_marker) {
            return false;
        }
    }
    true
}

/// Enable or disable macOS LaunchAgent autostart safely without launching a duplicate instance.
pub fn set_autostart(enabled: bool, exe_path: Option<&Path>) -> Result<String> {
    let plist = launch_agent_plist_path()
        .ok_or_else(|| CageError::NotFound("无法定位 LaunchAgents 目录".into()))?;
    let uid = current_uid();
    let domain_target = format!("gui/{uid}/{LAUNCH_AGENT_LABEL}");

    if !enabled {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &domain_target])
            .output();
        if plist.exists() {
            fs::remove_file(&plist)?;
        }
        invalidate_autostart_cache();
        return Ok("已关闭登录自启动".into());
    }

    let resolved_exe = exe_path
        .map(|p| p.to_path_buf())
        .or_else(|| std::env::current_exe().ok())
        .ok_or_else(|| CageError::NotFound("无法获取应用可执行路径".into()))?;

    let exe_str = resolved_exe.display().to_string();
    if exe_str.starts_with("/Volumes/") {
        return Err(CageError::SafetyBlocked(
            "请先将 Cage.app 拖入 /Applications 目录后再开启开机自启".into(),
        ));
    }

    if let Some(parent) = plist.parent() {
        fs::create_dir_all(parent)?;
    }

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_AGENT_LABEL}</string>
    <key>AssociatedBundleIdentifiers</key>
    <string>{LAUNCH_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_str}</string>
        <string>--minimized</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
</dict>
</plist>
"#
    );

    let tmp = plist.with_extension("plist.tmp");
    fs::write(&tmp, xml)?;
    fs::rename(&tmp, &plist)?;

    // Only clear any historical disabled override — DO NOT bootstrap now (avoids duplicate launch)
    let _ = Command::new("/bin/launchctl")
        .args(["enable", &domain_target])
        .output();

    invalidate_autostart_cache();
    Ok("已开启登录自启动（下次登录自动驻留菜单栏）".into())
}

/// Safe macOS desktop notification via `osascript` using `on run argv` (immune to script injection).
pub fn send_macos_notification(title: &str, subtitle: &str, body: &str) -> Result<()> {
    let script = r#"
on run argv
    set t to item 1 of argv
    set s to item 2 of argv
    set b to item 3 of argv
    display notification b with title t subtitle s sound name "Glass"
end run
"#;
    let out = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(script)
        .arg("--")
        .arg(title)
        .arg(subtitle)
        .arg(body)
        .output()
        .map_err(|e| CageError::Command(format!("系统通知发送失败: {e}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(CageError::Command(stderr.trim().to_string()));
    }
    Ok(())
}
