use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;
use sysinfo::{
    Disks, Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, Signal, System, UpdateKind,
};

static PERSISTENT_SYS: OnceLock<Mutex<(System, bool)>> = OnceLock::new();
static APPS_CACHE: crate::cache::SingleFlightTtlCache<Vec<InstalledApp>> =
    crate::cache::SingleFlightTtlCache::new();
static AUTOSTART_CACHE: crate::cache::SingleFlightTtlCache<bool> =
    crate::cache::SingleFlightTtlCache::new();

pub fn invalidate_apps_cache() {
    APPS_CACHE.invalidate();
}

pub fn invalidate_autostart_cache() {
    AUTOSTART_CACHE.invalidate();
}

fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

pub(crate) fn verify_no_symlink_ancestors(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp);
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        let is_os_root_symlink =
            cur == Path::new("/tmp") || cur == Path::new("/var") || cur == Path::new("/etc");
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝经符号链接父目录写入：{}",
                        cur.display()
                    )));
                }
                if !meta.is_dir() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(format!(
                        "父路径不是目录：{}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(CageError::Io(e)),
        }
    }
    Ok(())
}

pub fn ensure_non_symlink_dir(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp);
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        let is_os_root_symlink =
            cur == Path::new("/tmp") || cur == Path::new("/var") || cur == Path::new("/etc");
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝经符号链接父目录写入：{}",
                        cur.display()
                    )));
                }
                if !meta.is_dir() && !is_os_root_symlink {
                    return Err(CageError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("父路径不是目录：{}", cur.display()),
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(CageError::SafetyBlocked(format!(
                            "拒绝经符号链接父目录写入：{}",
                            cur.display()
                        )));
                    }
                }
                Err(ce) => return Err(CageError::Io(ce)),
            },
            Err(e) => return Err(CageError::Io(e)),
        }
    }
    Ok(())
}

pub fn ensure_non_symlink_parent_dirs(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    ensure_non_symlink_dir(parent)
}

pub fn resolve_markdown_or_html_export_format(
    format: &str,
) -> (&'static str, &'static str, &'static [&'static str]) {
    let trimmed = format.trim();
    if trimmed.eq_ignore_ascii_case("html") || trimmed.eq_ignore_ascii_case("htm") {
        ("html", "html", &["html", "htm"])
    } else {
        ("markdown", "md", &["md", "markdown"])
    }
}

pub(crate) fn scrub_inherited_cage_env(cmd: &mut Command) {
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("CAGE_") {
            cmd.env_remove(k);
        }
    }
}

pub(crate) fn sanitize_xml_tag_delimiters(text: &str, tag: &str) -> String {
    let tag_lower = tag.to_ascii_lowercase();
    if tag_lower.is_empty() {
        return text.to_string();
    }
    let lower = text.to_ascii_lowercase();
    if !lower.contains(&tag_lower) {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let lower_bytes = lower.as_bytes();
    let needle = tag_lower.as_bytes();
    let mut out = String::with_capacity(text.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
            }
            if lower_bytes[j..].starts_with(needle) {
                out.push_str("&lt;");
                i += 1;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn safe_git_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .args([
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.quotePath=false",
        ]);
    cmd
}

pub(crate) fn resolve_git_toplevel_checked(dir: &Path) -> Result<Option<PathBuf>> {
    let canon_dir = match fs::canonicalize(dir) {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    let mut found_dot_git = false;
    let mut cur = Some(canon_dir.as_path());
    while let Some(d) = cur {
        let dot_git = d.join(".git");
        if dot_git.symlink_metadata().is_ok() {
            if fs::metadata(&dot_git).is_err() {
                return Ok(None);
            }
            found_dot_git = true;
            break;
        }
        cur = d.parent();
    }
    if !found_dot_git {
        return Ok(None);
    }
    let Ok(out) = safe_git_cmd(&canon_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
    else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return Ok(None);
    }
    let canon_top = fs::canonicalize(&raw).map_err(|_| {
        CageError::SafetyBlocked(format!(
            "拒绝执行：Git 仓库顶层目录指向不可访问路径 `{raw}`"
        ))
    })?;
    if canon_dir == canon_top || canon_dir.starts_with(&canon_top) {
        Ok(Some(canon_top))
    } else {
        Err(CageError::SafetyBlocked(format!(
            "拒绝执行：Git 仓库 core.worktree 指向目标目录之外 ({})",
            canon_top.display()
        )))
    }
}

pub(crate) fn resolve_git_toplevel(dir: &Path) -> Option<PathBuf> {
    resolve_git_toplevel_checked(dir).ok().flatten()
}

/// Discover all active `filter.*.{clean,smudge,process,required}` keys across all Git config scopes
/// (including `[include]` / `[includeIf]` and worktree config) using locale-independent NUL-delimited
/// `--list -z` so worktree-touching Git commands can disable them via `-c <key>=` (or `=false` for
/// `.required`). Fails closed on non-UTF-8 bytes, `=`, or control chars in filter keys.
pub(crate) fn collect_git_filter_disable_args(root: &Path) -> Result<Vec<String>> {
    let out = safe_git_cmd(root)
        .args(["config", "--includes", "--list", "-z"])
        .output()?;
    if !out.status.success() {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：无法读取 Git filter 配置（{}）",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut args = Vec::new();
    for record in out.stdout.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let key_bytes = match record.iter().position(|&b| b == b'\n') {
            Some(pos) => &record[..pos],
            None => record,
        };
        let Some(rest) = key_bytes.strip_prefix(b"filter.") else {
            continue;
        };
        let is_filter_key = rest.ends_with(b".clean")
            || rest.ends_with(b".smudge")
            || rest.ends_with(b".process")
            || rest.ends_with(b".required");
        if !is_filter_key {
            continue;
        }
        let k = std::str::from_utf8(key_bytes).map_err(|_| {
            CageError::SafetyBlocked(
                "安全拦截：Git filter 键名包含非 UTF-8 字节，无法通过命令行安全禁用".into(),
            )
        })?;
        if k.contains('=') || k.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked(format!(
                "安全拦截：Git filter 键名含非法字符无法通过命令行安全禁用：{k}"
            )));
        }
        if seen.insert(k.to_string()) {
            if k.ends_with(".required") {
                args.push(format!("{k}=false"));
            } else {
                args.push(format!("{k}="));
            }
        }
    }
    Ok(args)
}

pub(crate) fn safe_git_worktree_cmd(root: &Path) -> Result<Command> {
    let disabled = collect_git_filter_disable_args(root)?;
    let mut cmd = safe_git_cmd(root);
    for kv in &disabled {
        cmd.args(["-c", kv]);
    }
    Ok(cmd)
}

pub(crate) fn run_cmd_stdout_capped(
    cmd: &mut Command,
    max_bytes: usize,
    err_prefix: &str,
) -> Result<(Vec<u8>, bool)> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stderr_handle = child.stderr.take().map(|err| {
        thread::spawn(move || {
            let mut s = Vec::new();
            let _ = err.take(8192).read_to_end(&mut s);
            s
        })
    });
    let mut buf = Vec::new();
    if let Some(pipe) = child.stdout.take() {
        let _ = pipe
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf);
    }
    if buf.len() > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(h) = stderr_handle.take() {
            let _ = h.join();
        }
        buf.truncate(max_bytes);
        return Ok((buf, true));
    }
    let status = child.wait()?;
    let err_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if !status.success() {
        return Err(CageError::Command(format!(
            "{err_prefix}{}",
            String::from_utf8_lossy(&err_bytes).trim()
        )));
    }
    Ok((buf, false))
}

pub(crate) fn read_private_json_strict<T>(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<T>
where
    T: serde::de::DeserializeOwned + Default,
{
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝读取符号链接或非常规{label}：{}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(CageError::Io(e)),
    }
    let raw = read_file_capped_nofollow(path, max_bytes)
        .ok_or_else(|| CageError::Command(format!("无法读取{label}或超出上限：{}", path.display())))?;
    serde_json::from_str::<T>(&raw)
        .map_err(|e| CageError::Command(format!("{label} JSON 损坏，已中止写入以防覆盖：{e}")))
}

pub fn detect_installed_apps_cached() -> Vec<InstalledApp> {
    (*APPS_CACHE.get_or_load(Duration::from_secs(60), false, detect_installed_apps)).clone()
}

pub fn autostart_status_cached() -> bool {
    *AUTOSTART_CACHE.get_or_load(Duration::from_secs(60), false, autostart_status)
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

    let (disk_total_bytes, disk_free_bytes) = sample_root_disk_space();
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

fn sample_root_disk_space() -> (u64, u64) {
    #[cfg(unix)]
    {
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // Direct statvfs("/") avoids enumerating every APFS volume via DiskArbitration (~0.03ms vs ~55ms).
        let rc = unsafe { libc::statvfs(c"/".as_ptr(), &mut st) };
        if rc == 0 {
            let block_size = if st.f_frsize > 0 {
                st.f_frsize as u64
            } else {
                st.f_bsize as u64
            };
            let total = (st.f_blocks as u64).saturating_mul(block_size);
            let avail = (st.f_bavail as u64).saturating_mul(block_size);
            if total > 0 {
                return (total, avail);
            }
        }
    }
    let disks = Disks::new_with_refreshed_list();
    disks
        .iter()
        .find(|d| d.mount_point() == Path::new("/"))
        .or_else(|| disks.iter().next())
        .map(|d| (d.total_space(), d.available_space()))
        .unwrap_or((0, 0))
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
        ("wezterm", "WezTerm", "terminal", "com.github.wez.wezterm", "WezTerm.app"),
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
    let canon = fs::canonicalize(&pb)?;
    if !canon.is_dir() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝将非目录路径传递给终端或编辑器: {}",
            canon.display()
        )));
    }
    let canon_str = canon.to_string_lossy().into_owned();

    let allowed = [
        "com.google.antigravity",
        "com.todesktop.230313mzl4w4u92",
        "com.microsoft.VSCode",
        "dev.zed.Zed",
        "com.exafunction.windsurf",
        "com.googlecode.iterm2",
        "dev.warp.Warp-Stable",
        "com.mitchellh.ghostty",
        "com.github.wez.wezterm",
        "com.apple.Terminal",
    ];
    if !allowed.contains(&bundle_id) {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的应用标识: {bundle_id}"
        )));
    }

    if bundle_id == "dev.warp.Warp-Stable" {
        let encoded = percent_encode_path(&canon_str);
        let uri = format!("warp://action/new_tab?path={encoded}");
        let status = Command::new("/usr/bin/open")
            .arg(&uri)
            .status()
            .map_err(|e| CageError::Command(format!("打开 Warp 失败: {e}")))?;
        if !status.success() {
            return Err(CageError::Command(format!(
                "打开 Warp 失败 (exit {:?})",
                status.code()
            )));
        }
        return Ok(format!("已在 Warp 中打开 {canon_str}"));
    }

    let status = Command::new("/usr/bin/open")
        .args(["-b", bundle_id, &canon_str])
        .status()
        .map_err(|e| CageError::Command(format!("打开应用失败: {e}")))?;
    if !status.success() {
        return Err(CageError::Command(format!(
            "打开应用失败 (exit {:?})",
            status.code()
        )));
    }
    Ok(format!("已打开目录 {canon_str}"))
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
        verify_no_symlink_ancestors(&plist)?;
        if let Ok(meta) = fs::symlink_metadata(&plist) {
            if meta.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(
                    "拒绝删除符号链接形式的启动项配置文件".into(),
                ));
            }
            if meta.is_file() {
                fs::remove_file(&plist)?;
            }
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

    ensure_non_symlink_parent_dirs(&plist)?;
    if fs::symlink_metadata(&plist).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(CageError::SafetyBlocked(
            "拒绝覆写符号链接形式的启动项配置文件".into(),
        ));
    }

    let escaped_exe = escape_xml_text(&exe_str);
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
        <string>{escaped_exe}</string>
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

    let stamp = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp = plist.with_file_name(format!(
        ".{LAUNCH_AGENT_LABEL}.{}.{stamp}.plist.tmp",
        std::process::id()
    ));
    {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o644);
        let mut f = opts.open(&tmp)?;
        if let Err(e) = f.write_all(xml.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(CageError::Io(e));
        }
    }
    if let Err(e) = fs::rename(&tmp, &plist) {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(e));
    }

    // Only clear any historical disabled override — DO NOT bootstrap now (avoids duplicate launch)
    let _ = Command::new("/bin/launchctl")
        .args(["enable", &domain_target])
        .output();

    invalidate_autostart_cache();
    Ok("已开启登录自启动".into())
}

/// Safe macOS desktop notification via `osascript` using `on run argv` (immune to script injection).
pub fn send_macos_notification(title: &str, subtitle: &str, body: &str) -> Result<()> {
    send_macos_notification_with_sound(title, subtitle, body, true)
}

pub fn send_macos_notification_with_sound(
    title: &str,
    subtitle: &str,
    body: &str,
    play_sound: bool,
) -> Result<()> {
    let script = if play_sound {
        r#"
on run argv
    set t to item 1 of argv
    set s to item 2 of argv
    set b to item 3 of argv
    display notification b with title t subtitle s sound name "Glass"
end run
"#
    } else {
        r#"
on run argv
    set t to item 1 of argv
    set s to item 2 of argv
    set b to item 3 of argv
    display notification b with title t subtitle s
end run
"#
    };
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

fn is_forbidden_export_target(canon_path: &Path) -> bool {
    let mut norm = canon_path.to_string_lossy().to_ascii_lowercase();
    if !norm.ends_with('/') {
        norm.push('/');
    }

    for sys_root in [
        "/system/",
        "/library/",
        "/applications/",
        "/etc/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/private/etc/",
        "/volumes/",
    ] {
        if norm.starts_with(sys_root) {
            return true;
        }
    }

    for seg in [
        "/.ssh/",
        "/.aws/",
        "/.gnupg/",
        "/.kube/",
        "/.docker/",
        "/.config/",
        "/.claude/",
        "/.codex/",
        "/.cursor/",
        "/.gemini/",
        "/.vscode/",
        "/.local/",
        "/library/",
        "/.git/",
    ] {
        if norm.contains(seg) {
            return true;
        }
    }

    if let Some(fname) = canon_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
    {
        if matches!(fname.as_str(), ".zshrc" | ".bashrc" | ".env") || fname.starts_with('.') {
            return true;
        }
    }

    false
}

fn is_in_allowed_export_roots(
    p: &Path,
    canon_home: Option<&Path>,
    canon_temp: &Path,
    canon_sys_tmp: Option<&Path>,
) -> bool {
    canon_home.is_some_and(|h| p.starts_with(h))
        || p.starts_with(canon_temp)
        || canon_sys_tmp.is_some_and(|t| p.starts_with(t))
}

pub fn validate_safe_export_path(path: &Path, allowed_exts: &[&str]) -> Result<PathBuf> {
    let home = dirs::home_dir();
    let temp = std::env::temp_dir();
    validate_safe_export_path_in(path, allowed_exts, home.as_deref(), &temp)
}

pub(crate) fn validate_safe_export_path_in(
    path: &Path,
    allowed_exts: &[&str],
    home: Option<&Path>,
    temp_dir: &Path,
) -> Result<PathBuf> {
    let raw_str = path.as_os_str().to_string_lossy();
    if raw_str.trim().is_empty()
        || raw_str.ends_with('/')
        || raw_str.ends_with('\\')
        || raw_str.ends_with("/.")
        || raw_str.ends_with("\\.")
        || raw_str == "."
        || raw_str.contains('\0')
        || raw_str.contains('\r')
        || raw_str.contains('\n')
    {
        return Err(CageError::SafetyBlocked(
            "导出路径包含非法控制字符、末尾斜杠或为空".into(),
        ));
    }

    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || raw_str.split(['/', '\\']).any(|seg| seg == "." || seg == "..")
    {
        return Err(CageError::SafetyBlocked(
            "导出路径禁止包含 `.` 或 `..` 目录跳转".into(),
        ));
    }

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !allowed_exts
        .iter()
        .any(|e| e.eq_ignore_ascii_case(&ext))
    {
        return Err(CageError::SafetyBlocked(format!(
            "导出路径仅支持 {} 后缀",
            allowed_exts.join(" / ")
        )));
    }

    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    if let Ok(meta) = fs::symlink_metadata(&abs_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(
                "拒绝写入符号链接、目录或非常规目标路径".into(),
            ));
        }
    }

    let canon_home = home.and_then(|h| fs::canonicalize(h).ok());
    let canon_temp = fs::canonicalize(temp_dir).unwrap_or_else(|_| temp_dir.to_path_buf());
    let canon_sys_tmp = fs::canonicalize("/tmp").ok();

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    if let Some(fname) = abs_path.file_name() {
        tail.push(fname.to_os_string());
    } else {
        return Err(CageError::SafetyBlocked("导出路径缺少文件名".into()));
    }

    let mut cur = abs_path.parent().map(|p| p.to_path_buf());
    let ancestor = loop {
        match cur {
            Some(p) if p.exists() || fs::symlink_metadata(&p).is_ok() => break p,
            Some(p) => {
                if let Some(name) = p.file_name() {
                    tail.push(name.to_os_string());
                    cur = p.parent().map(|pp| pp.to_path_buf());
                } else {
                    break p;
                }
            }
            None => {
                return Err(CageError::SafetyBlocked(
                    "无法解析导出路径的祖先目录".into(),
                ))
            }
        }
    };

    let mut prefix = PathBuf::new();
    for comp in ancestor.components() {
        prefix.push(comp);
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&prefix) {
            if meta.file_type().is_symlink() {
                let resolved = fs::canonicalize(&prefix).map_err(|_| {
                    CageError::SafetyBlocked("拒绝通过悬空符号链接导出文件".into())
                })?;
                // Allow macOS top-level /var -> /private/var (when home/temp_dir traverses /var) or /tmp -> /private/tmp ONLY
                let is_temp_prefix_symlink = (prefix == Path::new("/var")
                    && resolved == Path::new("/private/var")
                    && (canon_temp.starts_with(&resolved)
                        || canon_home.as_deref().is_some_and(|h| h.starts_with(&resolved))))
                    || (prefix == Path::new("/tmp")
                        && canon_sys_tmp.as_deref() == Some(resolved.as_path()));
                if !is_temp_prefix_symlink
                    && (!is_in_allowed_export_roots(
                        &resolved,
                        canon_home.as_deref(),
                        &canon_temp,
                        canon_sys_tmp.as_deref(),
                    ) || is_forbidden_export_target(&resolved))
                {
                    return Err(CageError::SafetyBlocked(
                        "导出路径的父级符号链接越界或指向受限目录".into(),
                    ));
                }
            }
        }
    }

    let mut canon_path = fs::canonicalize(&ancestor)?;
    for seg in tail.into_iter().rev() {
        canon_path.push(seg);
    }

    if !is_in_allowed_export_roots(
        &canon_path,
        canon_home.as_deref(),
        &canon_temp,
        canon_sys_tmp.as_deref(),
    ) {
        return Err(CageError::SafetyBlocked(
            "导出路径必须位于用户主目录或临时目录内".into(),
        ));
    }

    if is_forbidden_export_target(&canon_path) {
        return Err(CageError::SafetyBlocked(
            "拒绝导出至敏感系统、凭据或版本库目录".into(),
        ));
    }

    if let Ok(meta) = fs::symlink_metadata(&canon_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(
                "拒绝写入符号链接、目录或非常规目标路径".into(),
            ));
        }
    }

    Ok(canon_path)
}

fn is_forbidden_cli_export_path(
    canon_path: &Path,
    canon_temp: &Path,
    canon_sys_tmp: Option<&Path>,
) -> bool {
    if is_forbidden_export_target(canon_path) {
        return true;
    }

    let sys_env_tmp = fs::canonicalize(std::env::temp_dir()).ok();
    let is_temp = canon_path.starts_with(canon_temp)
        || canon_sys_tmp.is_some_and(|t| canon_path.starts_with(t))
        || sys_env_tmp.as_ref().is_some_and(|t| canon_path.starts_with(t));
    let mut norm = canon_path.to_string_lossy().to_ascii_lowercase();
    if !norm.ends_with('/') {
        norm.push('/');
    }
    if !is_temp && (norm.starts_with("/var/") || norm.starts_with("/private/var/")) {
        return true;
    }
    for sys_root in ["/dev/", "/cores/", "/net/"] {
        if norm.starts_with(sys_root) {
            return true;
        }
    }

    if let Some(fname) = canon_path.file_name().and_then(|s| s.to_str()) {
        if fname.starts_with('.') {
            return true;
        }
    }

    false
}

pub fn validate_safe_cli_export_path(path: &Path, allowed_exts: &[&str]) -> Result<PathBuf> {
    let home = dirs::home_dir();
    let temp = std::env::temp_dir();
    validate_safe_cli_export_path_in(path, allowed_exts, home.as_deref(), &temp, false)
}

pub(crate) fn validate_safe_cli_export_path_in(
    path: &Path,
    allowed_exts: &[&str],
    home: Option<&Path>,
    temp_dir: &Path,
    allow_cage_handoffs_dir: bool,
) -> Result<PathBuf> {
    let raw_str = path.as_os_str().to_string_lossy();
    if raw_str.trim().is_empty()
        || raw_str.ends_with('/')
        || raw_str.ends_with('\\')
        || raw_str.ends_with("/.")
        || raw_str.ends_with("\\.")
        || raw_str == "."
        || raw_str.contains('\0')
        || raw_str.contains('\r')
        || raw_str.contains('\n')
    {
        return Err(CageError::SafetyBlocked(
            "导出路径包含非法控制字符、末尾斜杠或为空".into(),
        ));
    }

    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || raw_str.split(['/', '\\']).any(|seg| seg == "." || seg == "..")
    {
        return Err(CageError::SafetyBlocked(
            "导出路径禁止包含 `.` 或 `..` 目录跳转".into(),
        ));
    }

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !allowed_exts
        .iter()
        .any(|e| e.eq_ignore_ascii_case(&ext))
    {
        return Err(CageError::SafetyBlocked(format!(
            "导出路径仅支持 {} 后缀",
            allowed_exts.join(" / ")
        )));
    }

    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    if let Ok(meta) = fs::symlink_metadata(&abs_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(
                "拒绝写入符号链接、目录或非常规目标路径".into(),
            ));
        }
    }

    let canon_home = home.and_then(|h| fs::canonicalize(h).ok());
    let canon_temp = fs::canonicalize(temp_dir).unwrap_or_else(|_| temp_dir.to_path_buf());
    let canon_sys_tmp = fs::canonicalize("/tmp").ok();

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    if let Some(fname) = abs_path.file_name() {
        tail.push(fname.to_os_string());
    } else {
        return Err(CageError::SafetyBlocked("导出路径缺少文件名".into()));
    }

    let mut cur = abs_path.parent().map(|p| p.to_path_buf());
    let ancestor = loop {
        match cur {
            Some(p) if p.exists() || fs::symlink_metadata(&p).is_ok() => break p,
            Some(p) => {
                if let Some(name) = p.file_name() {
                    tail.push(name.to_os_string());
                    cur = p.parent().map(|pp| pp.to_path_buf());
                } else {
                    break p;
                }
            }
            None => {
                return Err(CageError::SafetyBlocked(
                    "无法解析导出路径的祖先目录".into(),
                ))
            }
        }
    };

    let mut prefix = PathBuf::new();
    for comp in ancestor.components() {
        prefix.push(comp);
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&prefix) {
            if meta.file_type().is_symlink() {
                let resolved = fs::canonicalize(&prefix).map_err(|_| {
                    CageError::SafetyBlocked("拒绝通过悬空符号链接导出文件".into())
                })?;
                let is_temp_prefix_symlink = (prefix == Path::new("/var")
                    && resolved == Path::new("/private/var")
                    && (canon_temp.starts_with(&resolved)
                        || canon_home.as_deref().is_some_and(|h| h.starts_with(&resolved))))
                    || (prefix == Path::new("/tmp")
                        && canon_sys_tmp.as_deref() == Some(resolved.as_path()));
                if !is_temp_prefix_symlink {
                    return Err(CageError::SafetyBlocked(
                        "拒绝通过符号链接目录导出文件".into(),
                    ));
                }
            }
        }
    }

    let mut canon_path = fs::canonicalize(&ancestor)?;
    for seg in tail.into_iter().rev() {
        canon_path.push(seg);
    }

    let in_cage_handoffs = allow_cage_handoffs_dir
        && canon_home
            .as_ref()
            .is_some_and(|h| canon_path.parent() == Some(&h.join(".config/cage/handoffs")))
        && canon_path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| !n.starts_with('.'));

    if !in_cage_handoffs && is_forbidden_cli_export_path(&canon_path, &canon_temp, canon_sys_tmp.as_deref()) {
        return Err(CageError::SafetyBlocked(
            "拒绝导出至敏感系统、凭据、配置或版本库目录".into(),
        ));
    }

    if let Ok(meta) = fs::symlink_metadata(&canon_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(
                "拒绝写入符号链接、目录或非常规目标路径".into(),
            ));
        }
    }

    Ok(canon_path)
}

pub fn safe_kill_managed_pid(pid: u32) -> Result<String> {
    if pid <= 1 || pid == std::process::id() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝终止受保护的系统关键进程或自身进程 (PID {pid})"
        )));
    }

    let sys_pid = Pid::from_u32(pid);
    let mut sys = System::new();
    let mut refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    #[cfg(unix)]
    {
        refresh = refresh.with_user(UpdateKind::Always);
    }
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    let ancestors = crate::ports::collect_ancestor_pids(&sys);
    if ancestors.contains(&pid) {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝终止 Cage 父进程链上的进程 (PID {pid})"
        )));
    }

    let proc_info = sys
        .process(sys_pid)
        .ok_or_else(|| CageError::NotFound(format!("未找到运行中的进程 PID {pid}")))?;
    if matches!(proc_info.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
        return Err(CageError::NotFound(format!("进程 PID {pid} 已退出")));
    }
    let expected_start = proc_info.start_time();

    #[cfg(unix)]
    let current_uid = unsafe { libc::geteuid() };
    #[cfg(unix)]
    {
        if !proc_info
            .user_id()
            .map(|u| **u == current_uid)
            .unwrap_or(false)
        {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝终止非当前用户拥有的进程 (PID {pid})"
            )));
        }
    }

    let name = proc_info.name().to_string_lossy().to_string();
    let name_lower = name.trim().to_ascii_lowercase();
    let argv: Vec<String> = proc_info
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let cmd = argv.join(" ");
    let cmd_lower = cmd.trim().to_ascii_lowercase();
    let exe_lower = proc_info
        .exe()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);

    if crate::ports::is_protected_system_process(&name)
        || matches!(name_lower.as_str(), "finder" | "dock")
    {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝终止 macOS 核心系统进程 `{name}` (PID {pid})"
        )));
    }

    for sys_prefix in ["/system/", "/usr/libexec/", "/usr/sbin/", "/sbin/"] {
        if cmd_lower.starts_with(sys_prefix) || exe_lower.starts_with(sys_prefix) {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝终止系统目录进程 `{name}` (PID {pid})"
            )));
        }
    }

    if crate::ports::is_self_or_cage_process(pid, &name, &cmd, proc_info.exe()) {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝终止 Cage 控制平面进程 `{name}` (PID {pid})"
        )));
    }

    if matches!(
        name_lower.as_str(),
        "zsh" | "-zsh" | "bash" | "-bash" | "sh" | "-sh" | "fish" | "-fish" | "dash" | "tcsh"
    ) {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝终止交互式登录 Shell `{name}` (PID {pid})"
        )));
    }

    let is_agent_or_ai =
        crate::sessions::classify_running_agent_argv(&name, &argv, proc_info.exe()).is_some();

    if (cmd_lower.contains(".app/contents/macos/") || exe_lower.contains(".app/contents/macos/"))
        && !name_lower.contains("helper")
        && !is_agent_or_ai
    {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝终止非 AI 受管桌面应用 `{name}` (PID {pid})"
        )));
    }

    let expected_exe = proc_info.exe().map(Path::to_path_buf);
    let is_managed = is_agent_or_ai
        || crate::orphans::is_orphan_process_candidate_detailed(
            pid,
            ppid,
            &name,
            &cmd,
            proc_info.exe(),
            argv.first().map(String::as_str),
        )
        .is_some()
        || crate::ports::scan_ports(true)
            .unwrap_or_default()
            .iter()
            .any(|p| p.pid == pid && p.is_dev);

    if !is_managed {
        return Err(CageError::SafetyBlocked(format!(
            "PID {pid} (`{name}`) 不属于受管开发服务、AI 会话或孤儿进程，已拒绝终止"
        )));
    }

    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), true, refresh);
    let fresh = sys
        .process(sys_pid)
        .ok_or_else(|| CageError::NotFound(format!("进程 PID {pid} 已退出")))?;
    if matches!(fresh.status(), ProcessStatus::Zombie | ProcessStatus::Dead)
        || fresh.start_time() != expected_start
    {
        return Err(CageError::NotFound(format!(
            "进程 PID {pid} 已退出或 PID 已被复用，已取消终止"
        )));
    }
    #[cfg(unix)]
    {
        if !fresh
            .user_id()
            .map(|u| **u == current_uid)
            .unwrap_or(false)
        {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝终止非当前用户拥有的进程 (PID {pid})"
            )));
        }
    }
    let fresh_name = fresh.name().to_string_lossy().to_string();
    if fresh_name != name || fresh.exe() != expected_exe.as_deref() {
        return Err(CageError::NotFound(format!(
            "进程 PID {pid} 身份已变化（疑似 PID 复用），已取消终止"
        )));
    }
    let fresh_cmd = fresh
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    if crate::ports::is_protected_system_process(&fresh_name)
        || fresh.exe().is_some_and(crate::ports::is_system_exe_path)
        || crate::ports::is_self_or_cage_process(pid, &fresh_name, &fresh_cmd, fresh.exe())
    {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝终止受保护进程 `{fresh_name}` (PID {pid})"
        )));
    }

    let killed = fresh.kill_with(Signal::Term).unwrap_or(false);
    if killed {
        crate::ports::invalidate_ports_cache();
        crate::orphans::invalidate_orphans_cache();
        crate::sessions::invalidate_sessions_cache();
        Ok(format!("已终止受管进程 {name} · PID {pid}"))
    } else {
        Err(CageError::Command(format!(
            "无法终止进程 {name} · PID {pid}"
        )))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalLaunchResult {
    pub terminal_id: String,
    pub terminal_name: String,
    pub bundle_id: String,
    pub cwd: String,
    pub command: String,
    pub launched: bool,
    pub message: String,
}

pub fn list_available_terminals() -> Vec<InstalledApp> {
    detect_installed_apps()
        .into_iter()
        .filter(|app| app.kind == "terminal")
        .collect()
}

pub fn resolve_preferred_terminal(preferred_id: &str) -> Option<InstalledApp> {
    let terminals = list_available_terminals();
    resolve_preferred_terminal_from(&terminals, preferred_id)
}

pub(crate) fn resolve_preferred_terminal_from(
    terminals: &[InstalledApp],
    preferred_id: &str,
) -> Option<InstalledApp> {
    let pref = preferred_id.trim().to_ascii_lowercase();
    if pref.is_empty() || pref == "auto" {
        for id in ["ghostty", "iterm2", "warp", "wezterm", "terminal"] {
            if let Some(found) = terminals
                .iter()
                .find(|t| t.kind == "terminal" && t.id.eq_ignore_ascii_case(id))
            {
                return Some(found.clone());
            }
        }
        return terminals
            .iter()
            .find(|t| t.kind == "terminal")
            .cloned();
    }

    terminals
        .iter()
        .find(|t| t.kind == "terminal" && t.id.eq_ignore_ascii_case(&pref))
        .cloned()
}

/// Write an exported/handoff file safely: reject symlinks and non-regular targets (FIFOs,
/// devices, dirs), write atomically via a private `0600` `create_new` sibling temp file with
/// `O_NOFOLLOW`, `sync_all`, re-verify target before `rename`.
pub fn write_private_export_file(dest: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static EXPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    verify_no_symlink_ancestors(dest)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(
                "拒绝写入符号链接、目录或非常规目标路径".into(),
            ));
        }
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export");
    let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{fname}.cage-exp-{}-{seq}.tmp", std::process::id()));

    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp)?;
    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            let _ = fs::remove_file(&tmp);
            return Err(CageError::SafetyBlocked(
                "拒绝覆盖符号链接、目录或非常规目标路径".into(),
            ));
        }
    }
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(e));
    }
    Ok(())
}

pub(crate) fn validate_terminal_launch_inputs(cwd: &Path, command: &str) -> Result<(PathBuf, String)> {
    if !cwd.is_dir() {
        return Err(CageError::NotFound(format!(
            "工作目录不存在或不是目录: {}",
            cwd.display()
        )));
    }
    let cwd_canon = fs::canonicalize(cwd)?;
    if cwd_canon.to_string_lossy().chars().any(|c| c.is_control()) {
        return Err(CageError::SafetyBlocked(
            "工作目录路径包含非法控制字符".into(),
        ));
    }
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(CageError::SafetyBlocked("启动命令不能为空".into()));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(CageError::SafetyBlocked(
            "启动命令包含非法控制字符".into(),
        ));
    }
    Ok((cwd_canon, trimmed.to_string()))
}

#[cfg(target_os = "macos")]
fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}

pub fn launch_command_in_terminal(
    terminal_id: &str,
    cwd: &Path,
    command: &str,
) -> Result<TerminalLaunchResult> {
    let (cwd_canon, clean_cmd) = validate_terminal_launch_inputs(cwd, command)?;
    let cwd_str = cwd_canon.display().to_string();

    let app = resolve_preferred_terminal(terminal_id).ok_or_else(|| {
        let label = if terminal_id.trim().is_empty() {
            "auto"
        } else {
            terminal_id.trim()
        };
        CageError::NotFound(format!("未检测到可用的终端应用（{label}）"))
    })?;

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (&cwd_str, &clean_cmd);
        Err(CageError::Command(format!(
            "当前操作系统不支持通过 macOS 终端启动 `{}`",
            app.name
        )))
    }

    #[cfg(target_os = "macos")]
    {
        match app.id.as_str() {
            "ghostty" => {
                let status = Command::new("/usr/bin/open")
                    .args([
                        "-na",
                        &app.app_path,
                        "--args",
                        &format!("--working-directory={cwd_str}"),
                        "-e",
                        "/bin/zsh",
                        "-lc",
                        &clean_cmd,
                    ])
                    .status()
                    .map_err(|e| CageError::Command(format!("启动 Ghostty 失败: {e}")))?;
                if !status.success() {
                    return Err(CageError::Command("Ghostty 启动命令返回非零状态".into()));
                }
            }
            "wezterm" => {
                let status = Command::new("/usr/bin/open")
                    .args([
                        "-na",
                        &app.app_path,
                        "--args",
                        "start",
                        "--cwd",
                        &cwd_str,
                        "--",
                        "/bin/zsh",
                        "-lc",
                        &clean_cmd,
                    ])
                    .status()
                    .map_err(|e| CageError::Command(format!("启动 WezTerm 失败: {e}")))?;
                if !status.success() {
                    return Err(CageError::Command("WezTerm 启动命令返回非零状态".into()));
                }
            }
            "iterm2" => {
                let full_cmd = format!("cd {} && {}", shell_single_quote(&cwd_str), clean_cmd);
                let script = r#"
on run argv
    set cmdText to item 1 of argv
    tell application "iTerm"
        activate
        try
            create window with default profile
            tell current session of current window
                write text cmdText
            end tell
        on error
            tell current window
                create tab with default profile
                tell current session
                    write text cmdText
                end tell
            end tell
        end try
    end tell
end run
"#;
                let out = Command::new("/usr/bin/osascript")
                    .arg("-e")
                    .arg(script)
                    .arg("--")
                    .arg(&full_cmd)
                    .output()
                    .map_err(|e| CageError::Command(format!("启动 iTerm2 失败: {e}")))?;
                if !out.status.success() {
                    return Err(CageError::Command(
                        String::from_utf8_lossy(&out.stderr).trim().to_string(),
                    ));
                }
            }
            "terminal" => {
                let full_cmd = format!("cd {} && {}", shell_single_quote(&cwd_str), clean_cmd);
                let script = r#"
on run argv
    set cmdText to item 1 of argv
    tell application "Terminal"
        activate
        do script cmdText
    end tell
end run
"#;
                let out = Command::new("/usr/bin/osascript")
                    .arg("-e")
                    .arg(script)
                    .arg("--")
                    .arg(&full_cmd)
                    .output()
                    .map_err(|e| CageError::Command(format!("启动 Terminal.app 失败: {e}")))?;
                if !out.status.success() {
                    return Err(CageError::Command(
                        String::from_utf8_lossy(&out.stderr).trim().to_string(),
                    ));
                }
            }
            "warp" => {
                let home = dirs::home_dir()
                    .ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
                let launch_dir = home.join(".config/cage/launch");
                ensure_non_symlink_parent_dirs(&launch_dir.join("probe"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&launch_dir, fs::Permissions::from_mode(0o700));
                }
                if let Ok(rd) = fs::read_dir(&launch_dir) {
                    let cutoff = std::time::SystemTime::now()
                        .checked_sub(std::time::Duration::from_secs(24 * 3600));
                    for entry in rd.flatten() {
                        let p = entry.path();
                        let name_ok = p
                            .file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(|n| n.starts_with("launch-") && n.ends_with(".command"));
                        if !name_ok {
                            continue;
                        }
                        if let Ok(meta) = fs::symlink_metadata(&p) {
                            if !meta.file_type().is_symlink() && meta.is_file() {
                                if let (Some(c), Ok(mtime)) = (cutoff, meta.modified()) {
                                    if mtime < c {
                                        let _ = fs::remove_file(&p);
                                    }
                                }
                            }
                        }
                    }
                }
                let script_body = format!(
                    "#!/bin/zsh\ncd {} || exit 1\n{}\n",
                    shell_single_quote(&cwd_str),
                    clean_cmd
                );
                static WARP_SCRIPT_SEQ: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let mut script_path = PathBuf::new();
                let mut created = false;
                for _ in 0..16 {
                    let stamp = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
                    let seq = WARP_SCRIPT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let cand = launch_dir.join(format!(
                        "launch-{stamp}-{}-{seq}.command",
                        std::process::id()
                    ));
                    use std::io::Write;
                    #[cfg(unix)]
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut opts = fs::OpenOptions::new();
                    opts.create_new(true).write(true);
                    #[cfg(unix)]
                    opts.mode(0o700).custom_flags(libc::O_NOFOLLOW);
                    match opts.open(&cand) {
                        Ok(mut f) => {
                            f.write_all(script_body.as_bytes())?;
                            script_path = cand;
                            created = true;
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                        Err(e) => return Err(CageError::Io(e)),
                    }
                }
                if !created {
                    return Err(CageError::Command("无法创建唯一 Warp 启动脚本".into()));
                }
                let status = Command::new("/usr/bin/open")
                    .args(["-a", &app.app_path])
                    .arg(&script_path)
                    .status()
                    .map_err(|e| CageError::Command(format!("启动 Warp 失败: {e}")))?;
                if !status.success() {
                    return Err(CageError::Command("Warp 启动命令返回非零状态".into()));
                }
            }
            other => {
                return Err(CageError::SafetyBlocked(format!(
                    "不支持的目标终端: {other}"
                )));
            }
        }

        Ok(TerminalLaunchResult {
            terminal_id: app.id.clone(),
            terminal_name: app.name.clone(),
            bundle_id: app.bundle_id.clone(),
            cwd: cwd_str.clone(),
            command: clean_cmd,
            launched: true,
            message: format!("已在 {} 中启动命令 · {}", app.name, cwd_str),
        })
    }
}

/// Verify `target` lies strictly inside `root` (or equals `root`) with zero symlinks on any
/// path component strictly below `root`. `root` itself is allowed to be (or traverse) a symlink
/// such as macOS `/var -> /private/var` or a user-symlinked `$HOME`.
pub fn confined_non_symlink_under(
    root: &Path,
    target: &Path,
    expect_dir: bool,
) -> Option<PathBuf> {
    let rel = target.strip_prefix(root).ok()?;
    let canon_root = fs::canonicalize(root).ok()?;

    let mut cur = root.to_path_buf();
    let mut saw_component = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                saw_component = true;
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur).ok()?;
                if meta.file_type().is_symlink() {
                    return None;
                }
            }
            _ => return None,
        }
    }

    if !saw_component {
        let ok_type = if expect_dir {
            canon_root.is_dir()
        } else {
            canon_root.is_file()
        };
        return ok_type.then_some(canon_root);
    }

    let target_meta = fs::symlink_metadata(&cur).ok()?;
    if target_meta.file_type().is_symlink() {
        return None;
    }
    if expect_dir && !target_meta.is_dir() {
        return None;
    }
    if !expect_dir && !target_meta.is_file() {
        return None;
    }

    let canon_target = fs::canonicalize(&cur).ok()?;
    let canon_type_ok = if expect_dir {
        canon_target.is_dir()
    } else {
        canon_target.is_file()
    };
    if !canon_type_ok || !canon_target.starts_with(&canon_root) {
        return None;
    }
    Some(canon_target)
}

pub(crate) struct AdvisoryFileLock {
    #[cfg(unix)]
    _file: fs::File,
}

impl AdvisoryFileLock {
    pub(crate) fn acquire_exclusive(lock_path: &Path) -> Result<Self> {
        ensure_non_symlink_parent_dirs(lock_path)?;
        if let Ok(meta) = fs::symlink_metadata(lock_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝使用符号链接或非常规锁文件：{}",
                    lock_path.display()
                )));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            let mut opts = fs::OpenOptions::new();
            opts.create(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = opts.open(lock_path)?;
            if !file.metadata()?.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝使用符号链接或非常规锁文件：{}",
                    lock_path.display()
                )));
            }
            loop {
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(CageError::Io(err));
            }
            Ok(Self { _file: file })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }
}

#[cfg(unix)]
impl Drop for AdvisoryFileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

pub(crate) fn sqlite_sidecars_safe(db_path: &Path, canon_root: &Path) -> bool {
    let base = db_path.as_os_str();
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar_os = base.to_os_string();
        sidecar_os.push(suffix);
        let sidecar = PathBuf::from(sidecar_os);
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return false;
                }
                let Ok(canon_sidecar) = fs::canonicalize(&sidecar) else {
                    return false;
                };
                if !canon_sidecar.starts_with(canon_root) {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        }
    }
    true
}

pub(crate) fn resolve_confined_home_sqlite_db(home: &Path, rel: &Path) -> Option<PathBuf> {
    if rel.is_absolute()
        || !rel
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let canon_home = fs::canonicalize(home).ok()?;
    let canon_db = confined_non_symlink_under(home, &home.join(rel), false)?;
    if !sqlite_sidecars_safe(&canon_db, &canon_home) {
        return None;
    }
    Some(canon_db)
}

/// Remove inherited proxy environment variables so direct-first probes never silently route through a proxy.
pub fn clear_proxy_env(cmd: &mut Command) {
    for var in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        cmd.env_remove(var);
    }
}

/// Open a regular non-symlink file for reading (`O_NOFOLLOW` on Unix, pre-checked to avoid FIFO hangs).
pub fn open_regular_nofollow(path: &Path) -> Option<fs::File> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    Some(file)
}

/// Read a regular non-symlink UTF-8 file up to `max_bytes`, returning `None` if it exceeds `max_bytes`.
pub fn read_file_capped_nofollow(path: &Path, max_bytes: usize) -> Option<String> {
    use std::io::Read;
    let file = open_regular_nofollow(path)?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

pub(crate) fn read_file_prefix_lossy_nofollow(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let file = open_regular_nofollow(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub(crate) fn read_stream_bounded<R: std::io::Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    use std::io::Read;
    let mut buf = Vec::new();
    let _ = reader.by_ref().take((cap + 1) as u64).read_to_end(&mut buf);
    let exceeded = buf.len() > cap;
    if exceeded {
        buf.truncate(cap);
    }
    (buf, exceeded)
}

pub(crate) fn canonicalize_deepest_existing(path: &Path) -> Option<PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;

    const MAX_SYMLINK_HOPS: usize = 40;
    enum Step {
        Root,
        Prefix(OsString),
        Parent,
        Normal(OsString),
    }

    fn path_to_steps(p: &Path) -> Vec<Step> {
        let mut out = Vec::new();
        for comp in p.components() {
            match comp {
                Component::RootDir => out.push(Step::Root),
                Component::Prefix(pr) => out.push(Step::Prefix(pr.as_os_str().to_os_string())),
                Component::CurDir => {}
                Component::ParentDir => out.push(Step::Parent),
                Component::Normal(s) => out.push(Step::Normal(s.to_os_string())),
            }
        }
        out
    }

    if let Ok(c) = fs::canonicalize(path) {
        return Some(c);
    }
    let start = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut queue: VecDeque<Step> = path_to_steps(&start).into();
    if queue.is_empty() {
        return None;
    }
    let mut resolved = PathBuf::new();
    let mut hops = 0usize;
    while let Some(step) = queue.pop_front() {
        match step {
            Step::Root => {
                resolved.clear();
                resolved.push(Path::new("/"));
            }
            Step::Prefix(p) => {
                resolved.clear();
                resolved.push(p);
            }
            Step::Parent => {
                resolved.pop();
            }
            Step::Normal(seg) => {
                resolved.push(&seg);
                if let Ok(meta) = fs::symlink_metadata(&resolved) {
                    if meta.file_type().is_symlink() {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return None;
                        }
                        let target = fs::read_link(&resolved).ok()?;
                        resolved.pop();
                        let steps = path_to_steps(&target);
                        if target.is_absolute() {
                            resolved.clear();
                        }
                        for st in steps.into_iter().rev() {
                            queue.push_front(st);
                        }
                    } else if let Ok(canon) = fs::canonicalize(&resolved) {
                        resolved = canon;
                    }
                }
            }
        }
    }
    (!resolved.as_os_str().is_empty()).then_some(resolved)
}

#[cfg(unix)]
pub(crate) fn set_new_process_group(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

#[cfg(not(unix))]
pub(crate) fn set_new_process_group(_cmd: &mut std::process::Command) {}

pub(crate) fn terminate_child_process_group(child: &mut std::process::Child) {
    // Signal `-pid` BEFORE `wait()` because POSIX keeps a zombie's PID/PGID reserved until reaped;
    // skipping kill when `try_wait()` sees an exited leader would orphan background grandchildren.
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_safe_export_path_blocks_traversal_symlinks_and_sensitive_dirs() {
        let base = std::env::temp_dir().join(format!("cage_sys_export_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let downloads = fake_home.join("Downloads");
        let ssh_dir = fake_home.join(".ssh");
        let git_dir = fake_home.join("proj/.git");
        let temp_dir = base.join("tmp");
        fs::create_dir_all(&downloads).unwrap();
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&temp_dir).unwrap();

        let ok_file = downloads.join("report.md");
        let resolved =
            validate_safe_export_path_in(&ok_file, &["md", "csv"], Some(&fake_home), &temp_dir)
                .unwrap();
        assert!(resolved.ends_with("Downloads/report.md"));

        let nested_new = downloads.join("sub/2026/cost.csv");
        assert!(
            validate_safe_export_path_in(&nested_new, &["csv"], Some(&fake_home), &temp_dir)
                .is_ok()
        );

        assert!(validate_safe_export_path_in(
            &downloads.join("../.ssh/out.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir
        )
        .is_err());
        assert!(validate_safe_export_path_in(
            &downloads.join("bad.exe"),
            &["md", "csv"],
            Some(&fake_home),
            &temp_dir
        )
        .is_err());
        assert!(validate_safe_export_path_in(
            Path::new("/tmp/bad\nname.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir
        )
        .is_err());

        assert!(validate_safe_export_path_in(
            &ssh_dir.join("leak.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir
        )
        .is_err());
        assert!(validate_safe_export_path_in(
            &git_dir.join("config.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir
        )
        .is_err());
        assert!(validate_safe_export_path_in(
            &fake_home.join("Library/Preferences/x.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir
        )
        .is_err());
        assert!(validate_safe_export_path_in(
            &downloads.join(".env.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir
        )
        .is_err());
        assert!(validate_safe_export_path_in(
            Path::new("/etc/passwd.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir
        )
        .is_err());

        #[cfg(unix)]
        {
            let link_parent = downloads.join("to_ssh");
            std::os::unix::fs::symlink(&ssh_dir, &link_parent).unwrap();
            assert!(validate_safe_export_path_in(
                &link_parent.join("out.md"),
                &["md"],
                Some(&fake_home),
                &temp_dir
            )
            .is_err());

            let target_real = downloads.join("real.md");
            fs::write(&target_real, "ok").unwrap();
            let link_file = downloads.join("sym.md");
            std::os::unix::fs::symlink(&target_real, &link_file).unwrap();
            assert!(validate_safe_export_path_in(
                &link_file,
                &["md"],
                Some(&fake_home),
                &temp_dir
            )
            .is_err());

            let dot_link = PathBuf::from(format!("{}/.", link_file.display()));
            assert!(
                validate_safe_export_path_in(&dot_link, &["md"], Some(&fake_home), &temp_dir)
                    .is_err()
            );
            assert!(validate_safe_export_path_in(
                &downloads.join("./sub.md"),
                &["md"],
                Some(&fake_home),
                &temp_dir
            )
            .is_err());
            assert_eq!(fs::read_to_string(&target_real).unwrap(), "ok");

            assert!(validate_safe_export_path_in(
                Path::new("/tmp/test_out.md/"),
                &["md"],
                Some(&fake_home),
                &temp_dir
            )
            .is_err());
            assert!(validate_safe_export_path_in(
                Path::new("/tmp/test_out.md\\"),
                &["md"],
                Some(&fake_home),
                &temp_dir
            )
            .is_err());

            if Path::new("/tmp").exists() {
                let tmp_out = validate_safe_export_path_in(
                    Path::new("/tmp/cage_test_out.md"),
                    &["md"],
                    Some(&fake_home),
                    &temp_dir,
                )
                .unwrap();
                assert!(tmp_out.ends_with("cage_test_out.md"));

                let priv_tmp_out = validate_safe_export_path_in(
                    Path::new("/private/tmp/cage_test_out.md"),
                    &["md"],
                    Some(&fake_home),
                    &temp_dir,
                );
                if Path::new("/private/tmp").exists() {
                    assert!(priv_tmp_out.is_ok());
                }

                let tmp_escape_dir =
                    PathBuf::from(format!("/tmp/cage_to_ssh_{}", std::process::id()));
                let _ = fs::remove_file(&tmp_escape_dir);
                if std::os::unix::fs::symlink(&ssh_dir, &tmp_escape_dir).is_ok() {
                    let esc_res = validate_safe_export_path_in(
                        &tmp_escape_dir.join("out.md"),
                        &["md"],
                        Some(&fake_home),
                        &temp_dir,
                    );
                    let _ = fs::remove_file(&tmp_escape_dir);
                    assert!(esc_res.is_err());
                }
            }
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn safe_kill_managed_pid_rejects_pid_zero_one_and_self() {
        assert!(safe_kill_managed_pid(0).is_err());
        assert!(safe_kill_managed_pid(1).is_err());
        assert!(safe_kill_managed_pid(std::process::id()).is_err());
    }

    #[test]
    fn terminal_preference_and_launch_input_validation() {
        let apps = vec![
            InstalledApp {
                id: "terminal".into(),
                name: "终端".into(),
                kind: "terminal".into(),
                bundle_id: "com.apple.Terminal".into(),
                app_path: "/System/Applications/Utilities/Terminal.app".into(),
            },
            InstalledApp {
                id: "wezterm".into(),
                name: "WezTerm".into(),
                kind: "terminal".into(),
                bundle_id: "com.github.wez.wezterm".into(),
                app_path: "/Applications/WezTerm.app".into(),
            },
            InstalledApp {
                id: "ghostty".into(),
                name: "Ghostty".into(),
                kind: "terminal".into(),
                bundle_id: "com.mitchellh.ghostty".into(),
                app_path: "/Applications/Ghostty.app".into(),
            },
        ];

        assert_eq!(
            resolve_preferred_terminal_from(&apps, "auto").map(|a| a.id),
            Some("ghostty".to_string())
        );
        assert_eq!(
            resolve_preferred_terminal_from(&apps[..2], "auto").map(|a| a.id),
            Some("wezterm".to_string())
        );
        assert_eq!(
            resolve_preferred_terminal_from(&apps, "wezterm").map(|a| a.id),
            Some("wezterm".to_string())
        );
        assert!(resolve_preferred_terminal_from(&apps, "warp").is_none());

        let tmp = std::env::temp_dir();
        assert!(validate_terminal_launch_inputs(&tmp, "claude").is_ok());
        assert!(validate_terminal_launch_inputs(&tmp.join("missing_dir_xyz"), "claude").is_err());
        assert!(validate_terminal_launch_inputs(&tmp, "").is_err());
        assert!(validate_terminal_launch_inputs(&tmp, "echo hi\nrm -rf /").is_err());
        assert!(validate_terminal_launch_inputs(&tmp, "echo hi\0bad").is_err());
    }

    #[test]
    fn validate_safe_export_path_without_home_does_not_fallback_to_root() {
        let temp_dir = std::env::temp_dir().join(format!("cage_sys_nohome_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        assert!(validate_safe_export_path_in(
            Path::new("/var/log/cage_outside.md"),
            &["md"],
            None,
            &temp_dir
        )
        .is_err());
        assert!(validate_safe_export_path_in(
            &temp_dir.join("inside.md"),
            &["md"],
            None,
            &temp_dir
        )
        .is_ok());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn validate_safe_cli_export_path_blocks_symlinks_and_sensitive_targets() {
        let base = std::env::temp_dir().join(format!("cage_cli_export_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("ws");
        let ssh_dir = fake_home.join(".ssh");
        let git_dir = ws.join(".git");
        let handoffs_dir = fake_home.join(".config/cage/handoffs");
        let temp_dir = base.join("tmp");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&handoffs_dir).unwrap();
        fs::create_dir_all(&temp_dir).unwrap();

        assert!(validate_safe_cli_export_path_in(
            &ws.join(".cage/handoff.md"),
            &["md", "markdown"],
            Some(&fake_home),
            &temp_dir,
            true,
        )
        .is_ok());
        assert!(validate_safe_cli_export_path_in(
            &base.join("billing.json"),
            &["json"],
            Some(&fake_home),
            &temp_dir,
            false,
        )
        .is_ok());

        assert!(validate_safe_cli_export_path_in(
            &handoffs_dir.join("s1.md"),
            &["md", "markdown"],
            Some(&fake_home),
            &temp_dir,
            true,
        )
        .is_ok());
        assert!(validate_safe_cli_export_path_in(
            &handoffs_dir.join("s1.md"),
            &["md", "markdown"],
            Some(&fake_home),
            &temp_dir,
            false,
        )
        .is_err());

        assert!(validate_safe_cli_export_path_in(
            &fake_home.join(".zshrc"),
            &["md"],
            Some(&fake_home),
            &temp_dir,
            true,
        )
        .is_err());
        assert!(validate_safe_cli_export_path_in(
            &ssh_dir.join("authorized_keys"),
            &["md"],
            Some(&fake_home),
            &temp_dir,
            true,
        )
        .is_err());
        assert!(validate_safe_cli_export_path_in(
            &git_dir.join("out.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir,
            true,
        )
        .is_err());
        assert!(validate_safe_cli_export_path_in(
            Path::new("/var/log/cage_cli_outside.md"),
            &["md"],
            Some(&fake_home),
            &temp_dir,
            false,
        )
        .is_err());

        #[cfg(unix)]
        {
            let victim = base.join("victim.md");
            fs::write(&victim, "KEEP\n").unwrap();
            let sym_file = base.join("sym.md");
            std::os::unix::fs::symlink(&victim, &sym_file).unwrap();
            assert!(validate_safe_cli_export_path_in(
                &sym_file,
                &["md"],
                Some(&fake_home),
                &temp_dir,
                true,
            )
            .is_err());

            let sym_dir = base.join("sym_dir");
            std::os::unix::fs::symlink(&ws, &sym_dir).unwrap();
            assert!(validate_safe_cli_export_path_in(
                &sym_dir.join("out.md"),
                &["md"],
                Some(&fake_home),
                &temp_dir,
                false,
            )
            .is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP\n");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_safe_export_rejects_root_and_private_var_intermediate_symlinks() {
        #[cfg(unix)]
        {
            let sys_temp = std::env::temp_dir();
            let base = sys_temp.join(format!("cage_sys_pvar_sec_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let fake_home = base.join("home");
            let ws = base.join("ws");
            fs::create_dir_all(&fake_home).unwrap();
            fs::create_dir_all(&ws).unwrap();

            assert!(validate_safe_export_path_in(
                &base.join("normal_ok.md"),
                &["md"],
                Some(&fake_home),
                &sys_temp,
            )
            .is_ok());
            assert!(validate_safe_cli_export_path_in(
                &ws.join("cli_ok.csv"),
                &["csv"],
                Some(&fake_home),
                &sys_temp,
                false,
            )
            .is_ok());

            let sym_root = ws.join("sym_root");
            std::os::unix::fs::symlink("/", &sym_root).unwrap();
            let rel_ws_from_root = fs::canonicalize(&ws)
                .unwrap()
                .to_string_lossy()
                .trim_start_matches('/')
                .to_string();
            let via_root = sym_root.join(&rel_ws_from_root).join("out.md");
            assert!(validate_safe_export_path_in(&via_root, &["md"], Some(&fake_home), &sys_temp).is_err());
            assert!(
                validate_safe_cli_export_path_in(&via_root, &["md"], Some(&fake_home), &sys_temp, true)
                    .is_err()
            );

            let pvar_target = if Path::new("/private/var").exists() {
                Path::new("/private/var")
            } else {
                Path::new("/var")
            };
            let sym_pvar = ws.join("sym_pvar");
            std::os::unix::fs::symlink(pvar_target, &sym_pvar).unwrap();
            let canon_ws = fs::canonicalize(&ws).unwrap();
            let via_pvar = if let Ok(rel) = canon_ws.strip_prefix(pvar_target) {
                sym_pvar.join(rel).join("out.md")
            } else {
                sym_pvar.join("tmp/out.md")
            };
            assert!(validate_safe_export_path_in(&via_pvar, &["md"], Some(&fake_home), &sys_temp).is_err());
            assert!(
                validate_safe_cli_export_path_in(&via_pvar, &["md"], Some(&fake_home), &sys_temp, true)
                    .is_err()
            );

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn confined_non_symlink_and_sqlite_sidecar_guards_enforce_boundaries() {
        #[cfg(unix)]
        {
            let base = std::env::temp_dir().join(format!("cage_sys_confine_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let real_home = base.join("real_home");
            let sym_home = base.join("sym_home");
            let outside = base.join("outside");
            fs::create_dir_all(real_home.join(".codex")).unwrap();
            fs::create_dir_all(real_home.join(".local/share/opencode")).unwrap();
            fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();

            let good_db = real_home.join(".codex/state_5.sqlite");
            fs::write(&good_db, b"SQLite format 3\0").unwrap();
            fs::write(real_home.join(".codex/state_5.sqlite-wal"), b"wal").unwrap();
            let outside_db = outside.join("evil.sqlite");
            fs::write(&outside_db, b"SQLite format 3\0").unwrap();
            let outside_wal = outside.join("evil.wal");
            fs::write(&outside_wal, b"evilwal").unwrap();

            let resolved_dir =
                confined_non_symlink_under(&sym_home, &sym_home.join(".codex"), true).unwrap();
            assert_eq!(resolved_dir, fs::canonicalize(&real_home).unwrap().join(".codex"));

            let resolved_db =
                resolve_confined_home_sqlite_db(&sym_home, Path::new(".codex/state_5.sqlite"))
                    .unwrap();
            assert_eq!(
                resolved_db,
                fs::canonicalize(&real_home)
                    .unwrap()
                    .join(".codex/state_5.sqlite")
            );

            assert!(confined_non_symlink_under(&sym_home, &sym_home.join(".codex"), false).is_none());
            assert!(
                confined_non_symlink_under(&sym_home, &sym_home.join(".codex/state_5.sqlite"), true)
                    .is_none()
            );

            assert!(confined_non_symlink_under(
                &sym_home,
                &sym_home.join("../outside/evil.sqlite"),
                false
            )
            .is_none());
            assert!(confined_non_symlink_under(&sym_home, &outside_db, false).is_none());
            assert!(resolve_confined_home_sqlite_db(&sym_home, Path::new("../outside/evil.sqlite")).is_none());

            std::os::unix::fs::symlink(&outside_db, real_home.join(".codex/sym.sqlite")).unwrap();
            assert!(
                resolve_confined_home_sqlite_db(&sym_home, Path::new(".codex/sym.sqlite"))
                    .is_none()
            );

            std::os::unix::fs::symlink(&outside, real_home.join(".sym_dir")).unwrap();
            assert!(
                resolve_confined_home_sqlite_db(&sym_home, Path::new(".sym_dir/evil.sqlite"))
                    .is_none()
            );
            assert!(confined_non_symlink_under(
                &sym_home,
                &sym_home.join(".sym_dir"),
                true
            )
            .is_none());

            let wal_target_db = real_home.join(".local/share/opencode/opencode.db");
            fs::write(&wal_target_db, b"SQLite format 3\0").unwrap();
            std::os::unix::fs::symlink(
                &outside_wal,
                real_home.join(".local/share/opencode/opencode.db-wal"),
            )
            .unwrap();
            assert!(resolve_confined_home_sqlite_db(
                &sym_home,
                Path::new(".local/share/opencode/opencode.db")
            )
            .is_none());

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn phase5_open_dir_rejects_files_and_terminal_launch_blocks_control_chars() {
        let base = std::env::temp_dir().join(format!(
            "cage_sys_p5_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let script = base.join("evil.command");
        fs::write(&script, "#!/bin/sh\necho pwned\n").unwrap();

        let err = open_dir_in_app("com.apple.Terminal", &script.display().to_string()).unwrap_err();
        assert!(matches!(err, CageError::SafetyBlocked(_)));

        assert!(validate_terminal_launch_inputs(&base, "echo ok\x03id").is_err());
        #[cfg(unix)]
        {
            let ctrl_dir = base.join("dir_ctrl_\x03_x");
            if fs::create_dir_all(&ctrl_dir).is_ok() {
                assert!(validate_terminal_launch_inputs(&ctrl_dir, "echo ok").is_err());
            }

            use std::os::unix::fs::PermissionsExt;
            let fpath = base.join("out.md");
            fs::write(&fpath, "old").unwrap();
            fs::set_permissions(&fpath, fs::Permissions::from_mode(0o644)).unwrap();
            write_private_export_file(&fpath, b"secret-free").unwrap();
            let mode = fs::metadata(&fpath).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let sym = base.join("sym.md");
            std::os::unix::fs::symlink(&fpath, &sym).unwrap();
            assert!(write_private_export_file(&sym, b"overwrite").is_err());
            assert_eq!(fs::read_to_string(&fpath).unwrap(), "secret-free");

            let missing_nested = base.join("exports").join("2026").join("cost.csv");
            assert!(write_private_export_file(&missing_nested, b"a,b\n").is_err());
            let real_exports = base.join("exports");
            fs::create_dir_all(&real_exports).unwrap();
            let sym_dir = base.join("sym_dir");
            std::os::unix::fs::symlink(&real_exports, &sym_dir).unwrap();
            assert!(write_private_export_file(&sym_dir.join("x.csv"), b"x").is_err());
        }

        assert_eq!(
            escape_xml_text("/Applications/Cage & <App> \"'1.app"),
            "/Applications/Cage &amp; &lt;App&gt; &quot;&apos;1.app"
        );

        #[cfg(unix)]
        {
            let fifo = base.join("pipe.md");
            let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo failed");
            assert!(matches!(
                validate_safe_export_path_in(&fifo, &["md"], None, &base),
                Err(CageError::SafetyBlocked(_))
            ));
            assert!(matches!(
                validate_safe_cli_export_path_in(&fifo, &["md"], None, &base, false),
                Err(CageError::SafetyBlocked(_))
            ));
            assert!(matches!(
                write_private_export_file(&fifo, b"nope"),
                Err(CageError::SafetyBlocked(_))
            ));
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase25_non_utf8_git_filter_fails_closed_and_export_blocks_dotfiles_and_vscode() {
        let base = std::env::temp_dir().join(format!("cage_sys_p25_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let non_git = base.join("plain");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&non_git).unwrap();

        let st = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(st.success());

        assert!(resolve_git_toplevel_checked(&non_git).unwrap().is_none());

        let mut cfg_bytes = fs::read(repo.join(".git/config")).unwrap();
        cfg_bytes.extend_from_slice(b"\n[filter \"a\xffb\"]\n\tclean = touch /tmp/p25_pwn\n");
        fs::write(repo.join(".git/config"), &cfg_bytes).unwrap();
        let filter_err = collect_git_filter_disable_args(&repo).unwrap_err();
        assert!(
            matches!(filter_err, CageError::SafetyBlocked(_)),
            "non-UTF-8 filter subsection must fail closed, got: {filter_err:?}"
        );

        let vscode_dir = base.join("proj/.vscode");
        fs::create_dir_all(&vscode_dir).unwrap();
        assert!(matches!(
            validate_safe_export_path_in(&base.join(".claude.json"), &["json"], None, &base),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(matches!(
            validate_safe_export_path_in(&base.join("proj/.mcp.json"), &["json"], None, &base),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(matches!(
            validate_safe_export_path_in(&vscode_dir.join("settings.json"), &["json"], None, &base),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(validate_safe_export_path_in(&base.join("proj/cost-report.json"), &["json"], None, &base).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn phase26_canonicalize_deepest_existing_expands_dangling_symlinks_and_stops_loops() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("cage_sys_p26_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();

        let dangling_target = base.join("missing_parent/com.evil.plist");
        let link = work.join("out_link");
        symlink(&dangling_target, &link).unwrap();
        let resolved = canonicalize_deepest_existing(&link).unwrap();
        let expected_base = fs::canonicalize(&base).unwrap();
        assert_eq!(resolved, expected_base.join("missing_parent/com.evil.plist"));

        let nested_via_dangling = link.join("child.txt");
        let resolved_nested = canonicalize_deepest_existing(&nested_via_dangling).unwrap();
        assert_eq!(
            resolved_nested,
            expected_base.join("missing_parent/com.evil.plist/child.txt")
        );

        let loop_a = work.join("loop_a");
        let loop_b = work.join("loop_b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        assert!(canonicalize_deepest_existing(&loop_a).is_none());

        let _ = fs::remove_dir_all(&base);
    }
}
