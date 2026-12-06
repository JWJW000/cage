use crate::ports::{is_system_exe_path, send_signal_to_pid, SignalKind, SignalOutcome};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::thread;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanProcess {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmd: String,
    pub category: String,
    pub memory_kb: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanSkippedEntry {
    pub pid: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanCleanupResult {
    pub dry_run: bool,
    pub inspected: usize,
    pub targets: Vec<OrphanProcess>,
    pub killed_pids: Vec<u32>,
    pub skipped: Vec<OrphanSkippedEntry>,
    pub message: String,
}

pub fn is_orphan_process_candidate(
    pid: u32,
    ppid: u32,
    name: &str,
    cmd: &str,
) -> Option<&'static str> {
    is_orphan_process_candidate_with_exe(pid, ppid, name, cmd, None)
}

fn is_explicit_mcp_binary_name(name: &str) -> bool {
    name == "mcp"
        || name == "fastmcp"
        || name == "mcp-proxy"
        || name.starts_with("mcp-")
        || name.starts_with("mcp_")
        || name.ends_with("-mcp")
        || name.ends_with("_mcp")
        || name.ends_with("-mcp-server")
}

fn is_script_or_pkg_runtime(name: &str) -> bool {
    matches!(
        name,
        "node"
            | "npx"
            | "bun"
            | "bunx"
            | "deno"
            | "python"
            | "python3"
            | "uv"
            | "uvx"
            | "pipx"
            | "tsx"
            | "ts-node"
            | "npm"
            | "pnpm"
            | "yarn"
            | "ruby"
            | "perl"
            | "java"
            | "go"
            | "codex"
            | "claude"
    ) || name.starts_with("python3.")
        || name.starts_with("python2.")
}

fn has_explicit_mcp_arg(cmd_lower: &str) -> bool {
    cmd_lower.split_whitespace().any(|raw_tok| {
        let tok = raw_tok.trim_matches(|c| matches!(c, '\'' | '"' | ';' | ',' | ')' | '('));
        if tok.is_empty() {
            return false;
        }
        if tok.starts_with("@modelcontextprotocol/") || tok.contains("/@modelcontextprotocol/") {
            return true;
        }
        let base = tok.rsplit('/').next().unwrap_or(tok);
        let base_no_ext = base
            .strip_suffix(".js")
            .or_else(|| base.strip_suffix(".mjs"))
            .or_else(|| base.strip_suffix(".cjs"))
            .or_else(|| base.strip_suffix(".ts"))
            .or_else(|| base.strip_suffix(".py"))
            .unwrap_or(base);
        base_no_ext.contains("mcp-server")
            || base_no_ext.contains("mcp_server")
            || base_no_ext.contains("modelcontextprotocol")
            || base_no_ext == "fastmcp"
            || base_no_ext.starts_with("fastmcp.")
            || base_no_ext == "mcp-proxy"
            || base_no_ext.starts_with("mcp-proxy-")
    })
}

fn has_cli_flag(cmd_lower: &str, flag: &str) -> bool {
    cmd_lower
        .split_whitespace()
        .any(|tok| tok == flag || tok.starts_with(&format!("{flag}=")))
}

fn has_explicit_headless_driver_arg(cmd_lower: &str) -> bool {
    cmd_lower.split_whitespace().any(|tok| {
        let base = tok.rsplit('/').next().unwrap_or(tok);
        matches!(base, "chrome-headless-shell" | "chromedriver" | "geckodriver")
    })
}

fn is_orphan_process_candidate_with_exe(
    pid: u32,
    ppid: u32,
    name: &str,
    cmd: &str,
    exe: Option<&Path>,
) -> Option<&'static str> {
    is_orphan_process_candidate_detailed(pid, ppid, name, cmd, exe, None)
}

pub(crate) fn is_orphan_process_candidate_detailed(
    pid: u32,
    ppid: u32,
    name: &str,
    cmd: &str,
    exe: Option<&Path>,
    raw_argv0: Option<&str>,
) -> Option<&'static str> {
    if pid <= 1 || pid == std::process::id() || ppid != 1 {
        return None;
    }

    if exe.is_some_and(is_system_exe_path) {
        return None;
    }

    let n = name.trim().to_ascii_lowercase();
    let c = cmd.trim().to_ascii_lowercase();

    if c.starts_with("/system/")
        || c.starts_with("/usr/libexec/")
        || c.starts_with("/usr/sbin/")
        || c.starts_with("/sbin/")
    {
        return None;
    }

    if matches!(
        n.as_str(),
        "launchd"
            | "kernel_task"
            | "windowserver"
            | "controlcenter"
            | "controlce"
            | "loginwindow"
            | "dock"
            | "finder"
            | "spotlight"
            | "mds"
            | "mds_stores"
            | "mdnsresponder"
            | "syslogd"
            | "notifyd"
            | "cfprefsd"
            | "distnoted"
            | "trustd"
            | "securityd"
            | "sshd"
            | "ardagent"
            | "rapportd"
            | "sharingd"
            | "airplayxpchelper"
            | "bluetoothd"
            | "coreaudiod"
            | "usbd"
            | "bird"
            | "cloudd"
            | "coreservicesd"
            | "iconservicesagent"
            | "useractivityd"
            | "cursoruiviewservice"
    ) {
        return None;
    }

    if matches!(
        n.as_str(),
        "zsh"
            | "-zsh"
            | "bash"
            | "-bash"
            | "sh"
            | "-sh"
            | "fish"
            | "-fish"
            | "nu"
            | "pwsh"
            | "tcsh"
            | "csh"
            | "dash"
            | "login"
            | "terminal"
            | "iterm2"
            | "itermserver"
            | "warp"
            | "ghostty"
            | "alacritty"
            | "kitty"
            | "wezterm"
            | "wezterm-gui"
            | "hyper"
    ) {
        return None;
    }

    // Protect Cage itself without substring-matching "cage" on arbitrary cmd flags/markers
    if n == "cage"
        || n == "cage-desktop"
        || c.contains("/cage ")
        || c.ends_with("/cage")
        || c.contains("cage-cli")
        || c.contains("cage-desktop")
        || c.contains("cage.app")
    {
        return None;
    }

    // Unconditionally protect macOS XPC services and app extensions (launched on demand by launchd)
    if c.contains(".xpc/") || c.contains("/contents/xpcservices/") || c.contains(".appex/") {
        return None;
    }

    let exe_lower = exe.map(|p| p.to_string_lossy().to_ascii_lowercase());
    let argv0_owned = raw_argv0.map(|s| s.trim().to_ascii_lowercase());
    let argv0 = argv0_owned
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| c.split_whitespace().next().unwrap_or(""));
    let exe_path_ref = exe_lower.as_deref().unwrap_or(argv0);
    let exe_base = exe_path_ref.rsplit('/').next().unwrap_or(exe_path_ref);

    let is_explicit_mcp_bin =
        is_explicit_mcp_binary_name(&n) || is_explicit_mcp_binary_name(exe_base);

    // Protect active desktop GUI app main processes; never let arbitrary argv substrings
    // (e.g. a workspace directory named "my-mcp-server") bypass .app/Contents/MacOS protection.
    let is_app_bundle_exe = exe_path_ref.contains(".app/contents/macos/")
        || (exe_lower.is_none() && c.contains(".app/contents/macos/"));
    let is_framework_python_app = exe_path_ref.contains("python.app/contents/macos/python");

    if is_app_bundle_exe && !is_framework_python_app {
        let is_headless_app_helper = n.contains("headless")
            || exe_base.contains("chrome-headless-shell")
            || exe_base.contains("chromedriver")
            || n.contains("language_server")
            || exe_base.contains("language_server")
            || is_explicit_mcp_bin
            || ((n.contains("chrome")
                || n.contains("chromium")
                || exe_path_ref.contains("chromium")
                || exe_path_ref.contains("ms-playwright"))
                && has_cli_flag(&c, "--headless"));
        if !is_headless_app_helper {
            return None;
        }
    }

    let is_runtime = is_script_or_pkg_runtime(&n) || is_script_or_pkg_runtime(exe_base);
    let is_explicit_mcp = is_explicit_mcp_bin || (is_runtime && has_explicit_mcp_arg(&c));

    if is_explicit_mcp {
        return Some("MCP Server");
    }

    let is_headless_driver_exe = n.contains("chrome-headless-shell")
        || exe_base.contains("chrome-headless-shell")
        || n.contains("chromedriver")
        || exe_base.contains("chromedriver")
        || n.contains("geckodriver")
        || exe_base.contains("geckodriver");
    let is_browser_bin = n.contains("chrome")
        || n.contains("chromium")
        || exe_base.contains("chrome")
        || exe_base.contains("chromium")
        || exe_path_ref.contains("/ms-playwright/")
        || exe_path_ref.contains("/puppeteer/");

    if is_headless_driver_exe
        || (is_runtime && has_explicit_headless_driver_arg(&c))
        || (is_browser_bin
            && (has_cli_flag(&c, "--headless")
                || has_cli_flag(&c, "--remote-debugging-port")
                || exe_path_ref.contains("/ms-playwright/")
                || exe_path_ref.contains("/puppeteer/")))
    {
        return Some("Headless Browser");
    }

    let is_codex_bin = n == "codex" || exe_base == "codex";
    let has_codex_subcmd = c
        .split_whitespace()
        .any(|tok| matches!(tok, "mcp-server" | "app-server"));

    if n.contains("language_server")
        || exe_base.contains("language_server")
        || (is_runtime && c.contains("@anthropic-ai/claude-code") && c.contains("--output-format"))
        || ((is_codex_bin || (is_runtime && c.contains("codex"))) && has_codex_subcmd)
    {
        return Some("Agent Helper");
    }

    None
}

fn format_cmd(proc_info: &sysinfo::Process) -> String {
    proc_info
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_orphan_cmd(raw: &str) -> String {
    let redacted = crate::guard::redact_secrets_in_text(raw);
    const MAX_LEN: usize = 512;
    if redacted.chars().count() <= MAX_LEN {
        redacted
    } else {
        let mut s: String = redacted.chars().take(MAX_LEN - 1).collect();
        s.push('…');
        s
    }
}

fn is_owned_by_current_user(proc_info: &sysinfo::Process) -> bool {
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        proc_info.user_id().map(|uid| **uid == euid).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = proc_info;
        true
    }
}

fn orphan_refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .with_memory()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always)
        .with_user(UpdateKind::Always)
}

static ORPHANS_CACHE: crate::cache::SingleFlightTtlCache<Vec<OrphanProcess>> =
    crate::cache::SingleFlightTtlCache::new();

pub fn invalidate_orphans_cache() {
    ORPHANS_CACHE.invalidate();
}

/// Cached single-flight orphan scan sharing results across concurrent Overview/Popover/Watcher calls.
pub fn scan_orphan_processes_cached(ttl: Duration) -> Vec<OrphanProcess> {
    (*ORPHANS_CACHE.get_or_load(ttl, false, scan_orphan_processes)).clone()
}

fn scan_orphan_processes_with_start_times() -> Vec<(OrphanProcess, u64)> {
    let mut sys = System::new();
    let refresh = orphan_refresh_kind();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    let ancestors = crate::ports::collect_ancestor_pids(&sys);

    let mut orphans = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if ancestors.contains(&pid_u32) || !is_owned_by_current_user(proc_info) {
            continue;
        }
        let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
        let name = proc_info.name().to_string_lossy().into_owned();
        let raw_cmd = format_cmd(proc_info);
        let argv0 = proc_info.cmd().first().map(|s| s.to_string_lossy());

        if let Some(category) = is_orphan_process_candidate_detailed(
            pid_u32,
            ppid,
            &name,
            &raw_cmd,
            proc_info.exe(),
            argv0.as_deref(),
        ) {
            orphans.push((
                OrphanProcess {
                    pid: pid_u32,
                    ppid,
                    name,
                    cmd: sanitize_orphan_cmd(&raw_cmd),
                    category: category.to_string(),
                    memory_kb: proc_info.memory() / 1024,
                    uptime_secs: proc_info.run_time(),
                },
                proc_info.start_time(),
            ));
        }
    }

    orphans.sort_by(|(a, _), (b, _)| b.memory_kb.cmp(&a.memory_kb).then_with(|| a.pid.cmp(&b.pid)));
    orphans
}

pub fn scan_orphan_processes() -> Vec<OrphanProcess> {
    scan_orphan_processes_with_start_times()
        .into_iter()
        .map(|(p, _)| p)
        .collect()
}

fn verify_orphan_identity(
    sys: &mut System,
    pid: u32,
    expected_start_time: u64,
    ancestors: &HashSet<u32>,
    refresh: ProcessRefreshKind,
) -> std::result::Result<(), &'static str> {
    if pid <= 1 || ancestors.contains(&pid) {
        return Err("refused: protected ancestor PID");
    }
    let sys_pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), true, refresh);
    let Some(proc_info) = sys.process(sys_pid) else {
        return Err("vanished before signal");
    };
    if matches!(proc_info.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
        return Err("vanished before signal");
    }
    if proc_info.start_time() != expected_start_time {
        return Err("refused: PID recycled before signal");
    }
    if !is_owned_by_current_user(proc_info) {
        return Err("refused: process owned by another user");
    }
    let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
    let name = proc_info.name().to_string_lossy().into_owned();
    let raw_cmd = format_cmd(proc_info);
    let argv0 = proc_info.cmd().first().map(|s| s.to_string_lossy());
    if is_orphan_process_candidate_detailed(
        pid,
        ppid,
        &name,
        &raw_cmd,
        proc_info.exe(),
        argv0.as_deref(),
    )
    .is_none()
    {
        return Err("refused: process changed state");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetLiveness {
    Alive,
    Exited,
    PermissionDenied,
}

fn check_target_liveness(
    sys: &mut System,
    pid: u32,
    expected_start_time: u64,
    refresh: ProcessRefreshKind,
) -> TargetLiveness {
    let sys_pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), true, refresh);
    match sys.process(sys_pid) {
        None => TargetLiveness::Exited,
        Some(proc_info) => {
            if matches!(proc_info.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
                return TargetLiveness::Exited;
            }
            if proc_info.start_time() != expected_start_time {
                // Original target exited and kernel recycled the PID.
                return TargetLiveness::Exited;
            }
            match send_signal_to_pid(pid, SignalKind::Probe) {
                SignalOutcome::NotFound => TargetLiveness::Exited,
                SignalOutcome::PermissionDenied => TargetLiveness::PermissionDenied,
                SignalOutcome::Sent | SignalOutcome::Failed(_) => TargetLiveness::Alive,
            }
        }
    }
}

pub fn cleanup_orphan_processes(
    pids: Option<Vec<u32>>,
    dry_run: bool,
) -> Result<OrphanCleanupResult> {
    let mut skipped: Vec<OrphanSkippedEntry> = Vec::new();
    let targets_with_start: Vec<(OrphanProcess, u64)>;
    let inspected: usize;

    let refresh = orphan_refresh_kind();
    let mut sys = System::new();
    let ancestors: HashSet<u32>;

    if let Some(pid_list) = pids {
        let mut unique_pids = Vec::new();
        let mut seen = HashSet::new();
        for p in pid_list {
            if seen.insert(p) {
                unique_pids.push(p);
            }
        }
        inspected = unique_pids.len();

        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
        ancestors = crate::ports::collect_ancestor_pids(&sys);

        let candidate_sys_pids: Vec<Pid> = unique_pids
            .iter()
            .copied()
            .filter(|&pid| pid > 1 && !ancestors.contains(&pid))
            .map(Pid::from_u32)
            .collect();
        if !candidate_sys_pids.is_empty() {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&candidate_sys_pids),
                true,
                refresh,
            );
        }

        let mut selected = Vec::new();
        for pid in unique_pids {
            if pid <= 1 || ancestors.contains(&pid) {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: protected PID".into(),
                });
                continue;
            }
            let Some(proc_info) = sys.process(Pid::from_u32(pid)) else {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "not found: process does not exist".into(),
                });
                continue;
            };
            if !is_owned_by_current_user(proc_info) {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: process owned by another user".into(),
                });
                continue;
            }
            let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
            let name = proc_info.name().to_string_lossy().into_owned();
            let raw_cmd = format_cmd(proc_info);
            let argv0 = proc_info.cmd().first().map(|s| s.to_string_lossy());
            let Some(category) = is_orphan_process_candidate_detailed(
                pid,
                ppid,
                &name,
                &raw_cmd,
                proc_info.exe(),
                argv0.as_deref(),
            ) else {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: not an orphan process".into(),
                });
                continue;
            };
            selected.push((
                OrphanProcess {
                    pid,
                    ppid,
                    name,
                    cmd: sanitize_orphan_cmd(&raw_cmd),
                    category: category.to_string(),
                    memory_kb: proc_info.memory() / 1024,
                    uptime_secs: proc_info.run_time(),
                },
                proc_info.start_time(),
            ));
        }
        targets_with_start = selected;
    } else {
        targets_with_start = scan_orphan_processes_with_start_times();
        inspected = targets_with_start.len();
        if !dry_run && !targets_with_start.is_empty() {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing(),
            );
            ancestors = crate::ports::collect_ancestor_pids(&sys);
        } else {
            ancestors = HashSet::new();
        }
    }

    let targets: Vec<OrphanProcess> = targets_with_start.iter().map(|(p, _)| p.clone()).collect();

    if dry_run {
        let message = if targets.is_empty() {
            "未发现可清理的孤儿进程".to_string()
        } else {
            format!("演练预览：将清理 {} 个孤儿进程", targets.len())
        };
        return Ok(OrphanCleanupResult {
            dry_run: true,
            inspected,
            targets,
            killed_pids: Vec::new(),
            skipped,
            message,
        });
    }

    let mut killed_pids = Vec::new();
    let mut pending_term: Vec<(u32, u64)> = Vec::new();
    for (t, expected_start_time) in &targets_with_start {
        if let Err(reason) =
            verify_orphan_identity(&mut sys, t.pid, *expected_start_time, &ancestors, refresh)
        {
            skipped.push(OrphanSkippedEntry {
                pid: t.pid,
                reason: reason.into(),
            });
            continue;
        }

        match send_signal_to_pid(t.pid, SignalKind::Term) {
            SignalOutcome::Sent => pending_term.push((t.pid, *expected_start_time)),
            SignalOutcome::NotFound => skipped.push(OrphanSkippedEntry {
                pid: t.pid,
                reason: "vanished before signal".into(),
            }),
            SignalOutcome::PermissionDenied => skipped.push(OrphanSkippedEntry {
                pid: t.pid,
                reason: "refused: permission denied".into(),
            }),
            SignalOutcome::Failed(code) => skipped.push(OrphanSkippedEntry {
                pid: t.pid,
                reason: format!("SIGTERM failed (errno {code})"),
            }),
        }
    }

    let liveness_refresh = ProcessRefreshKind::nothing();
    for _ in 0..12 {
        if pending_term.is_empty() {
            break;
        }
        let mut still_alive = Vec::new();
        for (pid, expected_start_time) in pending_term {
            match check_target_liveness(&mut sys, pid, expected_start_time, liveness_refresh) {
                TargetLiveness::Exited => killed_pids.push(pid),
                TargetLiveness::PermissionDenied => skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: permission denied".into(),
                }),
                TargetLiveness::Alive => still_alive.push((pid, expected_start_time)),
            }
        }
        pending_term = still_alive;
        if !pending_term.is_empty() {
            thread::sleep(Duration::from_millis(50));
        }
    }

    let mut pending_kill: Vec<(u32, u64)> = Vec::new();
    for (pid, expected_start_time) in pending_term {
        if let Err(reason) =
            verify_orphan_identity(&mut sys, pid, expected_start_time, &ancestors, refresh)
        {
            if reason == "vanished before signal"
                || reason == "refused: PID recycled before signal"
            {
                killed_pids.push(pid);
            } else {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: reason.into(),
                });
            }
            continue;
        }
        match send_signal_to_pid(pid, SignalKind::Kill) {
            SignalOutcome::Sent => pending_kill.push((pid, expected_start_time)),
            SignalOutcome::NotFound => killed_pids.push(pid),
            SignalOutcome::PermissionDenied => skipped.push(OrphanSkippedEntry {
                pid,
                reason: "refused: permission denied".into(),
            }),
            SignalOutcome::Failed(code) => skipped.push(OrphanSkippedEntry {
                pid,
                reason: format!("SIGKILL failed (errno {code})"),
            }),
        }
    }

    if !pending_kill.is_empty() {
        thread::sleep(Duration::from_millis(100));
        for (pid, expected_start_time) in pending_kill {
            match check_target_liveness(&mut sys, pid, expected_start_time, liveness_refresh) {
                TargetLiveness::Exited => killed_pids.push(pid),
                TargetLiveness::PermissionDenied => skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: permission denied".into(),
                }),
                TargetLiveness::Alive => skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "process survived SIGKILL".into(),
                }),
            }
        }
    }

    let message = if killed_pids.is_empty() && targets.is_empty() {
        "未发现可清理的孤儿进程".to_string()
    } else if skipped.is_empty() {
        format!("已清理 {} 个孤儿进程", killed_pids.len())
    } else {
        format!(
            "已清理 {} 个孤儿进程 · 跳过 {} 个",
            killed_pids.len(),
            skipped.len()
        )
    };

    invalidate_orphans_cache();

    Ok(OrphanCleanupResult {
        dry_run: false,
        inspected,
        targets,
        killed_pids,
        skipped,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_system_shells_gui_apps_and_cage() {
        assert_eq!(is_orphan_process_candidate(1, 1, "launchd", "/sbin/launchd"), None);
        assert_eq!(
            is_orphan_process_candidate(std::process::id(), 1, "python3", "mcp-server"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(500, 200, "node", "npx @modelcontextprotocol/server"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(501, 1, "WindowServer", "/System/Library/WindowServer"),
            None
        );
        assert_eq!(is_orphan_process_candidate(502, 1, "zsh", "-zsh"), None);
        assert_eq!(
            is_orphan_process_candidate(503, 1, "iTerm2", "/Applications/iTerm.app/Contents/MacOS/iTerm2"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(504, 1, "Cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(505, 1, "cage", "/usr/local/bin/cage orphans"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(506, 1, "cage-desktop", "/Applications/Cage.app/Contents/MacOS/cage-desktop"),
            None
        );
    }

    #[test]
    fn detects_mcp_headless_browser_and_agent_helper_orphans() {
        assert_eq!(
            is_orphan_process_candidate(
                1001,
                1,
                "python3",
                "python3 -c import time mcp-server cage-e2e-orphan-1234"
            ),
            Some("MCP Server")
        );
        assert_eq!(
            is_orphan_process_candidate(
                1002,
                1,
                "chrome-headless-shell",
                "/Users/dev/.cache/ms-playwright/chrome-headless-shell --headless"
            ),
            Some("Headless Browser")
        );
        assert_eq!(
            is_orphan_process_candidate(
                1003,
                1,
                "language_server_macos_arm",
                "/Applications/Antigravity.app/Contents/MacOS/language_server_macos_arm"
            ),
            Some("Agent Helper")
        );
        assert_eq!(
            is_orphan_process_candidate(
                1004,
                1,
                "node",
                "node /usr/local/bin/codex app-server"
            ),
            Some("Agent Helper")
        );
    }

    #[test]
    fn protects_xpc_services_appex_and_non_mcp_app_helpers() {
        // Real macOS XPC service launched by launchd (ppid == 1) with "Mcp" in its name
        assert_eq!(
            is_orphan_process_candidate(
                37105,
                1,
                "McpService",
                "/Applications/Lark.app/Contents/XPCServices/McpService.xpc/Contents/MacOS/McpService"
            ),
            None
        );
        // Standalone McpService binary or .appex extension must not match broad "mcp"
        assert_eq!(
            is_orphan_process_candidate(37106, 1, "McpService", "/usr/local/bin/McpService"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(
                37107,
                1,
                "WidgetExtension",
                "/Applications/Foo.app/Contents/PlugIns/Widget.appex/Contents/MacOS/WidgetExtension"
            ),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(
                37108,
                1,
                "AppMcpHelper",
                "/Applications/Foo.app/Contents/MacOS/AppMcpHelper"
            ),
            None
        );

        // Explicit MCP servers with ppid == 1 must still be detected
        assert_eq!(
            is_orphan_process_candidate(
                37109,
                1,
                "node",
                "npx @modelcontextprotocol/server-filesystem /tmp"
            ),
            Some("MCP Server")
        );
        assert_eq!(
            is_orphan_process_candidate(37110, 1, "uvx", "uvx mcp-server-fetch"),
            Some("MCP Server")
        );
        assert_eq!(
            is_orphan_process_candidate(37111, 1, "mcp-proxy", "mcp-proxy --port 8080"),
            Some("MCP Server")
        );
    }

    #[test]
    fn protects_gui_apps_and_non_runtimes_opening_mcp_named_paths() {
        // GUI app whose argument mentions an mcp-server directory must NEVER be killed.
        assert_eq!(
            is_orphan_process_candidate_with_exe(
                37201,
                1,
                "Cursor",
                "/Applications/Cursor.app/Contents/MacOS/Cursor /Users/dev/my-mcp-server",
                Some(Path::new("/Applications/Cursor.app/Contents/MacOS/Cursor")),
            ),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(
                37202,
                1,
                "Cursor",
                "/Applications/Cursor.app/Contents/MacOS/Cursor /Users/dev/fastmcp",
            ),
            None
        );
        // Non-runtime CLI tool inspecting an mcp-server file must not be classified as MCP Server.
        assert_eq!(
            is_orphan_process_candidate(
                37203,
                1,
                "vim",
                "vim /Users/dev/my-mcp-server/README.md",
            ),
            None
        );
        // System binary exe must always be rejected even if cmd looks suspicious.
        assert_eq!(
            is_orphan_process_candidate_with_exe(
                37204,
                1,
                "python3",
                "python3 mcp-server",
                Some(Path::new("/usr/libexec/some-daemon")),
            ),
            None
        );
        // Framework Python.app runtime running an explicit mcp-server must still be detected.
        assert_eq!(
            is_orphan_process_candidate_with_exe(
                37205,
                1,
                "Python",
                "/opt/homebrew/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python -c mcp-server",
                Some(Path::new(
                    "/opt/homebrew/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python"
                )),
            ),
            Some("MCP Server")
        );
    }

    #[test]
    fn redacts_and_truncates_orphan_cmd() {
        let secret = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let long_pad = "x".repeat(700);
        let raw = format!("node mcp-server --token={secret} --pad={long_pad}");
        let out = sanitize_orphan_cmd(&raw);
        assert!(!out.contains(&secret));
        assert!(out.chars().count() <= 512);
    }

    #[test]
    fn cleanup_refuses_protected_and_missing_pids() {
        let res = cleanup_orphan_processes(Some(vec![1, std::process::id(), 999_999_999]), false)
            .unwrap();
        assert!(res.targets.is_empty());
        assert!(res.killed_pids.is_empty());
        assert_eq!(res.skipped.len(), 3);
        assert!(res.skipped[0].reason.contains("protected"));
        assert!(res.skipped[1].reason.contains("protected"));
        assert!(res.skipped[2].reason.contains("not found"));
    }

    #[test]
    fn phase8_orphans_rejects_tautology_false_positives_and_handles_spaces_in_argv0() {
        assert_eq!(
            is_orphan_process_candidate(41001, 1, "postgres", "postgres -D /Users/dev/puppeteer/data"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(41002, 1, "redis-server", "redis-server --dir /tmp/ms-playwright"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(41003, 1, "tail", "tail -f /tmp/language_server_debug.log"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(41004, 1, "vim", "vim /Users/dev/chromedriver/README.md"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(41005, 1, "vim", "vim /Users/dev/codex/app-server.rs"),
            None
        );
        assert_eq!(
            is_orphan_process_candidate_detailed(
                41006,
                1,
                "mcp-server",
                "/Users/Jane Doe/bin/mcp-server --stdio",
                None,
                Some("/Users/Jane Doe/bin/mcp-server"),
            ),
            Some("MCP Server")
        );
        assert_eq!(
            is_orphan_process_candidate(
                41007,
                1,
                "python3",
                "python3 -c sleep 120 chrome-headless-shell nonce",
            ),
            Some("Headless Browser")
        );
        assert_eq!(
            is_orphan_process_candidate(
                41008,
                1,
                "python3",
                "python3 /Users/dev/chrome-headless-shell/app.py",
            ),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(
                41009,
                1,
                "python3",
                "python3 /Users/dev/my-mcp-server/web.py",
            ),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(
                41010,
                1,
                "node",
                "node /Users/dev/fastmcp/src/server.js",
            ),
            None
        );
        assert_eq!(
            is_orphan_process_candidate(
                41011,
                1,
                "node",
                "node /Users/dev/node_modules/@modelcontextprotocol/server-github/dist/index.js",
            ),
            Some("MCP Server")
        );
    }
}
