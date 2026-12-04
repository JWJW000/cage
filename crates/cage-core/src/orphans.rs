use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::process::Command;
use std::thread;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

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
    if pid <= 1 || pid == std::process::id() || ppid != 1 {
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

    let is_explicit_mcp = c.contains("mcp-server")
        || c.contains("mcp_server")
        || c.contains("@modelcontextprotocol")
        || c.contains("modelcontextprotocol")
        || c.contains("fastmcp")
        || c.contains("mcp-proxy")
        || n == "mcp"
        || n.starts_with("mcp-")
        || n.starts_with("mcp_")
        || n.ends_with("-mcp")
        || n.ends_with("_mcp")
        || n.ends_with("-mcp-server");

    // Protect active desktop GUI app main processes unless headless/MCP/language_server helper
    if c.contains(".app/contents/macos/")
        && !(n.contains("headless")
            || c.contains("chrome-headless-shell")
            || c.contains("--headless")
            || c.contains("chromedriver")
            || c.contains("language_server")
            || is_explicit_mcp)
    {
        return None;
    }

    if is_explicit_mcp {
        return Some("MCP Server");
    }

    if n.contains("chrome-headless-shell")
        || c.contains("chrome-headless-shell")
        || n.contains("chromedriver")
        || c.contains("chromedriver")
        || n.contains("geckodriver")
        || ((n.contains("chrome")
            || n.contains("chromium")
            || c.contains("chromium")
            || c.contains("ms-playwright")
            || c.contains("puppeteer"))
            && (c.contains("--headless")
                || c.contains("--remote-debugging-port")
                || c.contains("playwright")
                || c.contains("puppeteer")))
    {
        return Some("Headless Browser");
    }

    if n.contains("language_server")
        || c.contains("language_server_")
        || (c.contains("@anthropic-ai/claude-code") && c.contains("--output-format"))
        || (c.contains("codex") && (c.contains("mcp-server") || c.contains("app-server")))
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

static ORPHANS_CACHE: crate::cache::SingleFlightTtlCache<Vec<OrphanProcess>> =
    crate::cache::SingleFlightTtlCache::new();

pub fn invalidate_orphans_cache() {
    ORPHANS_CACHE.invalidate();
}

/// Cached single-flight orphan scan sharing results across concurrent Overview/Popover/Watcher calls.
pub fn scan_orphan_processes_cached(ttl: Duration) -> Vec<OrphanProcess> {
    (*ORPHANS_CACHE.get_or_load(ttl, false, scan_orphan_processes)).clone()
}

pub fn scan_orphan_processes() -> Vec<OrphanProcess> {
    let mut sys = System::new();
    let refresh = ProcessRefreshKind::nothing()
        .with_memory()
        .with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

    let mut orphans = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let pid_u32 = pid.as_u32();
        let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
        let name = proc_info.name().to_string_lossy().into_owned();
        let cmd = format_cmd(proc_info);

        if let Some(category) = is_orphan_process_candidate(pid_u32, ppid, &name, &cmd) {
            orphans.push(OrphanProcess {
                pid: pid_u32,
                ppid,
                name,
                cmd,
                category: category.to_string(),
                memory_kb: proc_info.memory() / 1024,
                uptime_secs: proc_info.run_time(),
            });
        }
    }

    orphans.sort_by(|a, b| b.memory_kb.cmp(&a.memory_kb).then_with(|| a.pid.cmp(&b.pid)));
    orphans
}

fn is_pid_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn cleanup_orphan_processes(
    pids: Option<Vec<u32>>,
    dry_run: bool,
) -> Result<OrphanCleanupResult> {
    let mut skipped: Vec<OrphanSkippedEntry> = Vec::new();
    let targets: Vec<OrphanProcess>;
    let inspected: usize;

    let refresh = ProcessRefreshKind::nothing()
        .with_memory()
        .with_cmd(UpdateKind::Always);

    if let Some(pid_list) = pids {
        let mut unique_pids = Vec::new();
        let mut seen = HashSet::new();
        for p in pid_list {
            if seen.insert(p) {
                unique_pids.push(p);
            }
        }
        inspected = unique_pids.len();

        let mut sys = System::new();
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

        let mut selected = Vec::new();
        for pid in unique_pids {
            if pid <= 1 || pid == std::process::id() {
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
            let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
            let name = proc_info.name().to_string_lossy().into_owned();
            let cmd = format_cmd(proc_info);
            let Some(category) = is_orphan_process_candidate(pid, ppid, &name, &cmd) else {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: not an orphan process".into(),
                });
                continue;
            };
            selected.push(OrphanProcess {
                pid,
                ppid,
                name,
                cmd,
                category: category.to_string(),
                memory_kb: proc_info.memory() / 1024,
                uptime_secs: proc_info.run_time(),
            });
        }
        targets = selected;
    } else {
        targets = scan_orphan_processes();
        inspected = targets.len();
    }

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
    let mut sys = System::new();
    for t in &targets {
        // Re-verify right before signaling
        let sys_pid = Pid::from_u32(t.pid);
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), true, refresh);
        let Some(proc_info) = sys.process(sys_pid) else {
            skipped.push(OrphanSkippedEntry {
                pid: t.pid,
                reason: "vanished before signal".into(),
            });
            continue;
        };
        let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
        let name = proc_info.name().to_string_lossy().into_owned();
        let cmd = format_cmd(proc_info);
        if is_orphan_process_candidate(t.pid, ppid, &name, &cmd).is_none() {
            skipped.push(OrphanSkippedEntry {
                pid: t.pid,
                reason: "refused: process changed state".into(),
            });
            continue;
        }

        let pid_str = t.pid.to_string();
        let _ = Command::new("kill").args(["-TERM", &pid_str]).output();

        let mut exited = false;
        for _ in 0..12 {
            if !is_pid_alive(t.pid) {
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        if !exited {
            let _ = Command::new("kill").args(["-KILL", &pid_str]).output();
            thread::sleep(Duration::from_millis(100));
        }

        if !is_pid_alive(t.pid) {
            killed_pids.push(t.pid);
        } else {
            skipped.push(OrphanSkippedEntry {
                pid: t.pid,
                reason: "process survived SIGKILL".into(),
            });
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
}
