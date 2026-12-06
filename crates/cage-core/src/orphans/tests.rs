use super::classify::*;
use super::cleanup::*;
use std::path::Path;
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
    assert_eq!(
        is_orphan_process_candidate(
            37105,
            1,
            "McpService",
            "/Applications/Lark.app/Contents/XPCServices/McpService.xpc/Contents/MacOS/McpService"
        ),
        None
    );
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
    assert_eq!(
        is_orphan_process_candidate(
            37203,
            1,
            "vim",
            "vim /Users/dev/my-mcp-server/README.md",
        ),
        None
    );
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

#[test]
fn phase23_xpc_and_appex_exe_paths_are_unconditionally_protected() {
    assert_eq!(
        is_orphan_process_candidate_detailed(
            42001,
            1,
            "mcp-server",
            "mcp-server --stdio",
            Some(std::path::Path::new(
                "/Applications/Xcode.app/Contents/XPCServices/Foo.xpc/Contents/MacOS/mcp-server"
            )),
            Some("mcp-server"),
        ),
        None
    );
    assert_eq!(
        is_orphan_process_candidate_detailed(
            42002,
            1,
            "language_server",
            "language_server",
            Some(std::path::Path::new(
                "/Applications/Demo.app/Contents/PlugIns/Ext.appex/Contents/MacOS/language_server"
            )),
            Some("language_server"),
        ),
        None
    );
}
