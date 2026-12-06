use crate::ports::is_system_exe_path;
use std::path::Path;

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

pub(super) fn is_orphan_process_candidate_with_exe(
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

