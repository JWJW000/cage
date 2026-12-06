use std::path::Path;

pub(super) fn sanitize_port_command(raw_cmd: &str) -> String {
    let redacted = crate::guard::redact_secrets_in_text(raw_cmd);
    truncate_cmd(&redacted, 140)
}

pub(crate) fn is_system_exe_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.starts_with("/system/")
        || lower.starts_with("/usr/libexec/")
        || lower.starts_with("/usr/sbin/")
        || lower.starts_with("/sbin/")
}

pub(crate) fn is_self_or_cage_process(pid: u32, name: &str, cmd: &str, exe: Option<&Path>) -> bool {
    if pid == std::process::id() {
        return true;
    }
    let name_lower = name.trim().to_ascii_lowercase();
    if matches!(name_lower.as_str(), "cage" | "cage-desktop") {
        return true;
    }
    if let Some(exe_name) = exe
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
    {
        if matches!(exe_name.as_str(), "cage" | "cage-desktop") {
            return true;
        }
    }
    let cmd_lower = cmd.to_ascii_lowercase();
    cmd_lower.contains("cage.app/contents/macos/cage-desktop")
}

pub fn is_protected_system_process(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "launchd"
            | "kernel_task"
            | "windowserver"
            | "controlcenter"
            | "controlce"
            | "ardagent"
            | "rapportd"
            | "sharingd"
            | "airplayxpchelper"
            | "mdnsresponder"
            | "sshd"
            | "loginwindow"
    )
}


pub(super) fn detect_git_repo_name(cwd: &str) -> Option<String> {
    let mut cur: Option<&Path> = Some(Path::new(cwd));
    let mut depth = 0;
    while let Some(dir) = cur {
        if depth > 6 {
            break;
        }
        if dir.join(".git").exists() {
            return dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());
        }
        cur = dir.parent();
        depth += 1;
    }
    None
}

fn has_cmd_token(cmd_lower: &str, expected: &str) -> bool {
    cmd_lower.split_whitespace().any(|tok| {
        let base = tok.rsplit('/').next().unwrap_or(tok);
        base == expected
    })
}

#[cfg(test)]
pub(crate) fn classify_process(proc_name: &str, cmd: &str, port: u16) -> (String, bool) {
    classify_process_with_sys(proc_name, cmd, port, false)
}

pub(crate) fn classify_process_with_sys(
    proc_name: &str,
    cmd: &str,
    port: u16,
    exe_is_system: bool,
) -> (String, bool) {
    let p = proc_name.to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();

    if exe_is_system
        || is_protected_system_process(&p)
        || c.starts_with("/system/")
        || c.starts_with("/usr/libexec/")
        || c.starts_with("/usr/sbin/")
        || c.starts_with("/sbin/")
        || c.contains(".xpc/")
        || c.contains("/contents/xpcservices/")
        || c.contains(".appex/")
    {
        return ("macOS System".to_string(), false);
    }
    if p.contains("clash") || p.contains("mihomo") || p.contains("sing-box") || p.contains("v2ray") {
        return ("Local Proxy".to_string(), false);
    }
    if p.contains("antigravity")
        || p.contains("cursor")
        || p.contains("claude")
        || p == "code"
        || p.contains("code helper")
        || p.contains("language_server")
    {
        return ("AI/IDE Helper".to_string(), false);
    }
    let is_runtime = matches!(
        p.as_str(),
        "node" | "bun" | "deno" | "npx" | "npm" | "pnpm" | "yarn" | "uv" | "uvx"
    ) || p.starts_with("python");
    if p.starts_with("mcp-")
        || p.ends_with("-mcp")
        || p == "fastmcp"
        || c.contains("mcp-server")
        || c.contains("mcp_server")
        || c.contains("fastmcp")
        || c.contains("mcp-proxy")
        || c.contains("@modelcontextprotocol/")
        || (is_runtime && (c.contains("mcp") || p.contains("mcp")))
    {
        return ("MCP Server".to_string(), true);
    }
    if c.contains("next-server") || c.contains("next dev") || c.contains(".bin/next") {
        return ("Next.js".to_string(), true);
    }
    if c.contains("vite") {
        return ("Vite".to_string(), true);
    }
    if c.contains("nuxt") {
        return ("Nuxt".to_string(), true);
    }
    if c.contains("astro") {
        return ("Astro".to_string(), true);
    }
    if c.contains("storybook") {
        return ("Storybook".to_string(), true);
    }
    if c.contains("uvicorn") || c.contains("fastapi") {
        return ("FastAPI/Uvicorn".to_string(), true);
    }
    if c.contains("manage.py") || c.contains("django") {
        return ("Django".to_string(), true);
    }
    if c.contains("flask") {
        return ("Flask".to_string(), true);
    }
    if p.starts_with("python") || p == "uv" || p == "uvx" {
        return ("Python".to_string(), true);
    }
    if p == "node" || p == "bun" || p == "deno" || c.contains("tsx") || c.contains("ts-node") {
        let label = if p == "bun" {
            "Bun"
        } else if p == "deno" {
            "Deno"
        } else {
            "Node.js"
        };
        return (label.to_string(), true);
    }
    if p.contains("postgres") || port == 5432 {
        return ("PostgreSQL".to_string(), true);
    }
    if p.contains("redis") || port == 6379 {
        return ("Redis".to_string(), true);
    }
    if p.contains("mysqld") || port == 3306 {
        return ("MySQL".to_string(), true);
    }
    if p.contains("mongod") || port == 27017 {
        return ("MongoDB".to_string(), true);
    }
    if p.contains("docker") || p.contains("orbstack") || p.contains("colima") || p.contains("limactl") {
        return ("Container Runtime".to_string(), true);
    }
    if p.contains("ollama") || port == 11434 {
        return ("Ollama LLM".to_string(), true);
    }
    if p == "go" || c.contains("go-build") || p == "air" || has_cmd_token(&c, "air") {
        return ("Go".to_string(), true);
    }
    if c.contains("target/debug") || c.contains("target/release") || p == "cargo" {
        return ("Rust".to_string(), true);
    }
    if p == "ruby" || c.contains("rails") || c.contains("puma") {
        return ("Ruby/Rails".to_string(), true);
    }
    if p == "java" || c.contains("spring") || c.contains("gradle") {
        return ("Java/JVM".to_string(), true);
    }
    if p.contains("chrome") && port == 9222 {
        return ("Chrome DevTools".to_string(), true);
    }

    // Heuristic: common dev port ranges are likely developer workloads unless clearly system.
    let dev_port_hint = matches!(port, 3000..=3999 | 4000..=4999 | 5000..=5999 | 8000..=8999 | 9000..=9999);
    ("Other".to_string(), dev_port_hint)
}

pub(super) fn truncate_cmd(cmd: &str, max_len: usize) -> String {
    if cmd.chars().count() <= max_len {
        cmd.to_string()
    } else {
        let mut s: String = cmd.chars().take(max_len.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

