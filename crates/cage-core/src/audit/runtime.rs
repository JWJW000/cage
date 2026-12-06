use super::{
    run_command_bounded_timeout, AuditFinding, DockerContainer, DockerSummary, LiveAiProcess,
    Severity,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

pub(super) fn inspect_live_ai_processes(
    home: Option<&Path>,
    findings: &mut Vec<AuditFinding>,
) -> Vec<LiveAiProcess> {
    let mut sys = System::new();
    let refresh = ProcessRefreshKind::nothing()
        .with_memory()
        .with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

    // First filter down to ONLY active AI/MCP processes so lsof never inspects 400 unrelated processes
    struct MatchedProc {
        pid: u32,
        name: String,
        kind: String,
        memory_bytes: u64,
        is_orphan: bool,
    }
    let mut matched = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let name = proc_info.name().to_string_lossy().into_owned();
        let cmd = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");

        if let Some(kind) = classify_ai_process(&name, &cmd) {
            let ppid = proc_info.parent().map(|pp| pp.as_u32()).unwrap_or(0);
            let is_orphan =
                crate::orphans::is_orphan_process_candidate(pid.as_u32(), ppid, &name, &cmd)
                    .is_some();
            matched.push(MatchedProc {
                pid: pid.as_u32(),
                name,
                kind,
                memory_bytes: proc_info.memory(),
                is_orphan,
            });
        }
    }

    if matched.is_empty() {
        return Vec::new();
    }

    let ai_pids: Vec<u32> = matched.iter().map(|m| m.pid).collect();
    // Fast numeric lsof (-nP) restricted strictly to AI PIDs (~12ms vs 650ms full reverse-DNS lsof)
    let established = collect_established_sockets_for_pids(&ai_pids);
    let mut ai_procs = Vec::with_capacity(matched.len());

    for m in matched {
        let endpoints = established.get(&m.pid).cloned().unwrap_or_default();
        ai_procs.push(LiveAiProcess {
            pid: m.pid,
            name: m.name,
            kind: m.kind,
            memory_bytes: m.memory_bytes,
            is_orphan: m.is_orphan,
            outbound_endpoints: endpoints,
            telemetry_flags: Vec::new(),
        });
    }

    ai_procs.sort_by_key(|a| std::cmp::Reverse(a.memory_bytes));
    if let Some(h) = home {
        audit_active_claude_telemetry(&ai_procs, h, findings);
    }
    ai_procs
}

fn audit_active_claude_telemetry(
    ai_procs: &[LiveAiProcess],
    home: &Path,
    findings: &mut Vec<AuditFinding>,
) {
    const MAX_TEL_CFG_BYTES: u64 = 256 * 1024;
    let dnt = std::env::var("DO_NOT_TRACK").unwrap_or_default();
    let claude_off = std::env::var("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").unwrap_or_default();

    let claude_settings = home.join(".claude").join("settings.json");
    if let Some(raw) = super::read_regular_file_capped(&claude_settings, MAX_TEL_CFG_BYTES) {
        let has_disable_in_cfg = raw.contains("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
            || raw.contains("DISABLE_TELEMETRY");
        let claude_active = ai_procs.iter().any(|p| p.kind.contains("Claude"));
        if claude_active && !has_disable_in_cfg && claude_off != "1" && dnt != "1" {
            findings.push(AuditFinding {
                id: "AUD-TEL-01".into(),
                category: "遥测外联".into(),
                severity: Severity::Low,
                title: "Claude Code 未显式关闭非必要遥测上报".into(),
                target: claude_settings.display().to_string(),
                detail: "当前进程活跃且未检测到 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 或 DISABLE_TELEMETRY=1。".into(),
                remediation: "在 ~/.claude/settings.json 的 env 中设置 DISABLE_TELEMETRY=1 或全局导出 DO_NOT_TRACK=1。".into(),
            });
        }
    }
}

pub(super) fn audit_static_telemetry_configs(home: &Path, findings: &mut Vec<AuditFinding>) {
    const MAX_TEL_CFG_BYTES: u64 = 256 * 1024;
    let cfg_candidates = [
        ("Claude Code", home.join(".claude").join("settings.json")),
        ("Codex CLI", home.join(".codex").join("config.toml")),
        ("Gemini CLI", home.join(".gemini").join("settings.json")),
        ("OpenCode", home.join(".config").join("opencode").join("opencode.json")),
    ];
    for (agent, path) in cfg_candidates {
        let Some(raw) = super::read_regular_file_capped(&path, MAX_TEL_CFG_BYTES) else {
            continue;
        };
        if let Some(vendor) = detect_telemetry_host(&raw) {
            findings.push(AuditFinding {
                id: "AUD-TEL-02".into(),
                category: "遥测外联".into(),
                severity: Severity::Medium,
                title: format!("{agent} 配置中包含第三方遥测地址 · {vendor}"),
                target: path.display().to_string(),
                detail: format!("在配置文件中检测到 {vendor} 遥测/上报端点引用。"),
                remediation: "如不需要诊断上报，请移除对应端点或启用离线隐私模式。".into(),
            });
        }
    }
}

pub fn classify_ai_process(name: &str, cmd: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();

    // Never flag cage itself or macOS built-in system frameworks (e.g. CursorUIViewService)
    if n == "cage"
        || c.contains("cage-cli")
        || n == "cursoruiviewservice"
        || c.starts_with("/system/library/")
    {
        return None;
    }
    if n.contains("antigravity") || c.contains("antigravity.app") {
        return Some("Antigravity".into());
    }
    if n.contains("claude") || c.contains("@anthropic-ai/claude-code") || c.contains("/claude ") {
        return Some("Claude Code / Desktop".into());
    }
    if n.contains("codex") || c.contains("/codex") {
        return Some("Codex CLI".into());
    }
    if n.contains("zcode") || c.contains("zcode.app") {
        return Some("ZCode".into());
    }
    if n.contains("opencode") || c.contains("opencode") {
        return Some("OpenCode".into());
    }
    if n.contains("alma") || c.contains("alma.app") {
        return Some("Alma".into());
    }
    if c.contains("deepseek harness") || n == "dsh" {
        return Some("DeepSeek Harness".into());
    }
    if c.contains("t3 code") || n.contains("t3code") {
        return Some("T3 Code".into());
    }
    if n.contains("workbuddy") || c.contains("workbuddy") {
        return Some("WorkBuddy AI".into());
    }
    if n.contains("openmausbot") || c.contains("openmausbot") {
        return Some("OpenMausBot".into());
    }
    if c.contains("orca.app") {
        return Some("Orca".into());
    }
    if n.contains("magpie") || c.contains("magpie.app") {
        return Some("Magpie".into());
    }
    if n.contains("cursor") {
        return Some("Cursor IDE".into());
    }
    if n.contains("windsurf") {
        return Some("Windsurf IDE".into());
    }
    if n.contains("trae") || c.contains("trae.app") {
        return Some("Trae IDE".into());
    }
    if n.contains("ollama") {
        return Some("Ollama Local LLM".into());
    }
    if c.contains("mcp-server") || c.contains("modelcontextprotocol") || n.contains("mcp") {
        return Some("MCP Server".into());
    }
    None
}

fn collect_established_sockets_for_pids(pids: &[u32]) -> HashMap<u32, Vec<String>> {
    if pids.is_empty() {
        return HashMap::new();
    }
    let pid_arg = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let mut map: HashMap<u32, HashSet<String>> = HashMap::new();
    let lsof_bin = if Path::new("/usr/sbin/lsof").is_file() {
        "/usr/sbin/lsof"
    } else {
        "lsof"
    };
    let (_, stdout_bytes, _) = match run_command_bounded_timeout(
        lsof_bin,
        &["-b", "-w", "-n", "-P", "-a", "-p", &pid_arg, "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn"],
        Duration::from_secs(5),
        2 * 1024 * 1024,
    ) {
        Ok(o) => o,
        Err(_) => return HashMap::new(),
    };

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let mut cur_pid: Option<u32> = None;

    for line in stdout.lines() {
        if let Some(p) = line.strip_prefix('p') {
            cur_pid = p.parse::<u32>().ok();
        } else if let Some(n) = line.strip_prefix('n') {
            if let Some(pid) = cur_pid {
                if let Some((_, remote)) = n.split_once("->") {
                    if !remote.starts_with("127.0.0.1") && !remote.starts_with("[::1]") && !remote.starts_with("localhost") {
                        map.entry(pid).or_default().insert(remote.to_string());
                    }
                }
            }
        }
    }

    map.into_iter()
        .map(|(k, v)| {
            let mut list: Vec<String> = v.into_iter().collect();
            list.sort();
            (k, list)
        })
        .collect()
}

pub(crate) fn detect_telemetry_host(endpoint: &str) -> Option<&'static str> {
    let e = endpoint.to_ascii_lowercase();
    if e.contains("posthog") {
        return Some("PostHog");
    }
    if e.contains("sentry.io") || e.contains("ingest.sentry") {
        return Some("Sentry");
    }
    if e.contains("mixpanel") {
        return Some("Mixpanel");
    }
    if e.contains("amplitude") {
        return Some("Amplitude");
    }
    if e.contains("segment.io") || e.contains("segment.com") {
        return Some("Segment");
    }
    if e.contains("datadoghq") {
        return Some("Datadog");
    }
    if e.contains("telemetry.") {
        return Some("Telemetry");
    }
    None
}

fn has_likely_local_docker_daemon(home_opt: Option<&Path>) -> bool {
    if std::env::var_os("DOCKER_HOST").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DOCKER_CONTEXT").is_some_and(|v| !v.is_empty())
    {
        return true;
    }
    for sock in ["/var/run/docker.sock", "/run/docker.sock"] {
        if Path::new(sock).exists() {
            return true;
        }
    }
    if let Some(home) = home_opt {
        for rel in [
            ".docker/run/docker.sock",
            ".orbstack/run/docker.sock",
            ".colima/default/docker.sock",
            ".rd/docker.sock",
            ".lima",
        ] {
            if home.join(rel).exists() {
                return true;
            }
        }
        let docker_cfg = home.join(".docker/config.json");
        if let Some(raw) = super::read_regular_file_capped(&docker_cfg, 64 * 1024) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if val
                    .get("currentContext")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .is_some_and(|c| !c.is_empty() && c != "default")
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(super) fn inspect_docker(
    home_opt: Option<&Path>,
    findings: &mut Vec<AuditFinding>,
) -> DockerSummary {
    if !has_likely_local_docker_daemon(home_opt) {
        return DockerSummary {
            available: false,
            running_containers: 0,
            stopped_containers: 0,
            containers: vec![],
        };
    }
    let (ok, stdout_bytes, _) = match run_command_bounded_timeout(
        "docker",
        &[
            "ps",
            "-a",
            "--format",
            "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}",
        ],
        Duration::from_secs(5),
        2 * 1024 * 1024,
    ) {
        Ok(res) if res.0 => res,
        _ => {
            return DockerSummary {
                available: false,
                running_containers: 0,
                stopped_containers: 0,
                containers: vec![],
            }
        }
    };
    let _ = ok;
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let mut running = 0usize;
    let mut stopped = 0usize;
    let mut containers = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let id = cols.first().copied().unwrap_or("").trim().to_string();
        let name = cols.get(1).copied().unwrap_or("").trim().to_string();
        let image = cols.get(2).copied().unwrap_or("").trim().to_string();
        let state = cols.get(3).copied().unwrap_or("").trim().to_string();
        let status = cols.get(4).copied().unwrap_or("").trim().to_string();
        let ports = cols.get(5).copied().unwrap_or("").trim().to_string();

        if state == "running" {
            running += 1;
        } else {
            stopped += 1;
        }
        containers.push(DockerContainer {
            id,
            name,
            image,
            state,
            status,
            ports,
        });
    }

    if stopped >= 5 {
        findings.push(AuditFinding {
            id: "AUD-DOCKER-01".into(),
            category: "容器空间".into(),
            severity: Severity::Low,
            title: format!("存在 {stopped} 个已停止的 Docker 容器占用磁盘空间"),
            target: "docker ps -a".into(),
            detail: "长期停止的开发容器会持续累积无用层与卷占用。".into(),
            remediation: "docker container prune -f".into(),
        });
    }

    DockerSummary {
        available: true,
        running_containers: running,
        stopped_containers: stopped,
        containers,
    }
}

