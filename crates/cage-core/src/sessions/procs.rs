use super::{invalidate_sessions_cache, RunningAgentProc};
use crate::attention::focus_attention_target;
use crate::{CageError, Result};
use std::path::Path;
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};

fn basename(tok: &str) -> &str {
    Path::new(tok)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(tok)
}

fn direct_agent_from_name(base: &str) -> Option<(&'static str, &'static str)> {
    match base.to_ascii_lowercase().as_str() {
        "claude" => Some(("claude", "Claude Code")),
        "codex" => Some(("codex", "Codex CLI")),
        "opencode" => Some(("opencode", "OpenCode")),
        "aider" => Some(("aider", "Aider")),
        "gemini" => Some(("gemini", "Gemini CLI")),
        _ => None,
    }
}

fn match_agent_entrypoint(tok: &str) -> Option<(&'static str, &'static str)> {
    if tok.is_empty() {
        return None;
    }
    let lower = tok.to_ascii_lowercase();
    let tok = lower.as_str();
    for (pkg, agent) in [
        ("@anthropic-ai/claude-code", ("claude", "Claude Code")),
        ("@openai/codex", ("codex", "Codex CLI")),
        ("@google/gemini-cli", ("gemini", "Gemini CLI")),
    ] {
        let bare = tok.strip_prefix("npm:").unwrap_or(tok);
        if bare == pkg
            || bare.starts_with(&format!("{pkg}@"))
            || bare.contains(&format!("/{pkg}/"))
            || bare.ends_with(&format!("/{pkg}"))
        {
            return Some(agent);
        }
    }
    let base = basename(tok);
    let base_no_ver = if !tok.contains('/') && !base.starts_with('@') {
        base.split('@').next().unwrap_or(base)
    } else {
        base
    };
    match base_no_ver {
        "claude" | "claude.js" | "claude.mjs" | "claude.cjs" => Some(("claude", "Claude Code")),
        "codex" | "codex.js" | "codex.mjs" | "codex.cjs" => Some(("codex", "Codex CLI")),
        "opencode" | "opencode.js" | "opencode.mjs" | "opencode.cjs" => {
            Some(("opencode", "OpenCode"))
        }
        "gemini" | "gemini.js" | "gemini.mjs" | "gemini.cjs" => Some(("gemini", "Gemini CLI")),
        _ => None,
    }
}

fn unwrap_env_args(args: &[String]) -> Option<(&str, &str, &[String])> {
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            i += 1;
            break;
        }
        if matches!(tok, "-u" | "--unset" | "-P" | "-C" | "--chdir" | "-a" | "--argv0") {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        if tok.contains('=') && !tok.starts_with('=') {
            i += 1;
            continue;
        }
        break;
    }
    let raw = args.get(i)?.as_str();
    Some((basename(raw), raw, &args[i + 1..]))
}

fn is_python_aider_args(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" || tok == "-" || tok.starts_with("-c") {
            return false;
        }
        if tok == "-m" {
            return args.get(i + 1).is_some_and(|m| {
                let ml = m.to_ascii_lowercase();
                ml == "aider" || ml.starts_with("aider.")
            });
        }
        if let Some(mod_name) = tok.strip_prefix("-m") {
            let ml = mod_name.to_ascii_lowercase();
            return ml == "aider" || ml.starts_with("aider.");
        }
        if matches!(tok, "-W" | "-X" | "-Q" | "--check-hash-based-pycs") {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            if !tok.starts_with("--")
                && !tok.starts_with("-W")
                && !tok.starts_with("-X")
                && !tok.starts_with("-Q")
                && tok.ends_with('m')
            {
                return args.get(i + 1).is_some_and(|m| {
                    let ml = m.to_ascii_lowercase();
                    ml == "aider" || ml.starts_with("aider.")
                });
            }
            i += 1;
            continue;
        }
        return basename(tok).eq_ignore_ascii_case("aider");
    }
    false
}

fn classify_npx_style(args: &[String]) -> Option<(&'static str, &'static str)> {
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            return args.get(i + 1).and_then(|t| match_agent_entrypoint(t));
        }
        if matches!(tok, "-p" | "--package") {
            if let Some(pkg) = args.get(i + 1) {
                if let Some(agent) = match_agent_entrypoint(pkg) {
                    return Some(agent);
                }
            }
            i += 2;
            continue;
        }
        if let Some(pkg) = tok.strip_prefix("--package=") {
            if let Some(agent) = match_agent_entrypoint(pkg) {
                return Some(agent);
            }
            i += 1;
            continue;
        }
        if matches!(tok, "-c" | "--call")
            || tok.starts_with("--call=")
            || (tok.starts_with("-c") && tok.len() > 2 && !tok.starts_with("--"))
        {
            return None;
        }
        if matches!(
            tok,
            "--prefix" | "--cache" | "--userconfig" | "--workspace" | "-w" | "--shell"
        ) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        return match_agent_entrypoint(tok);
    }
    None
}

fn first_positional_arg<'a>(
    args: &'a [String],
    value_flags: &[&str],
    stop_flags: &[&str],
    allow_double_dash: bool,
) -> Option<(&'a str, &'a [String])> {
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if allow_double_dash && tok == "--" {
            let next = args.get(i + 1)?.as_str();
            return Some((next, &args[i + 2..]));
        }
        if stop_flags
            .iter()
            .any(|sf| tok == *sf || tok.strip_prefix(sf).is_some_and(|rest| rest.starts_with('=')))
        {
            return None;
        }
        if value_flags.contains(&tok) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        return Some((tok, &args[i + 1..]));
    }
    None
}

fn classify_node_style(args: &[String]) -> Option<(&'static str, &'static str)> {
    const VALUE_FLAGS: &[&str] = &[
        "-r",
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "-C",
        "--conditions",
        "--env-file",
        "--env-file-if-exists",
        "--max-old-space-size",
        "--title",
        "--redirect-warnings",
        "--heapsnapshot-signal",
        "--diagnostic-dir",
        "--cpu-prof-dir",
        "--heap-prof-dir",
        "--inspect-port",
        "--preload",
        "--config",
        "--import-map",
    ];
    let (tok, _) = first_positional_arg(args, VALUE_FLAGS, &["-e", "--eval", "-p", "--print"], true)?;
    match_agent_entrypoint(tok)
}

fn classify_pkg_manager(mgr: &str, args: &[String]) -> Option<(&'static str, &'static str)> {
    const VALUE_FLAGS: &[&str] = &[
        "--prefix",
        "-C",
        "--dir",
        "--cwd",
        "--userconfig",
        "--workspace",
        "-w",
    ];
    let (tok, rest) = first_positional_arg(args, VALUE_FLAGS, &[], false)?;
    let tok_lc = tok.to_ascii_lowercase();
    match (mgr, tok_lc.as_str()) {
        ("npm", "exec" | "x") | ("pnpm", "dlx" | "exec") | ("yarn", "dlx" | "exec") => {
            classify_npx_style(rest)
        }
        _ => None,
    }
}

fn classify_bun(args: &[String]) -> Option<(&'static str, &'static str)> {
    const VALUE_FLAGS: &[&str] = &["-r", "--preload", "--cwd", "--config", "-c", "--env-file"];
    let (tok, rest) = first_positional_arg(args, VALUE_FLAGS, &["-e", "--eval", "-p", "--print"], true)?;
    match tok.to_ascii_lowercase().as_str() {
        "x" => classify_npx_style(rest),
        "run" => classify_node_style(rest),
        "install" | "i" | "add" | "remove" | "rm" | "update" | "upgrade" | "pm" | "link"
        | "unlink" | "test" | "build" | "init" | "create" | "outdated" | "audit" | "info" => None,
        _ => match_agent_entrypoint(tok),
    }
}

fn classify_deno(args: &[String]) -> Option<(&'static str, &'static str)> {
    let (tok, rest) = first_positional_arg(args, &[], &[], false)?;
    if tok.eq_ignore_ascii_case("run") {
        classify_node_style(rest)
    } else {
        None
    }
}

fn is_js_or_script_runner(base: &str) -> bool {
    matches!(
        base,
        "node" | "nodejs" | "bun" | "deno" | "npx" | "pnpx" | "bunx" | "npm" | "pnpm" | "yarn" | "env"
    )
}

pub fn classify_running_agent(name: &str, cmd: &str) -> Option<(&'static str, &'static str)> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return classify_running_agent_argv(name, &[], None);
    }
    let lower = trimmed.to_ascii_lowercase();
    if (lower.contains(".app/") || lower.contains(".xpc") || lower.contains(".appex/"))
        && !lower.contains("python.app/contents/macos/python")
    {
        return None;
    }
    let argv: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
    classify_running_agent_argv(name, &argv, None)
}

pub(crate) fn classify_running_agent_argv(
    name: &str,
    argv: &[String],
    exe: Option<&Path>,
) -> Option<(&'static str, &'static str)> {
    if exe.is_some_and(crate::ports::is_system_exe_path) {
        return None;
    }
    let n = name.trim().to_ascii_lowercase();
    let exe_lower = exe
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let arg0_lower = argv
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let is_framework_python = exe_lower.contains("python.app/contents/macos/python")
        || arg0_lower.contains("python.app/contents/macos/python");

    for path_ref in [&exe_lower, &arg0_lower] {
        if path_ref.starts_with("/system/")
            || path_ref.starts_with("/usr/libexec/")
            || path_ref.starts_with("/usr/sbin/")
            || path_ref.starts_with("/sbin/")
            || path_ref.contains(".xpc")
            || path_ref.contains(".appex/")
            || (!is_framework_python && path_ref.contains(".app/"))
        {
            return None;
        }
    }

    let tokens: Vec<String> = argv.iter().map(|s| s.trim().to_string()).collect();
    let arg0_base = Path::new(&arg0_lower)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let exe_base = Path::new(&exe_lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if matches!(arg0_base, "cage" | "cage-desktop")
        || matches!(n.as_str(), "cage" | "cage-desktop")
        || matches!(exe_base, "cage" | "cage-desktop")
    {
        return None;
    }

    if let Some(agent) = direct_agent_from_name(arg0_base).or_else(|| direct_agent_from_name(exe_base)) {
        return Some(agent);
    }
    if tokens.is_empty() {
        if arg0_lower.is_empty() && exe_lower.is_empty() {
            return direct_agent_from_name(&n);
        }
        return None;
    }

    let mut runner_base = if is_js_or_script_runner(arg0_base) || arg0_base.starts_with("python") {
        arg0_base.to_string()
    } else if is_js_or_script_runner(exe_base) || exe_base.starts_with("python") {
        exe_base.to_string()
    } else {
        arg0_base.to_string()
    };
    let mut raw_cmd = tokens[0].as_str();
    let mut args = &tokens[1..];

    for _ in 0..2 {
        if runner_base != "env" {
            break;
        }
        let (next_base, next_raw, next_args) = unwrap_env_args(args)?;
        runner_base = next_base.to_ascii_lowercase();
        raw_cmd = next_raw;
        args = next_args;
    }

    if let Some(agent) =
        direct_agent_from_name(&runner_base).or_else(|| match_agent_entrypoint(raw_cmd))
    {
        return Some(agent);
    }
    if runner_base.starts_with("python") {
        return is_python_aider_args(args).then_some(("aider", "Aider"));
    }
    match runner_base.as_str() {
        "node" | "nodejs" => classify_node_style(args),
        "npx" | "pnpx" | "bunx" => classify_npx_style(args),
        "npm" | "pnpm" | "yarn" => classify_pkg_manager(&runner_base, args),
        "bun" => classify_bun(args),
        "deno" => classify_deno(args),
        _ => None,
    }
}

pub(super) fn scan_running_agent_procs() -> Vec<RunningAgentProc> {
    let mut sys = System::new();
    // Phase 1: enumerate process cmd/exe/user only (avoids per-PID `with_cwd` vnode syscalls on ~500 host procs).
    let mut phase1 = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    #[cfg(unix)]
    {
        phase1 = phase1.with_user(UpdateKind::Always);
    }
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, phase1);
    let my_pid = std::process::id();
    #[cfg(unix)]
    let current_uid = unsafe { libc::geteuid() };

    let mut matched: Vec<(Pid, &'static str, &'static str)> = Vec::new();
    for (pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == my_pid {
            continue;
        }
        #[cfg(unix)]
        if !proc_
            .user_id()
            .map(|u| **u == current_uid)
            .unwrap_or(false)
        {
            continue;
        }
        let name = proc_.name().to_string_lossy();
        let argv: Vec<String> = proc_
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        if let Some((agent_id, agent_name)) =
            classify_running_agent_argv(&name, &argv, proc_.exe())
        {
            matched.push((*pid, agent_id, agent_name));
        }
    }

    if matched.is_empty() {
        return Vec::new();
    }

    let pids: Vec<Pid> = matched.iter().map(|(p, _, _)| *p).collect();
    let phase2 = ProcessRefreshKind::nothing()
        .with_cwd(UpdateKind::Always)
        .with_memory();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&pids), false, phase2);

    let mut out = Vec::with_capacity(matched.len());
    for (pid, agent_id, agent_name) in matched {
        let Some(proc_) = sys.process(pid) else {
            continue;
        };
        let cwd = proc_.cwd().map(|p| p.display().to_string());
        out.push(RunningAgentProc {
            agent_id: agent_id.into(),
            agent_name: agent_name.into(),
            pid: pid.as_u32(),
            start_time: proc_.start_time(),
            cwd,
            memory_bytes: proc_.memory(),
            uptime_secs: proc_.run_time(),
        });
    }
    out
}


/// Focus the macOS terminal/IDE window corresponding to a live coding-agent session.
pub fn focus_live_session(agent_name: &str, project_path: &str) -> Result<String> {
    let trimmed = project_path.trim();
    if !trimmed.is_empty() {
        let p = Path::new(trimmed);
        if p.exists() && !p.is_dir() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝聚焦非目录会话路径: {trimmed}"
            )));
        }
    }
    focus_attention_target(agent_name, Some(project_path))
}

/// Safely terminate a runaway or stalled coding-agent process by PID after re-verifying its identity.
pub fn terminate_live_session(pid: u32, force: bool, dry_run: bool) -> Result<String> {
    terminate_live_session_checked(pid, None, force, dry_run)
}

/// Safely terminate a coding-agent process by PID, optionally verifying its process `start_time`
/// to prevent signaling an unrelated process after PID reuse.
pub fn terminate_live_session_checked(
    pid: u32,
    expected_start_time: Option<u64>,
    force: bool,
    dry_run: bool,
) -> Result<String> {
    let my_pid = std::process::id();
    if pid <= 1 || pid == my_pid {
        return Err(CageError::SafetyBlocked("拒绝终止系统或 Cage 自身进程".into()));
    }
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
        return Err(CageError::SafetyBlocked("拒绝终止 Cage 父进程链上的进程".into()));
    }
    let target_pid = Pid::from_u32(pid);
    let Some(proc) = sys.process(target_pid) else {
        return Err(CageError::NotFound(format!("进程 PID {pid} 已不存在")));
    };
    if matches!(proc.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
        return Err(CageError::NotFound(format!("进程 PID {pid} 已退出")));
    }
    if let Some(expected_start) = expected_start_time.filter(|&t| t > 0) {
        if proc.start_time() != expected_start {
            return Err(CageError::NotFound(format!(
                "进程 PID {pid} 已被其他进程复用，已拒绝终止"
            )));
        }
    }
    #[cfg(unix)]
    {
        let current_uid = unsafe { libc::geteuid() };
        if !proc.user_id().map(|u| **u == current_uid).unwrap_or(false) {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝终止非当前用户拥有的进程 PID {pid}"
            )));
        }
    }
    if proc.exe().is_some_and(crate::ports::is_system_exe_path) {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝终止系统目录进程 PID {pid}"
        )));
    }
    let name = proc.name().to_string_lossy().into_owned();
    let argv: Vec<String> = proc
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let Some((_, agent_label)) = classify_running_agent_argv(&name, &argv, proc.exe()) else {
        return Err(CageError::SafetyBlocked(format!(
            "PID {pid} ({name}) 不是已知的 Coding Agent 进程，已拒绝终止"
        )));
    };
    if dry_run {
        return Ok(format!("[预览] 将终止 {agent_label} 会话进程 PID {pid}"));
    }
    let sig = if force {
        crate::ports::SignalKind::Kill
    } else {
        crate::ports::SignalKind::Term
    };
    match crate::ports::send_signal_to_pid(pid, sig) {
        crate::ports::SignalOutcome::Sent => {
            invalidate_sessions_cache();
            crate::ports::invalidate_ports_cache();
            crate::orphans::invalidate_orphans_cache();
            Ok(format!(
                "已向 {agent_label} 会话进程 PID {pid} 发送 {}",
                if force { "SIGKILL" } else { "SIGTERM" }
            ))
        }
        crate::ports::SignalOutcome::NotFound => {
            Err(CageError::NotFound(format!("进程 PID {pid} 已退出")))
        }
        crate::ports::SignalOutcome::PermissionDenied => Err(CageError::SafetyBlocked(format!(
            "无权限向 {agent_label} PID {pid} 发送终止信号"
        ))),
        crate::ports::SignalOutcome::Failed(code) => Err(CageError::Command(format!(
            "无法向 {agent_label} PID {pid} 发送终止信号 (errno {code})"
        ))),
    }
}
