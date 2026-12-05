use super::{invalidate_sessions_cache, RunningAgentProc};
use crate::attention::focus_attention_target;
use crate::{CageError, Result};
use std::path::Path;
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};

fn is_js_or_script_runner(base: &str) -> bool {
    matches!(
        base,
        "node" | "nodejs" | "bun" | "deno" | "npx" | "npm" | "pnpm" | "yarn" | "env"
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

    let tokens: Vec<String> = argv.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
    let arg0_base = Path::new(&arg0_lower)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&n);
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

    let runner = is_js_or_script_runner(arg0_base) || is_js_or_script_runner(exe_base);
    let is_direct_or_runner_exec = |target: &str| -> bool {
        arg0_base == target
            || exe_base == target
            || (n == target && arg0_lower.is_empty() && exe_lower.is_empty())
            || (runner
                && tokens.get(1).is_some_and(|t| {
                    let b = Path::new(t)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(t);
                    b == target
                }))
    };

    if is_direct_or_runner_exec("claude")
        || (runner
            && tokens
                .iter()
                .skip(1)
                .take(4)
                .any(|t| t.contains("@anthropic-ai/claude-code")))
    {
        return Some(("claude", "Claude Code"));
    }
    if is_direct_or_runner_exec("codex")
        || (runner
            && tokens
                .iter()
                .skip(1)
                .take(4)
                .any(|t| t.contains("@openai/codex")))
    {
        return Some(("codex", "Codex CLI"));
    }
    if is_direct_or_runner_exec("opencode") {
        return Some(("opencode", "OpenCode"));
    }
    let is_python_aider = (arg0_base.starts_with("python") || exe_base.starts_with("python"))
        && (tokens.windows(2).any(|w| w[0] == "-m" && w[1] == "aider")
            || tokens.get(1).is_some_and(|t| {
                Path::new(t)
                    .file_name()
                    .and_then(|s| s.to_str())
                    == Some("aider")
            }));
    if arg0_base == "aider" || exe_base == "aider" || (n == "aider" && arg0_lower.is_empty()) || is_python_aider {
        return Some(("aider", "Aider"));
    }
    if is_direct_or_runner_exec("gemini")
        || (runner
            && tokens
                .iter()
                .skip(1)
                .take(4)
                .any(|t| t.contains("@google/gemini-cli")))
    {
        return Some(("gemini", "Gemini CLI"));
    }
    None
}

pub(super) fn scan_running_agent_procs() -> Vec<RunningAgentProc> {
    let mut sys = System::new();
    let mut refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_cwd(UpdateKind::Always)
        .with_exe(UpdateKind::Always)
        .with_memory();
    #[cfg(unix)]
    {
        refresh = refresh.with_user(UpdateKind::Always);
    }
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    let my_pid = std::process::id();
    #[cfg(unix)]
    let current_uid = unsafe { libc::geteuid() };
    let mut out = Vec::new();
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
        let Some((agent_id, agent_name)) =
            classify_running_agent_argv(&name, &argv, proc_.exe())
        else {
            continue;
        };
        let cwd = proc_.cwd().map(|p| p.display().to_string());
        out.push(RunningAgentProc {
            agent_id: agent_id.into(),
            agent_name: agent_name.into(),
            pid: pid_u32,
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
