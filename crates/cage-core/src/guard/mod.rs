mod budget;
mod dlp;
mod files;
mod hook_eval;
mod install;
mod rules;

#[cfg(test)]
mod tests;

pub use budget::{
    evaluate_budget_circuit_breaker, evaluate_budget_circuit_breaker_with_session,
    write_budget_cache_snapshot, write_budget_cache_snapshot_full,
};
pub(crate) use dlp::has_potential_secret_dlp_hit;
pub use dlp::{mask_secret_preview, redact_secrets_in_text, scan_secret_dlp_hits, DlpMatch};
pub(crate) use files::{check_repo_protected_write_for_policy, evaluate_file_access_in_cwd};
pub use files::evaluate_file_access;
pub use hook_eval::{
    evaluate_claude_hook_payload, evaluate_hook_payload_with_event,
    evaluate_hook_payload_with_options, evaluate_permission_request_hook,
};
pub use install::{
    claude_hook_status, install_agent_hook, install_cage_cli_to_path, install_cage_cli_to_path_in,
    install_claude_hook, list_agent_hooks, resolve_cage_cli_bin, resolve_cage_cli_bin_in,
    resolve_cage_cli_command, uninstall_agent_hook, uninstall_claude_hook,
};
pub use rules::{
    add_custom_rule, delete_custom_rule, evaluate_command, evaluate_command_in_cwd,
    list_guard_rules, set_rule_mode,
};

use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardDecision {
    Allow,
    Warn,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardVerdict {
    pub decision: GuardDecision,
    pub rule_id: Option<String>,
    pub reason: String,
    pub matched_excerpt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookStatus {
    pub settings_path: String,
    pub installed: bool,
    pub hook_command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHookInfo {
    pub agent_id: String, // "claude" | "cursor" | "gemini" | "codex"
    pub agent_name: String,
    pub config_path: String,
    pub config_exists: bool,
    pub installed: bool,
    pub hook_command: Option<String>,
    #[serde(default)]
    pub hook_complete: bool,
    #[serde(default)]
    pub missing_events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookInstallResult {
    pub settings_path: String,
    pub dry_run: bool,
    pub already_installed: bool,
    pub backup_path: Option<String>,
    pub hook_command: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardEvent {
    pub timestamp: DateTime<Utc>,
    pub tool_name: String,
    pub decision: GuardDecision,
    pub rule_id: Option<String>,
    pub reason: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardRuleInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub pattern: String,
    pub default_mode: String, // "block" | "warn"
    pub current_mode: String, // "block" | "warn" | "off"
    pub is_custom: bool,
}

pub fn guard_events_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("guard-events.jsonl"))
}

pub fn append_guard_event(event: &GuardEvent) -> Result<()> {
    let path = match guard_events_path() {
        Some(p) => p,
        None => return Ok(()),
    };
    match append_guard_event_at(&path, event) {
        Ok(()) => Ok(()),
        Err(CageError::Io(ref io_err))
            if io_err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            // Inside Seatbelt sandbox `~/.config/cage` is write-denied; relay via Desktop's
            // hook-only `approval.sock` so security blocks are never lost.
            let mut sanitized = event.clone();
            sanitized.reason = redact_secrets_in_text(&event.reason);
            sanitized.excerpt = redact_secrets_in_text(&event.excerpt);
            if let Ok(val) = serde_json::to_value(&sanitized) {
                if crate::approval::relay_guard_event(&val) {
                    return Ok(());
                }
            }
            Err(CageError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                io_err.to_string(),
            )))
        }
        Err(other) => Err(other),
    }
}

pub(crate) fn append_guard_event_at(path: &Path, event: &GuardEvent) -> Result<()> {
    const MAX_GUARD_LOG_LINES: usize = 2000;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let is_os_tmp = parent == Path::new("/tmp") || parent == Path::new("/var");
            if !is_os_tmp && fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink())
            {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝写入符号链接护栏日志目录：{}",
                    parent.display()
                )));
            }
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            if !is_os_tmp {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
    }

    #[cfg(unix)]
    let _lock_file = {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let lock_path = path.with_file_name("guard-events.jsonl.lock");
        if fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝使用符号链接护栏锁文件：{}",
                lock_path.display()
            )));
        }
        let lf = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        let fd = lf.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break;
            }
        }
        lf
    };

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝写入符号链接护栏日志：{}",
                path.display()
            )));
        }
    }

    let mut open_opts = OpenOptions::new();
    open_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = open_opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return CageError::SafetyBlocked(format!(
                "拒绝写入符号链接护栏日志：{}",
                path.display()
            ));
        }
        CageError::Io(e)
    })?;
    if !file.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝写入非常规护栏日志文件：{}",
            path.display()
        )));
    }
    let clamp = |s: &str, max: usize| -> String {
        if s.chars().count() <= max {
            s.to_string()
        } else {
            s.chars().take(max).collect()
        }
    };
    let mut sanitized_event = event.clone();
    sanitized_event.tool_name = clamp(&redact_secrets_in_text(&event.tool_name), 128);
    sanitized_event.rule_id = event
        .rule_id
        .as_deref()
        .map(|r| clamp(&redact_secrets_in_text(r), 64));
    sanitized_event.reason = clamp(&redact_secrets_in_text(&event.reason), 512);
    sanitized_event.excerpt = clamp(&redact_secrets_in_text(&event.excerpt), 512);
    let line = serde_json::to_string(&sanitized_event)?;
    writeln!(file, "{line}")?;
    drop(file);

    const KEEP_AFTER_ROTATE: usize = 1500;
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() > 512 * 1024 {
            if let Ok(text) = fs::read_to_string(path) {
                let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                if lines.len() > MAX_GUARD_LOG_LINES {
                    let keep = &lines[lines.len() - KEEP_AFTER_ROTATE..];
                    let rotated = format!("{}\n", keep.join("\n"));
                    let _ = crate::config::write_private_atomic_file(path, rotated.as_bytes());
                }
            }
        }
    }
    Ok(())
}

const MAX_GUARD_LOG_READ_BYTES: u64 = 8 * 1024 * 1024;

fn read_guard_log_text_nofollow(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_GUARD_LOG_READ_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub fn count_guard_events() -> usize {
    let path = match guard_events_path() {
        Some(p) => p,
        None => return 0,
    };
    read_guard_log_text_nofollow(&path)
        .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

pub fn read_guard_events(limit: usize) -> Vec<GuardEvent> {
    let path = match guard_events_path() {
        Some(p) => p,
        None => return vec![],
    };
    read_guard_events_from_path(&path, limit)
}

pub(crate) fn read_guard_events_from_path(path: &Path, limit: usize) -> Vec<GuardEvent> {
    let text = match read_guard_log_text_nofollow(path) {
        Some(t) => t,
        None => return vec![],
    };
    let cap = if limit == 0 { 64 } else { limit.min(64) };
    let mut events: Vec<GuardEvent> = Vec::with_capacity(cap);
    for line in text.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<GuardEvent>(trimmed) {
            events.push(ev);
            if limit > 0 && events.len() >= limit {
                break;
            }
        }
    }
    events
}

fn truncate_excerpt(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
