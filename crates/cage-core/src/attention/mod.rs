mod ingest;
mod store;

#[cfg(test)]
mod tests;

pub use ingest::{try_ingest_hook_payload, try_ingest_hook_payload_at};
pub(crate) use ingest::try_ingest_hook_value;
pub use store::{
    acknowledge_attention_event, acknowledge_attention_event_at, append_attention_event,
    append_attention_event_at, clear_attention_events, clear_attention_events_at,
    count_unacknowledged_attention_events, count_unacknowledged_attention_events_at,
    list_attention_events, read_attention_events, read_attention_events_at,
};

use crate::guard::redact_secrets_in_text;
use crate::system::{detect_installed_apps_cached, open_dir_in_app, InstalledApp};
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionKind {
    ApprovalWait,
    TaskCompleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttentionEvent {
    pub id: String,
    pub agent: String,
    pub event_type: AttentionKind,
    pub project: String,
    pub message: String,
    #[serde(default)]
    pub cwd: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub acknowledged: bool,
}

static ID_SEQ: AtomicU64 = AtomicU64::new(0);
pub(super) const MAX_ATTENTION_READ_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const MAX_ATTENTION_ROTATE_BYTES: u64 = 512 * 1024;
pub(super) const MAX_ATTENTION_KEPT_BYTES: usize = 256 * 1024;
pub(super) const KEEP_ATTENTION_EVENTS: usize = 800;

pub(super) fn reject_symlink_path(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝访问符号链接 {label}：{}",
                path.display()
            )));
        }
    }
    Ok(())
}

pub(super) fn ensure_private_parent_dir(path: &Path) -> Result<()> {
    crate::system::ensure_non_symlink_parent_dirs(path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        use std::os::unix::fs::PermissionsExt;
        let is_cage_dir = parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("cage"));
        if is_cage_dir {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

pub(super) fn sanitize_single_line_field(raw: &str, max_chars: usize) -> String {
    let stripped: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let redacted = redact_secrets_in_text(stripped.trim());
    ingest::truncate_chars(&redacted, max_chars)
}

pub(super) fn next_attention_id() -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let now_ns = Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_else(|| Utc::now().timestamp_micros().saturating_mul(1000)) as u64;
    let pid = std::process::id();
    let mix = RandomState::new().hash_one((now_ns, pid, seq)) & 0xffff;
    format!("attn-{now_ns:x}-{pid:x}-{mix:04x}")
}

pub fn attention_events_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("attention-events.jsonl"))
}


pub fn pick_focus_bundle_id(agent: &str, apps: &[InstalledApp]) -> String {
    let lower = agent.to_ascii_lowercase();
    let preferred: Vec<&str> = if lower.contains("cursor") {
        vec!["com.todesktop.230313mzl4w4u92"]
    } else if lower.contains("antigravity") {
        vec!["com.google.antigravity"]
    } else if lower.contains("windsurf") {
        vec!["com.exafunction.windsurf"]
    } else if lower.contains("vscode") || lower.contains("cline") || lower.contains("roo") {
        vec!["com.microsoft.VSCode"]
    } else if lower.contains("zed") {
        vec!["dev.zed.Zed"]
    } else {
        vec![
            "com.googlecode.iterm2",
            "dev.warp.Warp-Stable",
            "com.mitchellh.ghostty",
            "com.apple.Terminal",
            "com.todesktop.230313mzl4w4u92",
            "com.microsoft.VSCode",
            "com.google.antigravity",
            "dev.zed.Zed",
            "com.exafunction.windsurf",
        ]
    };

    for bid in preferred {
        if apps.iter().any(|a| a.bundle_id == bid) {
            return bid.to_string();
        }
    }
    "com.apple.Terminal".to_string()
}

pub fn focus_attention_target(agent: &str, cwd: Option<&str>) -> Result<String> {
    let apps = detect_installed_apps_cached();
    let bundle_id = pick_focus_bundle_id(agent, &apps);
    if let Some(dir) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
        if Path::new(dir).is_dir() {
            return open_dir_in_app(&bundle_id, dir);
        }
    }
    let status = Command::new("/usr/bin/open")
        .args(["-b", &bundle_id])
        .status()
        .map_err(|e| CageError::Command(format!("聚焦目标应用失败: {e}")))?;
    if !status.success() {
        return Err(CageError::Command(format!(
            "聚焦目标应用失败 (exit {:?})",
            status.code()
        )));
    }
    Ok(format!("已聚焦 {bundle_id}"))
}

