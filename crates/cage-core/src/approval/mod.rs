mod client;
mod socket;

#[cfg(test)]
mod tests;

pub use client::{
    list_pending_approvals, list_pending_approvals_at, list_pending_approvals_with_token_at,
    relay_guard_event, relay_trace_event, request_interactive_approval,
    request_interactive_approval_at, send_approval_resolution, send_approval_resolution_at,
    send_approval_resolution_with_token_at,
};
pub use socket::{
    bind_approval_listener_at, claimed_cwd_matches_peer, peer_pid, peer_process_cwd,
    read_line_bounded_with_deadline, verify_peer_uid, BoundApprovalListener,
};

use crate::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 103;
pub const MAX_APPROVAL_LINE_BYTES: usize = 64 * 1024;
pub const APPROVAL_CLIENT_GRACE: std::time::Duration = std::time::Duration::from_millis(750);

pub fn approval_client_timeout(timeout_secs: u64) -> std::time::Duration {
    std::time::Duration::from_secs(timeout_secs) + APPROVAL_CLIENT_GRACE
}

static FALLBACK_ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalDecision {
    Allow,
    Deny,
    Timeout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApprovalRequest {
    pub request_id: String,
    pub agent: String,
    pub project: String,
    pub cwd: Option<String>,
    pub tool_name: String,
    pub summary: String,
    pub rule_verdict: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalTimeoutSource {
    ServerExpired,
    ClientReadTimeout,
    PeerClosed,
    ChannelClosed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecisionMessage {
    pub request_id: String,
    pub decision: ApprovalDecision,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_source: Option<ApprovalTimeoutSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalListResponse {
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub pending: Vec<PendingApprovalRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum ApprovalWireMessage {
    Request {
        payload: PendingApprovalRequest,
    },
    Resolve {
        request_id: String,
        decision: ApprovalDecision,
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    List {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    #[serde(rename = "record_guard_event")]
    RecordGuardEvent {
        event: serde_json::Value,
    },
    #[serde(rename = "record_trace_event")]
    RecordTraceEvent {
        event: serde_json::Value,
    },
}

pub fn default_approval_socket_path() -> Option<PathBuf> {
    if let Some(override_val) = std::env::var_os("CAGE_APPROVAL_SOCK") {
        let trimmed = override_val.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::home_dir().map(|h| h.join(".config/cage/approval.sock"))
}

/// Operator-only admin socket path for `List` and `Resolve` operations.
/// Never exposed inside macOS Seatbelt sandboxes (`sandbox/`), preventing self-approval bypasses.
pub fn default_approval_admin_socket_path() -> Option<PathBuf> {
    if let Some(override_val) = std::env::var_os("CAGE_APPROVAL_ADMIN_SOCK") {
        let trimmed = override_val.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Some(override_val) = std::env::var_os("CAGE_APPROVAL_SOCK") {
        let trimmed = override_val.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::home_dir().map(|h| h.join(".config/cage/approval-admin.sock"))
}

pub fn default_approval_admin_token_path() -> Option<PathBuf> {
    if let Some(override_val) = std::env::var_os("CAGE_APPROVAL_ADMIN_TOKEN_FILE") {
        let trimmed = override_val.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::home_dir().map(|h| h.join(".config/cage/approval-admin.token"))
}

/// Only load the default production `~/.config/cage/approval-admin.token` when connecting
/// to the default `~/.config/cage/approval-admin.sock` (or when `CAGE_APPROVAL_ADMIN_TOKEN_FILE`
/// is explicitly set), preventing token exfiltration to an untrusted `CAGE_APPROVAL_SOCK` fallback.
pub(super) fn resolve_admin_token_for_socket(sock_path: &Path) -> Option<String> {
    if let Some(override_val) = std::env::var_os("CAGE_APPROVAL_ADMIN_TOKEN_FILE") {
        let trimmed = override_val.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return read_approval_admin_token(Path::new(&trimmed));
        }
    }
    let default_admin_sock = dirs::home_dir().map(|h| h.join(".config/cage/approval-admin.sock"))?;
    let is_default_sock = default_admin_sock == sock_path
        || match (
            fs::canonicalize(&default_admin_sock),
            fs::canonicalize(sock_path),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
    if is_default_sock {
        let tok_path = dirs::home_dir().map(|h| h.join(".config/cage/approval-admin.token"))?;
        return read_approval_admin_token(&tok_path);
    }
    None
}

fn fill_csprng_bytes(bytes: &mut [u8]) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        unsafe {
            libc::arc4random_buf(bytes.as_mut_ptr() as *mut libc::c_void, bytes.len());
        }
        true
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        let mut filled = 0usize;
        while filled < bytes.len() {
            let rc = unsafe {
                libc::getrandom(
                    bytes[filled..].as_mut_ptr() as *mut libc::c_void,
                    bytes.len() - filled,
                    0,
                )
            };
            if rc > 0 {
                filled += rc as usize;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
        if filled == bytes.len() {
            return true;
        }
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            if f.read_exact(bytes).is_ok() {
                return true;
            }
        }
        false
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux"
    )))]
    {
        use std::io::Read;
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            if f.read_exact(bytes).is_ok() {
                return true;
            }
        }
        false
    }
}

/// Generate a 256-bit cryptographically random hex bearer token for operator admin IPC.
pub fn generate_admin_token() -> String {
    let mut bytes = [0u8; 32];
    if fill_csprng_bytes(&mut bytes) {
        let mut out = String::with_capacity(64);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        return out;
    }
    panic!("OS CSPRNG unavailable; refusing to mint predictable approval admin token");
}

pub fn write_approval_admin_token(path: &Path, token: &str) -> Result<()> {
    crate::config::write_private_atomic_file(path, format!("{}\n", token.trim()).as_bytes())
}

pub fn read_approval_admin_token(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 {
        return None;
    }
    #[cfg(unix)]
    {
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid || (meta.mode() & 0o077) != 0 {
            return None;
        }
    }
    crate::system::read_file_capped_nofollow(path, 256)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_request_id() -> String {
    let mut bytes = [0u8; 16];
    if fill_csprng_bytes(&mut bytes) {
        let mut out = String::with_capacity(32);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        return out;
    }
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
    let pid = std::process::id() as u64;
    let seq = FALLBACK_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:016x}{pid:08x}{seq:08x}")
}
