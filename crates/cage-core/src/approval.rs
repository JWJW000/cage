use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 103;
pub const MAX_APPROVAL_LINE_BYTES: usize = 64 * 1024;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecisionMessage {
    pub request_id: String,
    pub decision: ApprovalDecision,
    pub reason: Option<String>,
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
/// Never exposed inside macOS Seatbelt sandboxes (`sandbox.rs`), preventing self-approval bypasses.
pub fn default_approval_admin_socket_path() -> Option<PathBuf> {
    if let Some(override_val) = std::env::var_os("CAGE_APPROVAL_ADMIN_SOCK") {
        let trimmed = override_val.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    // Preserve explicit single-socket test harness override when CAGE_APPROVAL_SOCK is set
    // and no separate admin socket override is configured.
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
fn resolve_admin_token_for_socket(sock_path: &Path) -> Option<String> {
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

/// Read a single `\n`-terminated UTF-8 line from `stream` enforcing BOTH a strict byte cap
/// (`max_bytes`) and a total wall-clock `deadline` (defeating Slowloris drip attacks and OOM).
pub fn read_line_bounded_with_deadline(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> std::io::Result<String> {
    let mut buf: Vec<u8> = Vec::with_capacity(max_bytes.min(4096));
    let mut chunk = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "IPC line read deadline exceeded",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        let cap_left = max_bytes.saturating_sub(buf.len()).min(chunk.len());
        if cap_left == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC line exceeded max byte limit",
            ));
        }
        match stream.read(&mut chunk[..cap_left]) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(nl_pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    buf.extend_from_slice(&chunk[..=nl_pos]);
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= max_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "IPC line exceeded max byte limit without newline",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "IPC line read deadline exceeded",
                    ));
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC line was not valid UTF-8",
        )
    })
}

fn is_system_temp_root(p: &Path) -> bool {
    p == Path::new("/tmp") || p == Path::new("/private/tmp")
}

fn verify_socket_parent_safe(sock_path: &Path, create_and_harden: bool) -> Result<()> {
    let Some(parent) = sock_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || is_system_temp_root(parent) {
        return Ok(());
    }

    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp);
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        let is_os_root_symlink =
            cur == Path::new("/tmp") || cur == Path::new("/var") || cur == Path::new("/etc");
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(
                        "拒绝使用符号链接父目录承载审批 Socket".into(),
                    ));
                }
                if !meta.is_dir() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(
                        "审批 Socket 父路径不是目录".into(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if create_and_harden {
                    let mut builder = fs::DirBuilder::new();
                    #[cfg(unix)]
                    builder.mode(0o700);
                    match builder.create(&cur) {
                        Ok(()) => {}
                        Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                            let meta = fs::symlink_metadata(&cur)?;
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                return Err(CageError::SafetyBlocked(
                                    "拒绝使用符号链接父目录承载审批 Socket".into(),
                                ));
                            }
                        }
                        Err(ce) => return Err(CageError::Io(ce)),
                    }
                } else {
                    return Ok(());
                }
            }
            Err(e) => return Err(CageError::Io(e)),
        }
    }

    if create_and_harden {
        let meta = fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CageError::SafetyBlocked(
                "审批 Socket 父路径必须为普通目录".into(),
            ));
        }
        #[cfg(unix)]
        {
            let my_uid = unsafe { libc::geteuid() };
            if meta.uid() != my_uid {
                return Err(CageError::SafetyBlocked(
                    "审批 Socket 父目录不属于当前用户，拒绝绑定".into(),
                ));
            }
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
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

fn validate_socket_path(sock_path: &Path) -> Result<()> {
    let raw = sock_path.as_os_str();
    if raw.is_empty() {
        return Err(CageError::SafetyBlocked("审批 Socket 路径不能为空".into()));
    }
    if sock_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(
            "审批 Socket 路径禁止包含 `..` 跳转".into(),
        ));
    }
    #[cfg(unix)]
    let byte_len = raw.as_bytes().len();
    #[cfg(not(unix))]
    let byte_len = raw.to_string_lossy().len();

    if byte_len > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(CageError::Command(format!(
            "Unix Socket 路径超过 {MAX_UNIX_SOCKET_PATH_BYTES} 字节限制（当前 {byte_len} 字节）：{}",
            sock_path.display()
        )));
    }
    Ok(())
}

pub fn verify_peer_uid(stream: &UnixStream) -> Result<u32> {
    #[cfg(target_os = "macos")]
    {
        let fd = stream.as_raw_fd();
        let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERCRED,
                (&mut cred as *mut libc::xucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(CageError::Io(std::io::Error::last_os_error()));
        }
        let my_uid = unsafe { libc::geteuid() };
        if cred.cr_version != libc::XUCRED_VERSION || cred.cr_uid != my_uid {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝非同用户的审批 Socket 连接（peer uid={}, expected={my_uid}）",
                cred.cr_uid
            )));
        }
        Ok(cred.cr_uid)
    }

    #[cfg(target_os = "linux")]
    {
        let fd = stream.as_raw_fd();
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(CageError::Io(std::io::Error::last_os_error()));
        }
        let my_uid = unsafe { libc::geteuid() };
        if cred.uid != my_uid {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝非同用户的审批 Socket 连接（peer uid={}, expected={my_uid}）",
                cred.uid
            )));
        }
        Ok(cred.uid)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = stream;
        Err(CageError::Command(
            "当前平台不支持审批 Socket 对端 UID 校验".into(),
        ))
    }
}

/// Query the connected Unix domain socket peer's PID using kernel credentials.
pub fn peer_pid(stream: &UnixStream) -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        let fd = stream.as_raw_fd();
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc == 0 && pid > 0 {
            Some(pid as u32)
        } else {
            None
        }
    }
    #[cfg(target_os = "linux")]
    {
        let fd = stream.as_raw_fd();
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc == 0 && cred.pid > 0 {
            Some(cred.pid as u32)
        } else {
            None
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = stream;
        None
    }
}

/// Resolve the real current working directory of a same-user process by PID.
pub fn peer_process_cwd(pid: u32) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut vpi: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
        let ret = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDVNODEPATHINFO,
                0,
                (&mut vpi as *mut libc::proc_vnodepathinfo).cast::<libc::c_void>(),
                size,
            )
        };
        if ret <= 0 {
            return None;
        }
        let raw_bytes = unsafe {
            std::slice::from_raw_parts(
                vpi.pvi_cdir.vip_path.as_ptr().cast::<u8>(),
                std::mem::size_of_val(&vpi.pvi_cdir.vip_path),
            )
        };
        let end = raw_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_bytes.len());
        let s = std::str::from_utf8(&raw_bytes[..end]).ok()?.trim();
        if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

fn is_broad_shared_ancestor(p: &Path) -> bool {
    if matches!(
        p.to_str(),
        Some("/" | "/Users" | "/home" | "/tmp" | "/private/tmp" | "/var" | "/private/var")
    ) {
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        let canon_home = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        if p == home || p == canon_home {
            return true;
        }
    }
    false
}

/// Verify that a relayed `cwd` claim belongs to the connecting peer's actual workspace hierarchy
/// (either equal, an ancestor workspace root, or a subdirectory), defeating cross-workspace DoS.
pub fn claimed_cwd_matches_peer(claimed: &str, peer_cwd: &Path) -> bool {
    let trimmed = claimed.trim();
    if trimmed.is_empty() {
        return false;
    }
    let claimed_path = Path::new(trimmed);
    if !claimed_path.is_absolute() {
        return false;
    }
    let canon_peer = fs::canonicalize(peer_cwd).unwrap_or_else(|_| peer_cwd.to_path_buf());
    if let Ok(canon_claimed) = fs::canonicalize(claimed_path) {
        if canon_claimed == canon_peer {
            return true;
        }
        if is_broad_shared_ancestor(&canon_claimed) {
            return false;
        }
        return canon_claimed.starts_with(&canon_peer) || canon_peer.starts_with(&canon_claimed);
    }
    claimed_path == peer_cwd || claimed_path == canon_peer
}

pub fn bind_approval_listener_at(sock_path: &Path) -> Result<UnixListener> {
    validate_socket_path(sock_path)?;
    verify_socket_parent_safe(sock_path, true)?;

    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(
                "拒绝在符号链接目标上绑定审批 Socket".into(),
            ));
        }
        #[cfg(unix)]
        {
            if !meta.file_type().is_socket() {
                return Err(CageError::SafetyBlocked(
                    "审批 Socket 路径被非 Socket 文件占用".into(),
                ));
            }
        }
        match UnixStream::connect(sock_path) {
            Ok(_) => {
                return Err(CageError::Command(
                    "审批 Socket 已被另一个运行中的监听实例占用".into(),
                ));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                fs::remove_file(sock_path)?;
            }
            Err(e) => {
                return Err(CageError::Command(format!(
                    "无法确认既有审批 Socket 状态，拒绝覆盖：{e}"
                )));
            }
        }
    }

    let listener = UnixListener::bind(sock_path)?;
    #[cfg(unix)]
    {
        fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(listener)
}

pub fn request_interactive_approval(
    req: &PendingApprovalRequest,
    timeout: Duration,
) -> Result<Option<ApprovalDecisionMessage>> {
    let Some(sock) = default_approval_socket_path() else {
        return Ok(None);
    };
    request_interactive_approval_at(&sock, req, timeout)
}

pub fn request_interactive_approval_at(
    sock_path: &Path,
    req: &PendingApprovalRequest,
    timeout: Duration,
) -> Result<Option<ApprovalDecisionMessage>> {
    validate_socket_path(sock_path)?;
    verify_socket_parent_safe(sock_path, false)?;

    let Ok(meta) = fs::symlink_metadata(sock_path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝连接符号链接形式的审批 Socket".into(),
        ));
    }

    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    verify_peer_uid(&stream)?;

    let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
    let read_deadline = Instant::now() + timeout;

    let mut sanitized_req = req.clone();
    sanitized_req.agent = crate::guard::redact_secrets_in_text(&sanitized_req.agent);
    sanitized_req.project = crate::guard::redact_secrets_in_text(&sanitized_req.project);
    sanitized_req.cwd = sanitized_req
        .cwd
        .map(|c| crate::guard::redact_secrets_in_text(&c));
    sanitized_req.tool_name = crate::guard::redact_secrets_in_text(&sanitized_req.tool_name);
    sanitized_req.summary = crate::guard::redact_secrets_in_text(&sanitized_req.summary);
    sanitized_req.rule_verdict = sanitized_req
        .rule_verdict
        .map(|v| crate::guard::redact_secrets_in_text(&v));

    let wire = ApprovalWireMessage::Request {
        payload: sanitized_req,
    };
    let line = format!("{}\n", serde_json::to_string(&wire)?);
    if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
        return Ok(None);
    }

    match read_line_bounded_with_deadline(&mut stream, MAX_APPROVAL_LINE_BYTES, read_deadline) {
        Ok(resp_line) => {
            let trimmed = resp_line.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let msg: ApprovalDecisionMessage = serde_json::from_str(trimmed)?;
            if msg.request_id != req.request_id {
                return Err(CageError::SafetyBlocked(
                    "审批响应 request_id 与当前请求不匹配".into(),
                ));
            }
            Ok(Some(msg))
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(Some(ApprovalDecisionMessage {
                request_id: req.request_id.clone(),
                decision: ApprovalDecision::Timeout,
                reason: Some("审批通道等待超时，已降级为终端确认".into()),
            }))
        }
        Err(_) => Ok(None),
    }
}

pub fn send_approval_resolution(
    request_id: &str,
    decision: ApprovalDecision,
    reason: Option<&str>,
) -> Result<bool> {
    let Some(sock) = default_approval_admin_socket_path() else {
        return Ok(false);
    };
    let token = resolve_admin_token_for_socket(&sock);
    send_approval_resolution_with_token_at(&sock, request_id, decision, reason, token.as_deref())
}

pub fn send_approval_resolution_at(
    sock_path: &Path,
    request_id: &str,
    decision: ApprovalDecision,
    reason: Option<&str>,
) -> Result<bool> {
    send_approval_resolution_with_token_at(sock_path, request_id, decision, reason, None)
}

pub fn send_approval_resolution_with_token_at(
    sock_path: &Path,
    request_id: &str,
    decision: ApprovalDecision,
    reason: Option<&str>,
    token: Option<&str>,
) -> Result<bool> {
    validate_socket_path(sock_path)?;
    verify_socket_parent_safe(sock_path, false)?;
    let clean_id = request_id.trim();
    if clean_id.is_empty()
        || clean_id.len() > 128
        || !clean_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(CageError::SafetyBlocked("非法的审批 request_id".into()));
    }

    let Ok(meta) = fs::symlink_metadata(sock_path) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝连接符号链接形式的审批 Socket".into(),
        ));
    }

    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    verify_peer_uid(&stream)?;

    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));

    let wire = ApprovalWireMessage::Resolve {
        request_id: clean_id.to_string(),
        decision,
        reason: reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty()),
        token: token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()),
    };
    let line = format!("{}\n", serde_json::to_string(&wire)?);
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    match read_line_bounded_with_deadline(
        &mut stream,
        MAX_APPROVAL_LINE_BYTES,
        Instant::now() + Duration::from_millis(500),
    ) {
        Ok(ack) if !ack.trim().is_empty() => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(ack.trim()) {
                if let Some(ok) = v.get("ok").and_then(|b| b.as_bool()) {
                    return Ok(ok);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

pub fn list_pending_approvals() -> Result<Vec<PendingApprovalRequest>> {
    let Some(sock) = default_approval_admin_socket_path() else {
        return Ok(Vec::new());
    };
    let token = resolve_admin_token_for_socket(&sock);
    list_pending_approvals_with_token_at(&sock, token.as_deref())
}

pub fn list_pending_approvals_at(sock_path: &Path) -> Result<Vec<PendingApprovalRequest>> {
    list_pending_approvals_with_token_at(sock_path, None)
}

pub fn list_pending_approvals_with_token_at(
    sock_path: &Path,
    token: Option<&str>,
) -> Result<Vec<PendingApprovalRequest>> {
    validate_socket_path(sock_path)?;
    verify_socket_parent_safe(sock_path, false)?;

    let Ok(meta) = fs::symlink_metadata(sock_path) else {
        return Ok(Vec::new());
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝连接符号链接形式的审批 Socket".into(),
        ));
    }

    let mut stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(_) => return Ok(Vec::new()),
    };
    verify_peer_uid(&stream)?;

    let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));

    let wire = ApprovalWireMessage::List {
        token: token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()),
    };
    let line = format!("{}\n", serde_json::to_string(&wire)?);
    if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
        return Ok(Vec::new());
    }

    match read_line_bounded_with_deadline(
        &mut stream,
        MAX_APPROVAL_LINE_BYTES,
        Instant::now() + Duration::from_millis(300),
    ) {
        Ok(resp_line) => {
            let trimmed = resp_line.trim();
            if trimmed.is_empty() {
                return Ok(Vec::new());
            }
            let resp: ApprovalListResponse = serde_json::from_str(trimmed)?;
            if resp.ok == Some(false)
                || resp
                    .error
                    .as_deref()
                    .is_some_and(|msg| !msg.trim().is_empty())
            {
                return Err(CageError::SafetyBlocked(
                    resp.error
                        .filter(|e| !e.trim().is_empty())
                        .unwrap_or_else(|| "审批管理通道拒绝访问".into()),
                ));
            }
            Ok(resp.pending)
        }
        Err(_) => Ok(Vec::new()),
    }
}

/// Relay a sanitized guard or tool-trace event over the hook-facing `approval.sock`
/// when running inside a read-only `~/.config/cage` Seatbelt sandbox.
fn relay_telemetry_wire_at(sock_path: &Path, wire: &ApprovalWireMessage) -> bool {
    if validate_socket_path(sock_path).is_err()
        || verify_socket_parent_safe(sock_path, false).is_err()
    {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(sock_path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    let Ok(mut stream) = UnixStream::connect(sock_path) else {
        return false;
    };
    if verify_peer_uid(&stream).is_err() {
        return false;
    }
    let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
    let Ok(line) = serde_json::to_string(wire) else {
        return false;
    };
    if line.len() > 4 * 1024 {
        return false;
    }
    if stream.write_all(format!("{line}\n").as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }
    matches!(
        read_line_bounded_with_deadline(
            &mut stream,
            4 * 1024,
            Instant::now() + Duration::from_millis(80),
        ),
        Ok(ack) if !ack.is_empty() && ack.contains("\"ok\":true")
    )
}

pub fn relay_guard_event(event: &serde_json::Value) -> bool {
    let Some(sock) = default_approval_socket_path() else {
        return false;
    };
    relay_telemetry_wire_at(
        &sock,
        &ApprovalWireMessage::RecordGuardEvent {
            event: event.clone(),
        },
    )
}

pub fn relay_trace_event(event: &serde_json::Value) -> bool {
    let Some(sock) = default_approval_socket_path() else {
        return false;
    };
    relay_telemetry_wire_at(
        &sock,
        &ApprovalWireMessage::RecordTraceEvent {
            event: event.clone(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::time::Instant;

    fn short_test_sock_path(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("/tmp/cg_ap_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        dir.join("a.sock")
    }

    fn make_req(id: &str, summary: &str) -> PendingApprovalRequest {
        let now = Utc::now();
        PendingApprovalRequest {
            request_id: id.into(),
            agent: "Claude Code".into(),
            project: "moves".into(),
            cwd: Some("/tmp/moves".into()),
            tool_name: "Bash".into(),
            summary: summary.into(),
            rule_verdict: None,
            created_at: now,
            expires_at: now + chrono::Duration::seconds(55),
        }
    }

    #[test]
    fn generates_128bit_hex_request_id_and_enforces_sun_path_limit() {
        let id1 = generate_request_id();
        let id2 = generate_request_id();
        assert_eq!(id1.len(), 32);
        assert!(id1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(id1, id2);

        let too_long = PathBuf::from(format!("/tmp/{}.sock", "a".repeat(105)));
        assert!(bind_approval_listener_at(&too_long).is_err());
        assert!(request_interactive_approval_at(
            &too_long,
            &make_req(&id1, "echo ok"),
            Duration::from_secs(1)
        )
        .is_err());
    }

    #[test]
    fn fails_fast_under_50ms_when_socket_offline() {
        let sock = short_test_sock_path("offline");
        let req = make_req(&generate_request_id(), "git status");
        let start = Instant::now();
        let res = request_interactive_approval_at(&sock, &req, Duration::from_secs(5)).unwrap();
        assert!(res.is_none());
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "offline connect took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn rejects_symlink_socket_and_enforces_0700_0600_perms() {
        let sock = short_test_sock_path("perms");
        let parent = sock.parent().unwrap().to_path_buf();
        let listener = bind_approval_listener_at(&sock).unwrap();

        #[cfg(unix)]
        {
            let dir_mode = fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
            let sock_mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(sock_mode, 0o600);
        }
        drop(listener);

        #[cfg(unix)]
        {
            let _ = fs::remove_file(&sock);
            std::os::unix::fs::symlink("/tmp/nonexistent_target", &sock).unwrap();
            assert!(bind_approval_listener_at(&sock).is_err());
            let req = make_req(&generate_request_id(), "ls");
            assert!(request_interactive_approval_at(&sock, &req, Duration::from_secs(1)).is_err());
        }

        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn roundtrips_allow_deny_timeout_and_rejects_mismatched_request_id() {
        let sock = short_test_sock_path("rt");
        let parent = sock.parent().unwrap().to_path_buf();
        let listener = bind_approval_listener_at(&sock).unwrap();

        let id_ok = generate_request_id();
        let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        let mut req_ok = make_req(&id_ok, &format!("curl -H {fake_ant}"));
        req_ok.agent = format!("Agent-{fake_ant}");
        req_ok.project = format!("Proj-{fake_ant}");
        req_ok.cwd = Some(format!("/tmp/proj-{fake_ant}"));
        req_ok.tool_name = format!("Tool-{fake_ant}");
        req_ok.rule_verdict = Some(format!("Warn-{fake_ant}"));

        // Server thread handles 3 connections: 1) Allow + verify peer UID + full-field redaction, 2) Mismatched ID, 3) Timeout
        let id_ok_srv = id_ok.clone();
        let handle = std::thread::spawn(move || {
            // 1. Allow
            let (mut s1, _) = listener.accept().unwrap();
            verify_peer_uid(&s1).unwrap();
            let mut line = String::new();
            BufReader::new(&s1).read_line(&mut line).unwrap();
            let wire: ApprovalWireMessage = serde_json::from_str(line.trim()).unwrap();
            match wire {
                ApprovalWireMessage::Request { payload } => {
                    assert_eq!(payload.request_id, id_ok_srv);
                    assert!(!payload.agent.contains("sk-ant-api03-"));
                    assert!(!payload.project.contains("sk-ant-api03-"));
                    assert!(!payload.cwd.as_deref().unwrap_or("").contains("sk-ant-api03-"));
                    assert!(!payload.tool_name.contains("sk-ant-api03-"));
                    assert!(!payload.summary.contains("sk-ant-api03-"));
                    assert!(!payload.rule_verdict.as_deref().unwrap_or("").contains("sk-ant-api03-"));
                }
                _ => panic!("expected request"),
            }
            let reply = serde_json::to_string(&ApprovalDecisionMessage {
                request_id: id_ok_srv.clone(),
                decision: ApprovalDecision::Allow,
                reason: None,
            })
            .unwrap();
            writeln!(s1, "{reply}").unwrap();
            s1.flush().unwrap();

            // 2. Mismatched request_id -> client must reject
            let (mut s2, _) = listener.accept().unwrap();
            let mut l2 = String::new();
            BufReader::new(&s2).read_line(&mut l2).unwrap();
            let bad_reply = serde_json::to_string(&ApprovalDecisionMessage {
                request_id: "wrong-id".into(),
                decision: ApprovalDecision::Allow,
                reason: None,
            })
            .unwrap();
            writeln!(s2, "{bad_reply}").unwrap();
            s2.flush().unwrap();

            // 3. Timeout: hold stream open past client read timeout
            let (s3, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(250));
            drop(s3);
        });

        let got1 =
            request_interactive_approval_at(&sock, &req_ok, Duration::from_secs(2))
                .unwrap()
                .unwrap();
        assert_eq!(got1.decision, ApprovalDecision::Allow);
        assert_eq!(got1.request_id, id_ok);

        let req_mismatch = make_req(&generate_request_id(), "git push");
        assert!(request_interactive_approval_at(&sock, &req_mismatch, Duration::from_secs(2)).is_err());

        let req_timeout = make_req(&generate_request_id(), "npm publish");
        let got3 =
            request_interactive_approval_at(&sock, &req_timeout, Duration::from_millis(80))
                .unwrap()
                .unwrap();
        assert_eq!(got3.decision, ApprovalDecision::Timeout);

        handle.join().unwrap();
        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn send_approval_resolution_at_writes_resolve_wire_message() {
        let sock = short_test_sock_path("res");
        let parent = sock.parent().unwrap().to_path_buf();
        let listener = bind_approval_listener_at(&sock).unwrap();
        let id = generate_request_id();
        let id_srv = id.clone();

        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&s).read_line(&mut line).unwrap();
            let msg: ApprovalWireMessage = serde_json::from_str(line.trim()).unwrap();
            match msg {
                ApprovalWireMessage::Resolve {
                    request_id,
                    decision,
                    reason,
                    ..
                } => {
                    assert_eq!(request_id, id_srv);
                    assert_eq!(decision, ApprovalDecision::Deny);
                    assert_eq!(reason.as_deref(), Some("blocked by operator"));
                }
                _ => panic!("expected resolve"),
            }
            writeln!(s, r#"{{"ok":true}}"#).unwrap();
        });

        let ok = send_approval_resolution_at(
            &sock,
            &id,
            ApprovalDecision::Deny,
            Some("blocked by operator"),
        )
        .unwrap();
        assert!(ok);
        h.join().unwrap();

        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn bounded_deadline_reader_defeats_slowloris_and_oversized_lines() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let drip = std::thread::spawn(move || {
            for _ in 0..8 {
                let _ = writer.write_all(b"a");
                std::thread::sleep(Duration::from_millis(35));
            }
        });
        let started = Instant::now();
        let err = read_line_bounded_with_deadline(
            &mut reader,
            1024,
            Instant::now() + Duration::from_millis(120),
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(400));
        let _ = drip.join();

        let (mut writer2, mut reader2) = UnixStream::pair().unwrap();
        let big = std::thread::spawn(move || {
            let _ = writer2.write_all(&vec![b'x'; 2048]);
        });
        let err2 = read_line_bounded_with_deadline(
            &mut reader2,
            256,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::InvalidData);
        let _ = big.join();
    }

    #[test]
    fn rejects_symlinked_socket_parent_and_does_not_leak_admin_token_to_custom_socket() {
        let base = PathBuf::from(format!("/tmp/cg_ap_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_dir = base.join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_parent = base.join("sym");
        std::os::unix::fs::symlink(&real_dir, &sym_parent).unwrap();

        assert!(
            bind_approval_listener_at(&sym_parent.join("a.sock")).is_err(),
            "binding inside a symlinked parent dir must be rejected"
        );
        assert_eq!(
            resolve_admin_token_for_socket(Path::new("/tmp/custom-untrusted.sock")),
            None,
            "default admin token must never be attached to a non-default socket path"
        );

        let loose_tok = real_dir.join("loose.token");
        fs::write(&loose_tok, "secret-token\n").unwrap();
        fs::set_permissions(&loose_tok, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_approval_admin_token(&loose_tok), None);
        fs::set_permissions(&loose_tok, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_approval_admin_token(&loose_tok).as_deref(),
            Some("secret-token")
        );

        assert!(bind_approval_listener_at(&sym_parent.join("nested").join("b.sock")).is_err());

        let err_sock = real_dir.join("err.sock");
        let listener = bind_approval_listener_at(&err_sock).unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = read_line_bounded_with_deadline(
                    &mut s,
                    MAX_APPROVAL_LINE_BYTES,
                    Instant::now() + Duration::from_secs(2),
                );
                let _ = s.write_all(b"{\"ok\":false,\"error\":\"unauthorized\"}\n");
            }
        });
        let list_res = list_pending_approvals_with_token_at(&err_sock, Some("bad"));
        let _ = srv.join();
        assert!(list_res.is_err());

        assert!(!claimed_cwd_matches_peer("/tmp", &real_dir));
        assert!(!claimed_cwd_matches_peer("/Users", &real_dir));
        assert!(claimed_cwd_matches_peer(&real_dir.display().to_string(), &real_dir));

        let _ = fs::remove_dir_all(&base);
    }
}
