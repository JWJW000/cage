use super::MAX_UNIX_SOCKET_PATH_BYTES;
use crate::{CageError, Result};
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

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
            Ok(0) => {
                if !buf.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "IPC line ended before newline",
                    ));
                }
                break;
            }
            Ok(n) => {
                if let Some(nl_pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    if nl_pos + 1 < n {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "IPC frame contained trailing bytes after newline",
                        ));
                    }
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

pub(super) fn verify_socket_parent_safe(sock_path: &Path, create_and_harden: bool) -> Result<()> {
    let Some(parent) = sock_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    if is_system_temp_root(parent) {
        if create_and_harden {
            return Err(CageError::SafetyBlocked(
                "审批 Socket 不能直接绑定在系统共享 /tmp 根目录，请使用用户私有子目录".into(),
            ));
        }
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
            use std::os::unix::fs::OpenOptionsExt;
            let my_uid = unsafe { libc::geteuid() };
            let dir_file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(parent)?;
            let dir_meta = dir_file.metadata()?;
            if !dir_meta.is_dir() {
                return Err(CageError::SafetyBlocked(
                    "审批 Socket 父路径必须为普通目录".into(),
                ));
            }
            if dir_meta.uid() != my_uid {
                return Err(CageError::SafetyBlocked(
                    "审批 Socket 父目录不属于当前用户，拒绝绑定".into(),
                ));
            }
            if unsafe { libc::fchmod(dir_file.as_raw_fd(), 0o700) } != 0 {
                return Err(CageError::Io(std::io::Error::last_os_error()));
            }
        }
    }
    Ok(())
}

pub(super) fn validate_socket_path(sock_path: &Path) -> Result<()> {
    let raw = sock_path.as_os_str();
    if raw.is_empty() {
        return Err(CageError::SafetyBlocked("审批 Socket 路径不能为空".into()));
    }
    if !sock_path.is_absolute() {
        return Err(CageError::SafetyBlocked(
            "审批 Socket 路径必须为绝对路径".into(),
        ));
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
        if (len as usize) != std::mem::size_of::<libc::xucred>() {
            return Err(CageError::SafetyBlocked(
                "审批 Socket 对端凭据长度异常，拒绝连接".into(),
            ));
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
        if (len as usize) != std::mem::size_of::<libc::ucred>() {
            return Err(CageError::SafetyBlocked(
                "审批 Socket 对端凭据长度异常，拒绝连接".into(),
            ));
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
        if ret < size {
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
        let s = std::str::from_utf8(&raw_bytes[..end]).ok()?;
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
    if p.parent().is_none() {
        return true;
    }
    if matches!(
        p.to_str(),
        Some(
            "/" | "/Users"
                | "/home"
                | "/tmp"
                | "/private/tmp"
                | "/var"
                | "/private/var"
                | "/private"
                | "/etc"
                | "/private/etc"
                | "/usr"
                | "/System"
                | "/Library"
                | "/Applications"
                | "/Volumes"
                | "/opt"
                | "/root"
        )
    ) {
        return true;
    }
    let tmp = std::env::temp_dir();
    let canon_tmp = fs::canonicalize(&tmp).unwrap_or_else(|_| tmp.clone());
    if p == tmp || p == canon_tmp {
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        let canon_home = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        if p == home || p == canon_home || home.starts_with(p) || canon_home.starts_with(p) {
            return true;
        }
    }
    false
}

/// Verify that a relayed `cwd` claim matches the connecting peer's actual directory
/// or an ancestor workspace root within the same Git repository, defeating cross-workspace DoS.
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
        if is_broad_shared_ancestor(&canon_claimed) || is_broad_shared_ancestor(&canon_peer) {
            return false;
        }
        if !canon_peer.starts_with(&canon_claimed) {
            return false;
        }
        let Ok(Some(claimed_git)) = crate::system::resolve_git_toplevel_checked(&canon_claimed) else {
            return false;
        };
        let Ok(Some(peer_git)) = crate::system::resolve_git_toplevel_checked(&canon_peer) else {
            return false;
        };
        return claimed_git == peer_git;
    }
    claimed_path == peer_cwd || claimed_path == canon_peer
}

pub struct BoundApprovalListener {
    listener: UnixListener,
    _lock: Option<fs::File>,
}

impl std::ops::Deref for BoundApprovalListener {
    type Target = UnixListener;

    fn deref(&self) -> &Self::Target {
        &self.listener
    }
}

#[cfg(unix)]
fn try_acquire_socket_lock(sock_path: &Path) -> Result<fs::File> {
    use std::ffi::OsString;
    use std::os::unix::fs::OpenOptionsExt;

    let mut lock_os = OsString::from(sock_path.as_os_str());
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);

    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(
                "审批 Socket 锁路径不是普通文件，拒绝绑定".into(),
            ));
        }
    }

    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(&lock_path)?;

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CageError::SafetyBlocked(
            "审批 Socket 锁句柄不是普通文件，拒绝绑定".into(),
        ));
    }
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        return Err(CageError::SafetyBlocked(
            "审批 Socket 锁文件不属于当前用户，拒绝绑定".into(),
        ));
    }
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::PermissionDenied
        ) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(CageError::Command(
                "审批 Socket 已被另一个运行中的监听实例占用".into(),
            ));
        }
        return Err(CageError::Io(err));
    }
    Ok(file)
}

pub fn bind_approval_listener_at(sock_path: &Path) -> Result<BoundApprovalListener> {
    validate_socket_path(sock_path)?;
    verify_socket_parent_safe(sock_path, true)?;

    #[cfg(unix)]
    let lock_file = Some(try_acquire_socket_lock(sock_path)?);
    #[cfg(not(unix))]
    let lock_file: Option<fs::File> = None;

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
        let sock_meta = fs::symlink_metadata(sock_path)?;
        let my_uid = unsafe { libc::geteuid() };
        if sock_meta.file_type().is_symlink()
            || !sock_meta.file_type().is_socket()
            || sock_meta.uid() != my_uid
        {
            return Err(CageError::SafetyBlocked(
                "审批 Socket 绑定后状态异常，已中止".into(),
            ));
        }
        fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(BoundApprovalListener {
        listener,
        _lock: lock_file,
    })
}
