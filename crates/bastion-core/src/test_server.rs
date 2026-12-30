//! Real in-process SSH + SFTP + TCP-Forward test server built on `russh` + `russh-sftp`.
//! Used by both Rust integration tests and opaque-box CLI/E2E verification (`bastion test-server`).

use crate::known_hosts::fingerprint_sha256;
use crate::{BastionError, Result};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Handler, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::extensions::{LimitsExtension, PosixRenameExtension, LIMITS, POSIX_RENAME};
use russh_sftp::protocol::{
    Attrs, Data, ExtendedReply, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle,
    SftpString, Status, StatusCode, Version,
};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};

#[derive(Clone)]
pub struct TestServerConfig {
    pub username: String,
    pub password: Option<String>,
    pub authorized_keys: Vec<PublicKey>,
    pub sftp_root: PathBuf,
    pub host_key: Option<PrivateKey>,
}

pub struct RunningTestServer {
    pub addr: SocketAddr,
    pub host_fingerprint: String,
    pub host_public_key: PublicKey,
    shutdown: server::RunningServerHandle,
    _task: tokio::task::JoinHandle<()>,
}

impl RunningTestServer {
    pub async fn shutdown(self) {
        self.shutdown.shutdown("test complete".into());
        let _ = self._task.await;
    }
}

pub async fn start_test_server(bind_addr: &str, cfg: TestServerConfig) -> Result<RunningTestServer> {
    std::fs::create_dir_all(&cfg.sftp_root)?;
    let host_key = match cfg.host_key.clone() {
        Some(k) => k,
        None => PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .map_err(|e| BastionError::Ssh(format!("生成测试主机密钥失败: {e}")))?,
    };
    let host_public_key = host_key.public_key().clone();
    let host_fingerprint = fingerprint_sha256(&host_public_key);

    let ssh_cfg = Arc::new(server::Config {
        keys: vec![host_key],
        auth_rejection_time: std::time::Duration::from_millis(20),
        auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
        window_size: 16 * 1024 * 1024,
        maximum_packet_size: 65535,
        channel_buffer_size: 512,
        nodelay: true,
        ..Default::default()
    });

    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(BastionError::SafetyBlocked(format!(
            "test-server 仅允许监听回环地址 (loopback)，拒绝绑定 {addr}"
        )));
    }

    let mut srv = TestSshServer {
        state: Arc::new(SharedServerState {
            username: cfg.username,
            password: cfg.password,
            authorized_keys: cfg.authorized_keys,
            sftp_root: cfg.sftp_root.canonicalize().unwrap_or(cfg.sftp_root),
        }),
    };

    let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let running = srv.run_on_socket(ssh_cfg, &listener);
        let _ = handle_tx.send(running.handle());
        let _ = running.await;
    });

    let shutdown = handle_rx
        .await
        .map_err(|_| BastionError::Ssh("测试 SSH 服务启动失败".into()))?;

    Ok(RunningTestServer {
        addr,
        host_fingerprint,
        host_public_key,
        shutdown,
        _task: task,
    })
}

struct SharedServerState {
    username: String,
    password: Option<String>,
    authorized_keys: Vec<PublicKey>,
    sftp_root: PathBuf,
}

#[derive(Clone)]
struct TestSshServer {
    state: Arc<SharedServerState>,
}

impl server::Server for TestSshServer {
    type Handler = TestSshConnection;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        TestSshConnection {
            state: Arc::clone(&self.state),
            channels: Arc::new(Mutex::new(HashMap::new())),
            shell_channels: Arc::new(Mutex::new(HashMap::new())),
            reverse_forwards: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

type ReverseForwardMap = Arc<Mutex<HashMap<(String, u16), watch::Sender<bool>>>>;

struct TestSshConnection {
    state: Arc<SharedServerState>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    shell_channels: Arc<Mutex<HashMap<ChannelId, String>>>,
    reverse_forwards: ReverseForwardMap,
}

impl Drop for TestSshConnection {
    fn drop(&mut self) {
        if let Ok(mut map) = self.reverse_forwards.try_lock() {
            for (_, tx) in map.drain() {
                let _ = tx.send(true);
            }
        }
    }
}

impl Handler for TestSshConnection {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> std::result::Result<Auth, Self::Error> {
        if user == self.state.username
            && self.state.password.as_deref() == Some(password)
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        if user == self.state.username
            && self.state.authorized_keys.iter().any(|k| k == key.public_key)
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let id = channel.id();
        self.channels.lock().await.insert(id, channel);
        let _ = reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_success(channel)?;
        self.shell_channels.lock().await.insert(channel, String::new());
        let greeting = format!("bastion-test-shell ({}) $ ", self.state.username);
        session.data(channel, greeting.into_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let mut shells = self.shell_channels.lock().await;
        if let Some(buf) = shells.get_mut(&channel) {
            let text = String::from_utf8_lossy(data);
            for ch in text.chars() {
                if ch == '\r' || ch == '\n' {
                    let cmd = buf.trim().to_string();
                    buf.clear();
                    if cmd == "exit" {
                        session.data(channel, b"\r\nbye\r\n".to_vec())?;
                        // Match RFC 4254 §6.10 OpenSSH order: EOF -> exit-status -> close.
                        session.eof(channel)?;
                        session.exit_status_request(channel, 0)?;
                        session.close(channel)?;
                        shells.remove(&channel);
                        return Ok(());
                    }
                    let reply = if cmd.is_empty() {
                        "\r\nbastion-test-shell $ ".to_string()
                    } else if let Some(rest) = cmd.strip_prefix("echo ") {
                        format!("\r\n{rest}\r\nbastion-test-shell $ ")
                    } else if cmd == "whoami" {
                        format!("\r\n{}\r\nbastion-test-shell $ ", self.state.username)
                    } else if cmd == "pwd" {
                        format!("\r\n{}\r\nbastion-test-shell $ ", self.state.sftp_root.display())
                    } else {
                        format!("\r\nok:{cmd}\r\nbastion-test-shell $ ")
                    };
                    session.data(channel, reply.into_bytes())?;
                } else {
                    buf.push(ch);
                }
            }
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_success(channel)?;
        let cmd = String::from_utf8_lossy(data).trim().to_string();
        let (code, stdout) = if cmd.contains("OS=$(uname") || cmd.contains("MEM_TOTAL_MB") {
            (
                0,
                "OS=Linux\nHOST=bastion-test-node\nLOAD=0.25\nUPTIME_SECS=90000\nMEM_TOTAL_MB=8192\nMEM_USED_MB=2048\nCPU_PCT=12.5\nDISK_PCT=37\n"
                    .to_string(),
            )
        } else if let Some(rest) = cmd.strip_prefix("echo ") {
            (0, format!("{rest}\n"))
        } else if cmd == "whoami" {
            (0, format!("{}\n", self.state.username))
        } else if cmd == "hostname" {
            (0, "bastion-test-node\n".to_string())
        } else if cmd == "false" {
            (1, String::new())
        } else if let Some(code_str) = cmd.strip_prefix("exit-code ") {
            let parsed = code_str.trim().parse::<u32>().unwrap_or(1);
            (parsed, String::new())
        } else {
            (0, format!("exec:{cmd}\n"))
        };
        if !stdout.is_empty() {
            session.data(channel, stdout.into_bytes())?;
        }
        // Emit EOF before exit-status (per RFC 4254 §6.10 / real OpenSSH) so tests verify
        // clients never drop remote ExitStatus on ChannelMsg::Eof.
        session.eof(channel)?;
        session.exit_status_request(channel, code)?;
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let maybe_channel = self.channels.lock().await.remove(&channel_id);
        let Some(channel) = maybe_channel else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let sftp_handler = RootedSftpHandler::new(self.state.sftp_root.clone());
        // Spawn SFTP server task so concurrent exec / direct-tcpip channels are never blocked.
        tokio::spawn(async move {
            russh_sftp::server::run(channel.into_stream(), sftp_handler).await;
        });
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        let Ok(mut upstream) = TcpStream::connect(&target).await else {
            let _ = reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        let _ = upstream.set_nodelay(true);
        let _ = reply.accept().await;
        tokio::spawn(async move {
            let mut ssh_stream = channel.into_stream();
            let (mut sr, mut sw) = tokio::io::split(&mut ssh_stream);
            let (mut tr, mut tw) = upstream.split();
            let a = async {
                let mut buf = [0u8; 8192];
                loop {
                    let n = sr.read(&mut buf).await?;
                    if n == 0 {
                        let _ = tw.shutdown().await;
                        break;
                    }
                    tw.write_all(&buf[..n]).await?;
                }
                Ok::<(), std::io::Error>(())
            };
            let b = async {
                let mut buf = [0u8; 8192];
                loop {
                    let n = tr.read(&mut buf).await?;
                    if n == 0 {
                        let _ = sw.shutdown().await;
                        break;
                    }
                    sw.write_all(&buf[..n]).await?;
                }
                Ok::<(), std::io::Error>(())
            };
            let _ = tokio::join!(a, b);
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        let req_addr = address.trim();
        let bind_host = if req_addr.is_empty() || req_addr.eq_ignore_ascii_case("localhost") {
            "127.0.0.1".to_string()
        } else if req_addr
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        {
            req_addr.to_string()
        } else {
            // Loopback-only guard matching start_test_server safety invariant.
            return Ok(false);
        };
        let Ok(req_port) = u16::try_from(*port) else {
            return Ok(false);
        };
        let Ok(listener) = TcpListener::bind((bind_host.as_str(), req_port)).await else {
            return Ok(false);
        };
        let Ok(local_addr) = listener.local_addr() else {
            return Ok(false);
        };
        if !local_addr.ip().is_loopback() {
            return Ok(false);
        }
        let actual_port = local_addr.port();
        *port = u32::from(actual_port);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let key_addr = if req_addr.is_empty() {
            "127.0.0.1".to_string()
        } else {
            req_addr.to_string()
        };
        self.reverse_forwards
            .lock()
            .await
            .insert((key_addr.clone(), actual_port), shutdown_tx);

        let handle = session.handle();
        let connected_addr = key_addr;
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut tcp, peer)) = accepted else {
                    break;
                };
                let handle_c = handle.clone();
                let addr_c = connected_addr.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let Ok(ch) = handle_c
                        .channel_open_forwarded_tcpip(
                            addr_c,
                            u32::from(actual_port),
                            peer.ip().to_string(),
                            u32::from(peer.port()),
                        )
                        .await
                    else {
                        return;
                    };
                    let mut ssh_stream = ch.into_stream();
                    tokio::select! {
                        _ = conn_shutdown.changed() => {}
                        _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream) => {}
                    }
                });
            }
        });
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        let Ok(port_u16) = u16::try_from(port) else {
            return Ok(false);
        };
        let req_addr = address.trim();
        let key_addr = if req_addr.is_empty() {
            "127.0.0.1".to_string()
        } else {
            req_addr.to_string()
        };
        let removed = self
            .reverse_forwards
            .lock()
            .await
            .remove(&(key_addr, port_u16));
        if let Some(tx) = removed {
            let _ = tx.send(true);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

struct RootedSftpHandler {
    root: PathBuf,
    next_handle: u64,
    open_files: HashMap<SftpHandle, std::fs::File>,
    open_dirs: HashMap<SftpHandle, (Vec<File>, usize)>,
}

impl RootedSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_handle: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self, prefix: &str) -> SftpHandle {
        let h = format!("{prefix}-{}", self.next_handle);
        self.next_handle += 1;
        SftpHandle::from(h)
    }

    fn resolve_path(&self, raw: &str) -> std::result::Result<PathBuf, StatusCode> {
        let trimmed = raw.trim();
        let mut rel = PathBuf::new();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                Component::ParentDir => {
                    rel.pop();
                }
                Component::Normal(p) => rel.push(p),
            }
        }
        let joined = self.root.join(rel);
        // Verify deepest existing ancestor stays inside `self.root` (blocks symlink escape).
        let mut probe = joined.clone();
        loop {
            if probe.exists() {
                let canon = probe.canonicalize().map_err(|_| StatusCode::PermissionDenied)?;
                if !canon.starts_with(&self.root) {
                    return Err(StatusCode::PermissionDenied);
                }
                break;
            }
            if !probe.pop() {
                break;
            }
        }
        Ok(joined)
    }

    fn virtual_path(&self, abs: &Path) -> String {
        let stripped = abs.strip_prefix(&self.root).unwrap_or(Path::new(""));
        let s = stripped.to_string_lossy().replace('\\', "/");
        if s.is_empty() {
            "/".into()
        } else {
            format!("/{s}")
        }
    }

    fn attrs_for(meta: &std::fs::Metadata) -> FileAttributes {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mut a = FileAttributes {
                size: Some(meta.len()),
                uid: Some(meta.uid()),
                user: None,
                gid: Some(meta.gid()),
                group: None,
                permissions: Some(meta.mode()),
                atime: Some(meta.atime() as u32),
                mtime: Some(meta.mtime() as u32),
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                a.set_symlink(true);
            } else if ft.is_dir() {
                a.set_dir(true);
            } else if ft.is_file() {
                a.set_regular(true);
            }
            a
        }
        #[cfg(not(unix))]
        {
            let mut a = FileAttributes {
                size: Some(meta.len()),
                ..Default::default()
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                a.set_symlink(true);
            } else if ft.is_dir() {
                a.set_dir(true);
            } else {
                a.set_regular(true);
            }
            a
        }
    }

    fn status_ok(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        }
    }
}

impl russh_sftp::server::Handler for RootedSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> std::result::Result<Version, Self::Error> {
        let mut v = Version::new();
        v.extensions.insert(LIMITS.to_string(), "1".to_string());
        v.extensions
            .insert(POSIX_RENAME.to_string(), "1".to_string());
        Ok(v)
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> std::result::Result<Name, Self::Error> {
        let p = self.resolve_path(&path)?;
        let vp = self.virtual_path(&p);
        Ok(Name {
            id,
            files: vec![File::dummy(vp)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> std::result::Result<Attrs, Self::Error> {
        let p = self.resolve_path(&path)?;
        let meta = std::fs::metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_for(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> std::result::Result<Attrs, Self::Error> {
        let p = self.resolve_path(&path)?;
        let meta = std::fs::symlink_metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_for(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> std::result::Result<Attrs, Self::Error> {
        let f = self
            .open_files
            .get(&handle)
            .ok_or(StatusCode::Failure)?;
        let meta = f.metadata().map_err(|_| StatusCode::Failure)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_for(&meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> std::result::Result<Status, Self::Error> {
        let p = self.resolve_path(&path)?;
        #[cfg(unix)]
        if let Some(perms) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(perms & 0o7777));
        }
        Ok(Self::status_ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> std::result::Result<Status, Self::Error> {
        let f = self.open_files.get(&handle).ok_or(StatusCode::Failure)?;
        #[cfg(unix)]
        if let Some(perms) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(perms & 0o7777));
        }
        let _ = f;
        let _ = attrs;
        Ok(Self::status_ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> std::result::Result<Handle, Self::Error> {
        let p = self.resolve_path(&path)?;
        let rd = std::fs::read_dir(&p).map_err(|_| StatusCode::NoSuchFile)?;
        let mut files = Vec::new();
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if let Ok(meta) = std::fs::symlink_metadata(item.path()) {
                files.push(File {
                    filename: name,
                    longname: String::new(),
                    attrs: Self::attrs_for(&meta),
                });
            }
        }
        let handle = self.alloc_handle("dir");
        self.open_dirs.insert(handle.clone(), (files, 0));
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> std::result::Result<Name, Self::Error> {
        const READDIR_BATCH_SIZE: usize = 100;
        let Some((files, cursor)) = self.open_dirs.get_mut(&handle) else {
            return Err(StatusCode::Failure);
        };
        if *cursor >= files.len() {
            return Err(StatusCode::Eof);
        }
        let end = (*cursor + READDIR_BATCH_SIZE).min(files.len());
        let batch = files[*cursor..end].to_vec();
        *cursor = end;
        Ok(Name { id, files: batch })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> std::result::Result<Handle, Self::Error> {
        let p = self.resolve_path(&filename)?;
        let mut opts = OpenOptions::new();
        opts.read(pflags.contains(OpenFlags::READ) || !pflags.contains(OpenFlags::WRITE));
        opts.write(pflags.contains(OpenFlags::WRITE));
        if pflags.contains(OpenFlags::CREATE | OpenFlags::EXCLUDE) {
            opts.create_new(true);
        } else {
            opts.create(pflags.contains(OpenFlags::CREATE));
            opts.truncate(pflags.contains(OpenFlags::TRUNCATE));
        }
        opts.append(pflags.contains(OpenFlags::APPEND));
        #[cfg(unix)]
        if let Some(perms) = attrs.permissions {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(perms & 0o7777);
        }
        #[cfg(not(unix))]
        let _ = attrs;
        let file = opts.open(&p).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
            std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
            _ => StatusCode::Failure,
        })?;
        #[cfg(unix)]
        if pflags.contains(OpenFlags::CREATE) {
            if let Some(perms) = attrs.permissions {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(std::fs::Permissions::from_mode(perms & 0o7777));
            }
        }
        let handle = self.alloc_handle("file");
        self.open_files.insert(handle.clone(), file);
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> std::result::Result<Data, Self::Error> {
        let file = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        let cap = (len as usize).min(256 * 1024);
        let mut buf = vec![0u8; cap];
        let n = file.read(&mut buf).map_err(|_| StatusCode::Failure)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> std::result::Result<Status, Self::Error> {
        let file = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        file.write_all(&data).map_err(|_| StatusCode::Failure)?;
        Ok(Self::status_ok(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> std::result::Result<Status, Self::Error> {
        self.open_files.remove(&handle);
        self.open_dirs.remove(&handle);
        Ok(Self::status_ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> std::result::Result<Status, Self::Error> {
        let p = self.resolve_path(&path)?;
        std::fs::create_dir(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Self::status_ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> std::result::Result<Status, Self::Error> {
        let p = self.resolve_path(&path)?;
        std::fs::remove_dir(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Self::status_ok(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> std::result::Result<Status, Self::Error> {
        let p = self.resolve_path(&filename)?;
        std::fs::remove_file(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Self::status_ok(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> std::result::Result<Status, Self::Error> {
        let old = self.resolve_path(&oldpath)?;
        let new = self.resolve_path(&newpath)?;
        std::fs::rename(&old, &new).map_err(|_| StatusCode::Failure)?;
        Ok(Self::status_ok(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        mut data: Vec<u8>,
    ) -> std::result::Result<Packet, Self::Error> {
        match request.as_str() {
            LIMITS => {
                let ext = LimitsExtension {
                    max_packet_len: 262_144,
                    max_read_len: 261_120,
                    max_write_len: 261_120,
                    max_open_handles: 65_536,
                };
                let bytes = russh_sftp::ser::to_bytes(&ext)
                    .map_err(|_| StatusCode::BadMessage)?
                    .to_vec();
                Ok(Packet::ExtendedReply(ExtendedReply { id, data: bytes }))
            }
            POSIX_RENAME => {
                let mut payload = bytes::Bytes::from(std::mem::take(&mut data));
                let parsed: PosixRenameExtension =
                    russh_sftp::de::from_bytes(&mut payload).map_err(|_| StatusCode::BadMessage)?;
                let old = self.resolve_path(&parsed.oldpath)?;
                let new = self.resolve_path(&parsed.newpath)?;
                std::fs::rename(&old, &new).map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
                    std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
                    _ => StatusCode::Failure,
                })?;
                Ok(Packet::Status(Self::status_ok(id)))
            }
            _ => Err(StatusCode::OpUnsupported),
        }
    }
}
