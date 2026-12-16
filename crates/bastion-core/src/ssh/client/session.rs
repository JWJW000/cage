use super::auth::authenticate_handle;
use super::handler::{
    resolve_hop_host_key_policy, BastionClientHandler, HostKeyDecisionSlot, RemoteForwardMap,
};
use super::jump::{connect_tcp_fast, lazy_keychain_resolver, resolve_jump_spec};
use crate::ssh::{
    ConnectHooks, ConnectRequest, HostKeyPolicy, TerminalExitEvent, TerminalOutputChunk,
};
use crate::{BastionError, Result};
use base64::Engine as _;
use russh::client::{self, Config, Handle};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::rawsession::Limits;
use russh_sftp::client::{Config as SftpConfig, RawSftpSession};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{mpsc, Mutex, RwLock};

const POST_EOF_GRACE: Duration = Duration::from_millis(500);
const POST_EOF_EXIT_GRACE: Duration = Duration::from_millis(50);
const SHELL_WRITE_COALESCE_MAX: usize = 32 * 1024;
const SHELL_OUTPUT_COALESCE_WINDOW: Duration = Duration::from_millis(4);
const SHELL_OUTPUT_COALESCE_MAX: usize = 32 * 1024;
const SFTP_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const SFTP_REQUEST_TIMEOUT_SECS: u64 = 20;

const STANDARD_PTY_MODES: &[(russh::Pty, u32)] = &[
    (russh::Pty::VINTR, 0x03),
    (russh::Pty::VQUIT, 0x1c),
    (russh::Pty::VERASE, 0x7f),
    (russh::Pty::VKILL, 0x15),
    (russh::Pty::VEOF, 0x04),
    (russh::Pty::VSTART, 0x11),
    (russh::Pty::VSTOP, 0x13),
    (russh::Pty::VSUSP, 0x1a),
    (russh::Pty::VWERASE, 0x17),
    (russh::Pty::VLNEXT, 0x16),
    (russh::Pty::ICRNL, 1),
    (russh::Pty::IXON, 1),
    (russh::Pty::IUTF8, 1),
    (russh::Pty::ISIG, 1),
    (russh::Pty::ICANON, 1),
    (russh::Pty::ECHO, 1),
    (russh::Pty::ECHOE, 1),
    (russh::Pty::ECHOK, 1),
    (russh::Pty::ECHOCTL, 1),
    (russh::Pty::ECHOKE, 1),
    (russh::Pty::IEXTEN, 1),
    (russh::Pty::OPOST, 1),
    (russh::Pty::ONLCR, 1),
    (russh::Pty::TTY_OP_ISPEED, 38_400),
    (russh::Pty::TTY_OP_OSPEED, 38_400),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum RemoteShellKind {
    Unknown = 0,
    Posix = 1,
    Windows = 2,
    Unsupported = 3,
}

impl RemoteShellKind {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Posix,
            2 => Self::Windows,
            3 => Self::Unsupported,
            _ => Self::Unknown,
        }
    }
}

pub enum ShellCommand {
    Write(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

pub struct SshShellSender {
    tx: mpsc::UnboundedSender<ShellCommand>,
}

impl SshShellSender {
    pub async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.tx
            .send(ShellCommand::Write(bytes.to_vec()))
            .map_err(|_| BastionError::Ssh("终端通道已关闭".into()))
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        self.tx
            .send(ShellCommand::Resize { cols, rows })
            .map_err(|_| BastionError::Ssh("终端通道已关闭".into()))
    }

    pub fn close(&self) {
        let _ = self.tx.send(ShellCommand::Close);
    }
}

/// Lightweight handle backed by the single multiplexed `RawSftpSession` channel on a
/// `ConnectedSshSession`, keeping convenience callers (e.g. BastionStream agent deploy)
/// on the exact same remote `sftp-server` process without spawning a duplicate subsystem.
#[derive(Clone)]
pub struct SftpClient {
    raw: Arc<RawSftpSession>,
}

impl SftpClient {
    pub fn raw(&self) -> &Arc<RawSftpSession> {
        &self.raw
    }

    /// Writes `data` to `path` (creating or truncating) using pipelined `RawSftpSession` writes
    /// with explicit timeouts on open, write, and close.
    pub async fn write(&self, path: &str, data: &[u8]) -> Result<()> {
        crate::ssh::sftp::write_bytes_raw(&self.raw, path, data).await
    }
}

pub struct ConnectedSshSession {
    pub handle: Arc<Handle<BastionClientHandler>>,
    pub(crate) remote_forwards: RemoteForwardMap,
    forward_agent: bool,
    _jump_guard: Option<Box<ConnectedSshSession>>,
    /// Single cached `RawSftpSession` channel shared by all SFTP operations on this SSH session.
    /// Locked ONLY for fast pointer reads/writes (never held across network I/O).
    raw_sftp_cache: StdMutex<Option<Arc<RawSftpSession>>>,
    /// Serializes cold SFTP channel opens without blocking `invalidate_sftp()` or `disconnect()`.
    sftp_open_lock: Mutex<()>,
    sftp_generation: AtomicU64,
    pub(crate) prev_cpu_sample: StdMutex<Option<(u64, u64)>>,
    pub(crate) is_windows_remote: AtomicBool,
    remote_shell_kind: AtomicU8,
}

fn flush_terminal_output(
    out_buf: &mut Vec<u8>,
    flush_deadline: &mut Option<tokio::time::Instant>,
    session_id: &str,
    output_tx: &mpsc::UnboundedSender<TerminalOutputChunk>,
) {
    *flush_deadline = None;
    if out_buf.is_empty() {
        return;
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(&out_buf);
    out_buf.clear();
    let _ = output_tx.send(TerminalOutputChunk {
        session_id: session_id.to_string(),
        data_b64: b64,
    });
}

impl ConnectedSshSession {
    pub(crate) fn remote_shell_kind(&self) -> RemoteShellKind {
        RemoteShellKind::from_u8(self.remote_shell_kind.load(Ordering::Relaxed))
    }

    pub(crate) fn set_remote_shell_kind(&self, kind: RemoteShellKind) {
        self.remote_shell_kind.store(kind as u8, Ordering::Relaxed);
        if kind == RemoteShellKind::Windows {
            self.is_windows_remote.store(true, Ordering::Relaxed);
        }
    }

    pub fn connect(
        req: &ConnectRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self>> + Send + '_>> {
        Self::connect_with_hooks(req, ConnectHooks::default())
    }

    pub fn connect_with_hooks(
        req: &ConnectRequest,
        hooks: ConnectHooks,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self>> + Send + '_>> {
        Box::pin(async move {
            let mut visited = HashSet::new();
            Self::connect_inner(req, 0, &mut visited, &hooks).await
        })
    }

    fn connect_inner<'a>(
        req: &'a ConnectRequest,
        depth: usize,
        visited: &'a mut HashSet<String>,
        hooks: &'a ConnectHooks,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self>> + Send + 'a>> {
        Box::pin(async move {
            const MAX_JUMP_DEPTH: usize = 5;
            if depth > MAX_JUMP_DEPTH {
                return Err(BastionError::SafetyBlocked(
                    "跳板机嵌套层级超过上限 (5)".into(),
                ));
            }
            let host = req.hostname.trim();
            if host.is_empty() {
                return Err(BastionError::InvalidInput("主机地址不能为空".into()));
            }
            let port = if req.port == 0 { 22 } else { req.port };
            let visit_key = format!(
                "{}@{}:{}",
                req.username.trim(),
                host.to_ascii_lowercase(),
                port
            );
            if !visited.insert(visit_key.clone()) {
                return Err(BastionError::SafetyBlocked(format!(
                    "检测到跳板机循环引用: {visit_key}"
                )));
            }

            let keepalive = req.keepalive_secs.clamp(5, 300);
            let cfg = Arc::new(Config {
                keepalive_interval: Some(Duration::from_secs(keepalive)),
                keepalive_max: 4,
                nodelay: true,
                ..Default::default()
            });

            let (effective_policy, effective_expected_fp) =
                resolve_hop_host_key_policy(req, host, port, depth > 0);
            let host_key_error = Arc::new(StdMutex::new(HostKeyDecisionSlot { error: None }));
            let remote_forwards: RemoteForwardMap = Arc::new(RwLock::new(HashMap::new()));
            let handler = BastionClientHandler {
                host: host.to_string(),
                port,
                policy: effective_policy,
                expected_host_key_fingerprint: effective_expected_fp,
                known_hosts_file: req.known_hosts_path.clone(),
                host_key_error: Arc::clone(&host_key_error),
                remote_forwards: Arc::clone(&remote_forwards),
                allow_agent_forward: req.forward_agent,
            };

            let (connect_res, jump_guard) = if let Some(jump_spec) = req
                .proxy_jump
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // Support comma-separated OpenSSH multi-hop ProxyJump (e.g. "hop1,hop2")
                let hops: Vec<&str> = jump_spec
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                let (immediate_hop, remaining_jumps) = match hops.split_last() {
                    Some((last, rest)) => (
                        *last,
                        if rest.is_empty() {
                            None
                        } else {
                            Some(rest.join(","))
                        },
                    ),
                    None => (jump_spec, None),
                };

                hooks.emit("proxy_jump", Some(immediate_hop.to_string()));
                let resolved = resolve_jump_spec(immediate_hop, &req.username).await;
                let effective_jump = remaining_jumps.or(resolved.nested_proxy_jump);
                let has_explicit_jump_target = req
                    .expected_host_key_host
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                let jump_req = ConnectRequest {
                    hostname: resolved.hostname,
                    port: resolved.port,
                    username: resolved.username,
                    // Use "auto" so jump hosts with IdentityFile can still use ssh-agent / Keychain.
                    auth_kind: "auto".into(),
                    identity_file: resolved.identity_file,
                    identity_files: resolved.identity_files,
                    identities_only: resolved.identities_only,
                    proxy_jump: effective_jump,
                    keepalive_secs: keepalive,
                    // Keep jump hops Strict unless the caller explicitly bound a jump host target.
                    host_key_policy: if has_explicit_jump_target {
                        req.host_key_policy
                    } else {
                        HostKeyPolicy::Strict
                    },
                    expected_host_key_fingerprint: if has_explicit_jump_target {
                        req.expected_host_key_fingerprint.clone()
                    } else {
                        None
                    },
                    expected_host_key_host: if has_explicit_jump_target {
                        req.expected_host_key_host.clone()
                    } else {
                        None
                    },
                    expected_host_key_port: if has_explicit_jump_target {
                        req.expected_host_key_port
                    } else {
                        None
                    },
                    known_hosts_path: req.known_hosts_path.clone(),
                    ..Default::default()
                };
                let mut jump_hooks = hooks.for_jump();
                jump_hooks.resolve_password = lazy_keychain_resolver(resolved.keychain_account);
                let jump = Self::connect_inner(&jump_req, depth + 1, visited, &jump_hooks).await?;
                hooks.emit("tcp_connecting", Some(format!("{host}:{port}")));
                let tcpip_ch = match tokio::time::timeout(
                    Duration::from_secs(15),
                    jump.handle
                        .channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0),
                )
                .await
                {
                    Ok(Ok(ch)) => ch,
                    Ok(Err(e)) => {
                        let _ = jump.disconnect().await;
                        return Err(BastionError::Ssh(format!("通过跳板机转发失败: {e}")));
                    }
                    Err(_) => {
                        let _ = jump.disconnect().await;
                        return Err(BastionError::Ssh("跳板机建立转发通道超时".into()));
                    }
                };

                hooks.emit("handshake", Some(format!("{host}:{port}")));
                let res = match tokio::time::timeout(
                    Duration::from_secs(15),
                    client::connect_stream(cfg, tcpip_ch.into_stream(), handler),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = jump.disconnect().await;
                        return Err(BastionError::Ssh("连接目标主机超时".into()));
                    }
                };
                (res, Some(Box::new(jump)))
            } else {
                let tcp = connect_tcp_fast(host, port, Duration::from_secs(12), hooks).await?;
                hooks.emit("handshake", Some(format!("{host}:{port}")));
                let res = tokio::time::timeout(
                    Duration::from_secs(15),
                    client::connect_stream(cfg, tcp, handler),
                )
                .await
                .map_err(|_| BastionError::Ssh(format!("连接 {host}:{port} 超时")))?;
                (res, None)
            };

            let mut handle = match connect_res {
                Ok(h) => h,
                Err(e) => {
                    if let Some(jump) = jump_guard {
                        let _ = jump.disconnect().await;
                    }
                    if let Ok(mut slot) = host_key_error.lock() {
                        if let Some(hk_err) = slot.error.take() {
                            return Err(hk_err);
                        }
                    }
                    return Err(BastionError::Ssh(format!("SSH 握手失败: {e}")));
                }
            };

            if let Err(auth_err) = authenticate_handle(&mut handle, req, hooks).await {
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    handle.disconnect(Disconnect::ByApplication, "auth failed", "en"),
                )
                .await;
                if let Some(jump) = jump_guard {
                    let _ = jump.disconnect().await;
                }
                return Err(auth_err);
            }

            Ok(Self {
                handle: Arc::new(handle),
                remote_forwards,
                forward_agent: req.forward_agent,
                _jump_guard: jump_guard,
                raw_sftp_cache: StdMutex::new(None),
                sftp_open_lock: Mutex::new(()),
                sftp_generation: AtomicU64::new(0),
                prev_cpu_sample: StdMutex::new(None),
                is_windows_remote: AtomicBool::new(false),
                remote_shell_kind: AtomicU8::new(RemoteShellKind::Unknown as u8),
            })
        })
    }

    pub async fn open_pty_shell(
        &self,
        session_id: String,
        cols: u32,
        rows: u32,
        startup_command: Option<String>,
        output_tx: mpsc::UnboundedSender<TerminalOutputChunk>,
        exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    ) -> Result<SshShellSender> {
        let mut channel = tokio::time::timeout(
            Duration::from_secs(10),
            self.handle.channel_open_session(),
        )
        .await
        .map_err(|_| BastionError::Ssh("打开 SSH 会话通道超时".into()))?
        .map_err(|e| BastionError::Ssh(format!("打开 SSH 会话通道失败: {e}")))?;
        // Pipeline pty-req (want_reply=false) and agent-forward with shell request to shave a full RTT
        tokio::time::timeout(
            Duration::from_secs(10),
            channel.request_pty(false, "xterm-256color", cols, rows, 0, 0, STANDARD_PTY_MODES),
        )
        .await
        .map_err(|_| BastionError::Ssh("请求 PTY 超时".into()))?
        .map_err(|e| BastionError::Ssh(format!("请求 PTY 失败: {e}")))?;
        #[cfg(unix)]
        if self.forward_agent
            && std::env::var("SSH_AUTH_SOCK")
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        {
            let _ = tokio::time::timeout(Duration::from_secs(5), channel.agent_forward(false)).await;
        }
        tokio::time::timeout(Duration::from_secs(10), channel.request_shell(true))
            .await
            .map_err(|_| BastionError::Ssh("启动远端 Shell 超时".into()))?
            .map_err(|e| BastionError::Ssh(format!("启动远端 Shell 失败: {e}")))?;

        if let Some(cmd) = startup_command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let line = format!("{cmd}\n");
            let _ = tokio::time::timeout(Duration::from_secs(5), channel.data(line.as_bytes())).await;
        }

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ShellCommand>();

        tokio::spawn(async move {
            let mut reason = "连接已关闭".to_string();
            let mut eof_deadline: Option<tokio::time::Instant> = None;
            let mut out_buf: Vec<u8> = Vec::with_capacity(4096);
            let mut flush_deadline: Option<tokio::time::Instant> = None;

            loop {
                tokio::select! {
                    biased;
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(ShellCommand::Write(mut bytes)) => {
                                // Drain queued keystrokes into a bounded batch (<= 32KB) so
                                // pastes cannot starve incoming channel reads under biased select.
                                let mut pending_resize: Option<(u32, u32)> = None;
                                let mut should_close = false;
                                while bytes.len() < SHELL_WRITE_COALESCE_MAX {
                                    match cmd_rx.try_recv() {
                                        Ok(ShellCommand::Write(more)) => bytes.extend_from_slice(&more),
                                        Ok(ShellCommand::Resize { cols, rows }) => {
                                            pending_resize = Some((cols, rows));
                                        }
                                        Ok(ShellCommand::Close) => {
                                            should_close = true;
                                            break;
                                        }
                                        Err(_) => break,
                                    }
                                }
                                if channel.data(bytes.as_slice()).await.is_err() {
                                    reason = "写入终端失败".into();
                                    break;
                                }
                                if let Some((c, r)) = pending_resize {
                                    let _ = channel.window_change(c, r, 0, 0).await;
                                }
                                if should_close {
                                    let _ = channel.eof().await;
                                    let _ = channel.close().await;
                                    reason = "用户主动断开".into();
                                    break;
                                }
                            }
                            Some(ShellCommand::Resize { cols, rows }) => {
                                let _ = channel.window_change(cols, rows, 0, 0).await;
                            }
                            Some(ShellCommand::Close) | None => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                reason = "用户主动断开".into();
                                break;
                            }
                        }
                    }
                    _ = async {
                        if let Some(deadline) = flush_deadline {
                            tokio::time::sleep_until(deadline).await;
                        }
                    }, if flush_deadline.is_some() => {
                        flush_terminal_output(&mut out_buf, &mut flush_deadline, &session_id, &output_tx);
                    }
                    _ = async {
                        if let Some(deadline) = eof_deadline {
                            tokio::time::sleep_until(deadline).await;
                        }
                    }, if eof_deadline.is_some() => {
                        flush_terminal_output(&mut out_buf, &mut flush_deadline, &session_id, &output_tx);
                        let _ = channel.close().await;
                        break;
                    }
                    maybe_msg = channel.wait() => {
                        match maybe_msg {
                            Some(ChannelMsg::Data { data })
                            | Some(ChannelMsg::ExtendedData { data, .. }) => {
                                out_buf.extend_from_slice(data.as_ref());
                                if out_buf.len() >= SHELL_OUTPUT_COALESCE_MAX {
                                    flush_terminal_output(
                                        &mut out_buf,
                                        &mut flush_deadline,
                                        &session_id,
                                        &output_tx,
                                    );
                                } else {
                                    flush_deadline.get_or_insert_with(|| {
                                        tokio::time::Instant::now() + SHELL_OUTPUT_COALESCE_WINDOW
                                    });
                                }
                            }
                            Some(ChannelMsg::ExitStatus { exit_status }) => {
                                reason = format!("远端 Shell 退出 (code {exit_status})");
                                if eof_deadline.is_some() {
                                    eof_deadline = Some(tokio::time::Instant::now() + POST_EOF_EXIT_GRACE);
                                }
                            }
                            Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                                reason = format!("远端 Shell 收到信号 ({signal_name:?})");
                                if eof_deadline.is_some() {
                                    eof_deadline = Some(tokio::time::Instant::now() + POST_EOF_EXIT_GRACE);
                                }
                            }
                            // Per RFC 4254 §6.10, OpenSSH normally sends EOF before exit-status and
                            // close; keep draining briefly so ExitStatus & trailing stderr are captured.
                            Some(ChannelMsg::Eof) => {
                                flush_terminal_output(
                                    &mut out_buf,
                                    &mut flush_deadline,
                                    &session_id,
                                    &output_tx,
                                );
                                eof_deadline.get_or_insert_with(|| {
                                    tokio::time::Instant::now() + POST_EOF_GRACE
                                });
                            }
                            Some(ChannelMsg::Close) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            flush_terminal_output(&mut out_buf, &mut flush_deadline, &session_id, &output_tx);
            let _ = exit_tx.send(TerminalExitEvent { session_id, reason });
        });

        Ok(SshShellSender { tx: cmd_tx })
    }

    pub async fn exec_command(&self, command: &str, timeout_secs: u64) -> Result<(u32, String, String)> {
        let (code, stdout, stderr, _rtt_ms) = self.exec_command_with_rtt(command, timeout_secs).await?;
        Ok((code, stdout, stderr))
    }

    /// Execute a remote command while measuring true SSH channel-open round-trip latency
    /// (excludes remote shell fork and script execution duration).
    pub async fn exec_command_with_rtt(
        &self,
        command: &str,
        timeout_secs: u64,
    ) -> Result<(u32, String, String, u64)> {
        let dur = Duration::from_secs(timeout_secs.max(1));
        let deadline = tokio::time::Instant::now() + dur;
        let open_started = std::time::Instant::now();
        let mut channel = tokio::time::timeout_at(deadline, self.handle.channel_open_session())
            .await
            .map_err(|_| BastionError::Ssh("打开 exec 通道超时".into()))?
            .map_err(|e| BastionError::Ssh(format!("打开 exec 通道失败: {e}")))?;
        let rtt_ms = open_started.elapsed().as_millis() as u64;
        #[cfg(unix)]
        if self.forward_agent
            && std::env::var("SSH_AUTH_SOCK")
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        {
            let _ = tokio::time::timeout_at(deadline, channel.agent_forward(false)).await;
        }
        tokio::time::timeout_at(deadline, channel.exec(true, command))
            .await
            .map_err(|_| BastionError::Ssh("发送 exec 请求超时".into()))?
            .map_err(|e| BastionError::Ssh(format!("执行命令失败: {e}")))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut code = 0u32;
        let mut got_exit_status = false;
        let mut eof_deadline: Option<tokio::time::Instant> = None;

        let timed_out = loop {
            let step_deadline = match eof_deadline {
                Some(ed) => ed.min(deadline),
                None => deadline,
            };
            match tokio::time::timeout_at(step_deadline, channel.wait()).await {
                Ok(Some(msg)) => match msg {
                    ChannelMsg::Data { data } => {
                        if stdout.len() < 2 * 1024 * 1024 {
                            stdout.extend_from_slice(data.as_ref());
                        }
                    }
                    ChannelMsg::ExtendedData { data, ext } => {
                        if ext == 1 && stderr.len() < 512 * 1024 {
                            stderr.extend_from_slice(data.as_ref());
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        code = exit_status;
                        got_exit_status = true;
                        if eof_deadline.is_some() {
                            eof_deadline = Some(tokio::time::Instant::now() + POST_EOF_EXIT_GRACE);
                        }
                    }
                    ChannelMsg::ExitSignal { .. } => {
                        if !got_exit_status {
                            code = 128;
                            got_exit_status = true;
                        }
                        if eof_deadline.is_some() {
                            eof_deadline = Some(tokio::time::Instant::now() + POST_EOF_EXIT_GRACE);
                        }
                    }
                    // Continue reading after EOF so RFC 4254 §6.10 post-EOF ExitStatus is captured.
                    ChannelMsg::Eof => {
                        let grace = if got_exit_status {
                            POST_EOF_EXIT_GRACE
                        } else {
                            POST_EOF_GRACE
                        };
                        eof_deadline.get_or_insert_with(|| tokio::time::Instant::now() + grace);
                    }
                    ChannelMsg::Close => break false,
                    _ => {}
                },
                Ok(None) => break false,
                Err(_) => {
                    // If we already received EOF and only hit the post-EOF grace timeout, return
                    // the captured output/status cleanly rather than failing with timeout error.
                    if eof_deadline.is_some() && tokio::time::Instant::now() < deadline {
                        let _ = tokio::time::timeout(Duration::from_millis(200), channel.close())
                            .await;
                        break false;
                    }
                    break true;
                }
            }
        };

        if timed_out {
            let _ = tokio::time::timeout(Duration::from_secs(1), channel.close()).await;
            return Err(BastionError::Ssh("远端命令执行超时".into()));
        }

        Ok((
            code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
            rtt_ms,
        ))
    }

    pub async fn invalidate_sftp(&self) {
        self.sftp_generation.fetch_add(1, Ordering::AcqRel);
        let old = self
            .raw_sftp_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(raw) = old {
            let _ = raw.close_session();
        }
    }

    /// Returns a lightweight `SftpClient` backed by the single cached `RawSftpSession`.
    pub async fn get_or_open_sftp(&self) -> Result<SftpClient> {
        let raw = self.get_or_open_raw_sftp().await?;
        Ok(SftpClient { raw })
    }

    /// Opens or reuses the single multiplexed `RawSftpSession` channel for this SSH connection.
    /// Never holds `raw_sftp_cache` across network I/O so `invalidate_sftp()` and `disconnect()`
    /// never block or deadlock behind a stalled `request_subsystem`.
    pub async fn get_or_open_raw_sftp(&self) -> Result<Arc<RawSftpSession>> {
        if let Some(existing) = self
            .raw_sftp_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
        {
            return Ok(existing);
        }

        let _open_guard = tokio::time::timeout(SFTP_OPEN_TIMEOUT, self.sftp_open_lock.lock())
            .await
            .map_err(|_| BastionError::Sftp("等待 SFTP 通道初始化超时".into()))?;

        // Re-check cache after acquiring the open serializer.
        if let Some(existing) = self
            .raw_sftp_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
        {
            return Ok(existing);
        }

        let start_gen = self.sftp_generation.load(Ordering::Acquire);

        let channel = tokio::time::timeout(SFTP_OPEN_TIMEOUT, self.handle.channel_open_session())
            .await
            .map_err(|_| BastionError::Sftp("打开 SFTP 通道超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("打开 SFTP 通道失败: {e}")))?;
        tokio::time::timeout(
            SFTP_OPEN_TIMEOUT,
            channel.request_subsystem(true, "sftp"),
        )
        .await
        .map_err(|_| BastionError::Sftp("请求 SFTP 子系统超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("请求 SFTP 子系统失败: {e}")))?;

        let cfg = SftpConfig {
            request_timeout_secs: SFTP_REQUEST_TIMEOUT_SECS,
            ..Default::default()
        };
        let mut raw = RawSftpSession::new_with_config(channel.into_stream(), cfg);
        raw.set_timeout(SFTP_REQUEST_TIMEOUT_SECS);
        let version = tokio::time::timeout(SFTP_OPEN_TIMEOUT, raw.init())
            .await
            .map_err(|_| BastionError::Sftp("初始化 SFTP 会话超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("初始化 SFTP 会话失败: {e}")))?;

        if version
            .extensions
            .get(russh_sftp::extensions::LIMITS)
            .is_some_and(|v| v == "1")
        {
            if let Ok(Ok(limits_ext)) =
                tokio::time::timeout(Duration::from_secs(5), raw.limits()).await
            {
                raw.set_limits(Limits::from(limits_ext));
            }
        }

        let arc = Arc::new(raw);
        let mut cache = self
            .raw_sftp_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // If `invalidate_sftp()` or `disconnect()` raced while we were initializing,
        // do not re-populate the cache with a stale handle.
        if self.sftp_generation.load(Ordering::Acquire) != start_gen {
            let _ = arc.close_session();
            return Err(BastionError::Sftp("SFTP 会话在初始化期间已重置".into()));
        }
        *cache = Some(Arc::clone(&arc));
        Ok(arc)
    }

    pub async fn disconnect(&self) -> Result<()> {
        let mut current: Option<&ConnectedSshSession> = Some(self);
        while let Some(sess) = current {
            sess.sftp_generation.fetch_add(1, Ordering::AcqRel);
            let old = sess
                .raw_sftp_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(raw) = old {
                let _ = raw.close_session();
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                sess.handle.disconnect(Disconnect::ByApplication, "bye", "en"),
            )
            .await;
            current = sess._jump_guard.as_deref();
        }
        Ok(())
    }
}
