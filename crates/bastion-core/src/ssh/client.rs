use super::{ConnectRequest, HostKeyPolicy, TerminalExitEvent, TerminalOutputChunk};
use crate::known_hosts::{
    default_known_hosts_path, trust_host_key_at, verify_host_key_at, HostKeyCheckResult,
};
use crate::ssh_config::parse_default_ssh_config;
use crate::vault::expand_tilde;
use crate::{BastionError, Result};
use base64::Engine as _;
use russh::client::{self, Config, Handle, Msg};
use russh::keys::agent::client::AgentClient;
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex, RwLock};

pub type RemoteForwardMap = Arc<RwLock<HashMap<(String, u16), (String, u16)>>>;

struct HostKeyDecisionSlot {
    error: Option<BastionError>,
}

pub struct BastionClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    known_hosts_file: Option<PathBuf>,
    host_key_error: Arc<StdMutex<HostKeyDecisionSlot>>,
    remote_forwards: RemoteForwardMap,
    allow_agent_forward: bool,
}

impl client::Handler for BastionClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let pubkey: PublicKey = server_public_key.public_key();
        let kh_path = self
            .known_hosts_file
            .clone()
            .or_else(default_known_hosts_path);

        let check = match kh_path.as_deref() {
            Some(p) => verify_host_key_at(p, &self.host, self.port, &pubkey),
            None => HostKeyCheckResult::Unknown {
                key_type: pubkey.algorithm().to_string(),
                fingerprint: crate::known_hosts::fingerprint_sha256(&pubkey),
            },
        };

        match check {
            HostKeyCheckResult::Verified { .. } => Ok(true),
            HostKeyCheckResult::Mismatch {
                key_type,
                expected_fingerprint,
                actual_fingerprint,
            } => {
                if let Ok(mut slot) = self.host_key_error.lock() {
                    slot.error = Some(BastionError::HostKeyMismatch {
                        host: self.host.clone(),
                        port: self.port,
                        key_type,
                        expected_fingerprint,
                        actual_fingerprint,
                    });
                }
                Ok(false)
            }
            HostKeyCheckResult::Unknown {
                key_type,
                fingerprint,
            } => match self.policy {
                HostKeyPolicy::AcceptOnce => Ok(true),
                HostKeyPolicy::TrustAndSave => {
                    if let Some(ref p) = kh_path {
                        let _ = trust_host_key_at(p, &self.host, self.port, &pubkey);
                    }
                    Ok(true)
                }
                HostKeyPolicy::Strict => {
                    if let Ok(mut slot) = self.host_key_error.lock() {
                        slot.error = Some(BastionError::HostKeyUnknown {
                            host: self.host.clone(),
                            port: self.port,
                            key_type,
                            fingerprint,
                        });
                    }
                    Ok(false)
                }
            },
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let port_u16 = u16::try_from(connected_port).unwrap_or(0);
        let map = self.remote_forwards.read().await;
        let target = map
            .get(&(connected_address.to_string(), port_u16))
            .or_else(|| map.get(&("127.0.0.1".to_string(), port_u16)))
            .or_else(|| map.get(&("0.0.0.0".to_string(), port_u16)))
            .or_else(|| map.get(&("".to_string(), port_u16)))
            .cloned();
        drop(map);

        let Some((target_host, target_port)) = target else {
            reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        };
        reply.accept().await;

        tokio::spawn(async move {
            if let Ok(mut local_stream) = TcpStream::connect((target_host.as_str(), target_port)).await {
                let mut ssh_stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut local_stream).await;
            }
        });
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.allow_agent_forward {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        #[cfg(unix)]
        {
            let Ok(sock_path) = std::env::var("SSH_AUTH_SOCK") else {
                reply
                    .reject(russh::ChannelOpenFailure::ConnectFailed)
                    .await;
                return Ok(());
            };
            let trimmed = sock_path.trim();
            if trimmed.is_empty() {
                reply
                    .reject(russh::ChannelOpenFailure::ConnectFailed)
                    .await;
                return Ok(());
            }
            match tokio::net::UnixStream::connect(trimmed).await {
                Ok(mut agent_stream) => {
                    reply.accept().await;
                    tokio::spawn(async move {
                        let mut ssh_stream = channel.into_stream();
                        let _ =
                            tokio::io::copy_bidirectional(&mut ssh_stream, &mut agent_stream).await;
                    });
                }
                Err(_) => {
                    reply
                        .reject(russh::ChannelOpenFailure::ConnectFailed)
                        .await;
                }
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            let _ = channel;
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            Ok(())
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

pub struct ConnectedSshSession {
    pub handle: Arc<Handle<BastionClientHandler>>,
    pub remote_forwards: RemoteForwardMap,
    forward_agent: bool,
    _jump_guard: Option<Box<ConnectedSshSession>>,
    sftp_cache: Mutex<Option<Arc<russh_sftp::client::SftpSession>>>,
    pub(crate) prev_cpu_sample: StdMutex<Option<(u64, u64)>>,
}

/// Fast Happy-Eyeballs-style TCP dialer with explicit TCP_NODELAY:
/// avoids multi-second stalls when a hostname advertises an unreachable IPv6 AAAA record before IPv4.
async fn connect_tcp_fast(host: &str, port: u16, timeout_dur: Duration) -> Result<TcpStream> {
    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        timeout_dur,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| BastionError::Ssh(format!("解析主机 {host} 超时")))?
    .map_err(|e| BastionError::Ssh(format!("无法解析主机 {host}: {e}")))?
    .collect();

    if addrs.is_empty() {
        return Err(BastionError::Ssh(format!("无法解析主机 {host}")));
    }

    // Interleave IPv4 first on LAN/mixed networks where IPv6 often blackholes, falling back fast
    let mut ordered = Vec::with_capacity(addrs.len());
    for a in &addrs {
        if a.is_ipv4() {
            ordered.push(*a);
        }
    }
    for a in &addrs {
        if a.is_ipv6() {
            ordered.push(*a);
        }
    }

    if ordered.len() == 1 {
        let stream = tokio::time::timeout(timeout_dur, TcpStream::connect(ordered[0]))
            .await
            .map_err(|_| BastionError::Ssh(format!("连接 {host}:{port} 超时")))?
            .map_err(|e| BastionError::Ssh(format!("连接 {host}:{port} 失败: {e}")))?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut join_set = tokio::task::JoinSet::new();
    let mut last_err: Option<std::io::Error> = None;

    for (idx, addr) in ordered.into_iter().take(6).enumerate() {
        join_set.spawn(async move {
            if idx > 0 {
                tokio::time::sleep(Duration::from_millis((idx as u64) * 150)).await;
            }
            TcpStream::connect(addr).await
        });
    }

    while let Ok(Some(res)) = tokio::time::timeout_at(deadline, join_set.join_next()).await {
        match res {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                join_set.abort_all();
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {}
        }
    }
    join_set.abort_all();
    match last_err {
        Some(e) => Err(BastionError::Ssh(format!("连接 {host}:{port} 失败: {e}"))),
        None => Err(BastionError::Ssh(format!("连接 {host}:{port} 超时"))),
    }
}

fn parse_jump_spec(spec: &str, default_user: &str) -> (String, u16, String, Option<String>) {
    let trimmed = spec.trim();
    // First check ~/.ssh/config aliases
    for h in parse_default_ssh_config() {
        if h.name.eq_ignore_ascii_case(trimmed) {
            return (h.hostname, h.port, h.username, h.identity_file);
        }
    }
    let (user, rest) = match trimmed.split_once('@') {
        Some((u, r)) => (u.trim().to_string(), r.trim()),
        None => (default_user.to_string(), trimmed),
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port_num) if port_num > 0 => (h.trim().to_string(), port_num),
            _ => (rest.to_string(), 22),
        },
        None => (rest.to_string(), 22),
    };
    (host, port, user, None)
}

async fn authenticate_handle(
    session: &mut Handle<BastionClientHandler>,
    req: &ConnectRequest,
) -> Result<()> {
    let auth_kind = req.auth_kind.trim().to_ascii_lowercase();
    let mut attempts: Vec<String> = Vec::new();
    let best_rsa = session
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();

    // 1. If an explicit private key file is configured under "auto" or "key", try it first
    //    so we never burn multiple RTTs offering unrelated ssh-agent keys before the host's own key.
    let explicit_key_path = req
        .identity_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(expand_tilde);

    if matches!(auth_kind.as_str(), "auto" | "key") {
        if let Some(ref key_path) = explicit_key_path {
            if !key_path.is_file() {
                attempts.push(format!("私钥不存在: {}", key_path.display()));
            } else {
                match load_secret_key(key_path, req.passphrase.as_deref()) {
                    Ok(key_pair) => {
                        let hash_alg = if key_pair.algorithm().is_rsa() {
                            best_rsa
                        } else {
                            None
                        };
                        match session
                            .authenticate_publickey(
                                req.username.clone(),
                                PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg),
                            )
                            .await
                        {
                            Ok(res) if res.success() => return Ok(()),
                            Ok(_) => attempts.push(format!("私钥被拒绝: {}", key_path.display())),
                            Err(e) => attempts.push(format!("私钥认证异常: {e}")),
                        }
                    }
                    Err(e) => {
                        attempts.push(format!(
                            "无法解密私钥 {}: {e}",
                            key_path.file_name().and_then(|n| n.to_str()).unwrap_or("key")
                        ));
                    }
                }
            }
        }
    }

    // 2. SSH Agent (when auth_kind is "agent" or "auto")
    if matches!(auth_kind.as_str(), "auto" | "agent") {
        #[cfg(unix)]
        if let Ok(mut agent) = AgentClient::connect_env().await {
            if let Ok(identities) = agent.request_identities().await {
                for ident in identities {
                    let pubkey = ident.public_key();
                    let alg = if pubkey.algorithm().is_rsa() {
                        best_rsa
                    } else {
                        None
                    };
                    match session
                        .authenticate_publickey_with(req.username.clone(), pubkey.into_owned(), alg, &mut agent)
                        .await
                    {
                        Ok(res) if res.success() => return Ok(()),
                        Ok(_) => {}
                        Err(e) => {
                            attempts.push(format!("ssh-agent: {e}"));
                            break;
                        }
                    }
                }
                attempts.push("ssh-agent 未匹配".into());
            }
        }
    }

    // 3. Standard ~/.ssh default private key files (when "auto" or "key" and no explicit key was set)
    if matches!(auth_kind.as_str(), "auto" | "key") && explicit_key_path.is_none() {
        let mut candidate_keys: Vec<PathBuf> = Vec::new();
        if let Some(home) = dirs::home_dir() {
            for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
                let p = home.join(".ssh").join(name);
                if p.is_file() {
                    candidate_keys.push(p);
                }
            }
        }

        for key_path in candidate_keys {
            match load_secret_key(&key_path, req.passphrase.as_deref()) {
                Ok(key_pair) => {
                    let hash_alg = if key_pair.algorithm().is_rsa() {
                        best_rsa
                    } else {
                        None
                    };
                    match session
                        .authenticate_publickey(
                            req.username.clone(),
                            PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg),
                        )
                        .await
                    {
                        Ok(res) if res.success() => return Ok(()),
                        Ok(_) => attempts.push(format!("私钥被拒绝: {}", key_path.display())),
                        Err(e) => attempts.push(format!("私钥认证异常: {e}")),
                    }
                }
                Err(e) => {
                    attempts.push(format!(
                        "无法解密私钥 {}: {e}",
                        key_path.file_name().and_then(|n| n.to_str()).unwrap_or("key")
                    ));
                }
            }
        }
    }

    // 3. Password & keyboard-interactive fallback
    if let Some(ref pwd) = req.password {
        if !pwd.is_empty() {
            match session
                .authenticate_password(req.username.clone(), pwd.clone())
                .await
            {
                Ok(res) if res.success() => return Ok(()),
                Ok(_) => attempts.push("密码认证被拒绝".into()),
                Err(e) => attempts.push(format!("密码认证异常: {e}")),
            }

            let mut kb_res = session
                .authenticate_keyboard_interactive_start(req.username.clone(), None)
                .await;
            for _round in 0..4 {
                match kb_res {
                    Ok(russh::client::KeyboardInteractiveAuthResponse::Success) => return Ok(()),
                    Ok(russh::client::KeyboardInteractiveAuthResponse::InfoRequest {
                        prompts,
                        ..
                    }) => {
                        let responses = if prompts.is_empty() {
                            Vec::new()
                        } else {
                            vec![pwd.clone(); prompts.len()]
                        };
                        kb_res = session
                            .authenticate_keyboard_interactive_respond(responses)
                            .await;
                    }
                    Ok(russh::client::KeyboardInteractiveAuthResponse::Failure { .. })
                    | Err(_) => break,
                }
            }
        }
    }

    // 4. Try `none` auth (useful for restricted/local test servers)
    if let Ok(res) = session.authenticate_none(req.username.clone()).await {
        if res.success() {
            return Ok(());
        }
    }

    let detail = if attempts.is_empty() {
        "未提供可用的私钥、SSH Agent 或密码".to_string()
    } else {
        attempts.join("；")
    };
    Err(BastionError::AuthFailed(detail))
}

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

impl ConnectedSshSession {
    pub fn connect(
        req: &ConnectRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self>> + Send + '_>> {
        Box::pin(async move {
            let mut visited = std::collections::HashSet::new();
            Self::connect_inner(req, 0, &mut visited).await
        })
    }

    fn connect_inner<'a>(
        req: &'a ConnectRequest,
        depth: usize,
        visited: &'a mut std::collections::HashSet<String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self>> + Send + 'a>> {
        Box::pin(async move {
            const MAX_JUMP_DEPTH: usize = 5;
            if depth > MAX_JUMP_DEPTH {
                return Err(BastionError::SafetyBlocked("跳板机嵌套层级超过上限 (5)".into()));
            }
            let host = req.hostname.trim();
            if host.is_empty() {
                return Err(BastionError::InvalidInput("主机地址不能为空".into()));
            }
            let port = if req.port == 0 { 22 } else { req.port };
            let visit_key = format!("{}@{}:{}", req.username.trim(), host.to_ascii_lowercase(), port);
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

            let host_key_error = Arc::new(StdMutex::new(HostKeyDecisionSlot { error: None }));
            let remote_forwards: RemoteForwardMap = Arc::new(RwLock::new(HashMap::new()));
            let handler = BastionClientHandler {
                host: host.to_string(),
                port,
                policy: req.host_key_policy,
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

                let (j_host, j_port, j_user, j_key) = parse_jump_spec(immediate_hop, &req.username);
                let jump_req = ConnectRequest {
                    hostname: j_host,
                    port: j_port,
                    username: j_user,
                    auth_kind: if j_key.is_some() { "key".into() } else { "auto".into() },
                    identity_file: j_key,
                    proxy_jump: remaining_jumps,
                    keepalive_secs: keepalive,
                    host_key_policy: req.host_key_policy,
                    known_hosts_path: req.known_hosts_path.clone(),
                    ..Default::default()
                };
                let jump = Self::connect_inner(&jump_req, depth + 1, visited).await?;
                let tcpip_ch = tokio::time::timeout(
                    Duration::from_secs(15),
                    jump.handle
                        .channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0),
                )
                .await
                .map_err(|_| BastionError::Ssh("跳板机建立转发通道超时".into()))?
                .map_err(|e| BastionError::Ssh(format!("通过跳板机转发失败: {e}")))?;

                let res = tokio::time::timeout(
                    Duration::from_secs(15),
                    client::connect_stream(cfg, tcpip_ch.into_stream(), handler),
                )
                .await
                .map_err(|_| BastionError::Ssh("连接目标主机超时".into()))?;
                (res, Some(Box::new(jump)))
            } else {
                let tcp = connect_tcp_fast(host, port, Duration::from_secs(12)).await?;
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
                    if let Ok(mut slot) = host_key_error.lock() {
                        if let Some(hk_err) = slot.error.take() {
                            return Err(hk_err);
                        }
                    }
                    return Err(BastionError::Ssh(format!("SSH 握手失败: {e}")));
                }
            };

            authenticate_handle(&mut handle, req).await?;

            Ok(Self {
                handle: Arc::new(handle),
                remote_forwards,
                forward_agent: req.forward_agent,
                _jump_guard: jump_guard,
                sftp_cache: Mutex::new(None),
                prev_cpu_sample: StdMutex::new(None),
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
        channel
            .request_pty(false, "xterm-256color", cols, rows, 0, 0, STANDARD_PTY_MODES)
            .await
            .map_err(|e| BastionError::Ssh(format!("请求 PTY 失败: {e}")))?;
        #[cfg(unix)]
        if self.forward_agent
            && std::env::var("SSH_AUTH_SOCK")
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        {
            let _ = channel.agent_forward(false).await;
        }
        channel
            .request_shell(true)
            .await
            .map_err(|e| BastionError::Ssh(format!("启动远端 Shell 失败: {e}")))?;

        if let Some(cmd) = startup_command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let line = format!("{cmd}\n");
            let _ = channel.data(line.as_bytes()).await;
        }

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ShellCommand>();

        tokio::spawn(async move {
            let mut reason = "连接已关闭".to_string();
            loop {
                tokio::select! {
                    biased;
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(ShellCommand::Write(mut bytes)) => {
                                // Drain any already-queued keystrokes/backspace repeats into one SSH packet
                                let mut pending_resize: Option<(u32, u32)> = None;
                                let mut should_close = false;
                                while let Ok(next_cmd) = cmd_rx.try_recv() {
                                    match next_cmd {
                                        ShellCommand::Write(more) => bytes.extend_from_slice(&more),
                                        ShellCommand::Resize { cols, rows } => {
                                            pending_resize = Some((cols, rows));
                                        }
                                        ShellCommand::Close => {
                                            should_close = true;
                                            break;
                                        }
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
                    maybe_msg = channel.wait() => {
                        match maybe_msg {
                            Some(ChannelMsg::Data { data }) => {
                                let b64 = base64::engine::general_purpose::STANDARD.encode(data.as_ref());
                                let _ = output_tx.send(TerminalOutputChunk {
                                    session_id: session_id.clone(),
                                    data_b64: b64,
                                });
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                let b64 = base64::engine::general_purpose::STANDARD.encode(data.as_ref());
                                let _ = output_tx.send(TerminalOutputChunk {
                                    session_id: session_id.clone(),
                                    data_b64: b64,
                                });
                            }
                            Some(ChannelMsg::ExitStatus { exit_status }) => {
                                reason = format!("远端 Shell 退出 (code {exit_status})");
                            }
                            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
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
        let open_started = std::time::Instant::now();
        let mut channel = tokio::time::timeout(dur, self.handle.channel_open_session())
            .await
            .map_err(|_| BastionError::Ssh("打开 exec 通道超时".into()))?
            .map_err(|e| BastionError::Ssh(format!("打开 exec 通道失败: {e}")))?;
        let rtt_ms = open_started.elapsed().as_millis() as u64;
        channel
            .exec(true, command)
            .await
            .map_err(|e| BastionError::Ssh(format!("执行命令失败: {e}")))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut code = 0u32;

        let res = tokio::time::timeout(dur, async {
            while let Some(msg) = channel.wait().await {
                match msg {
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
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }
        })
        .await;

        if res.is_err() {
            let _ = channel.close().await;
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
        *self.sftp_cache.lock().await = None;
    }

    pub async fn get_or_open_sftp(&self) -> Result<Arc<russh_sftp::client::SftpSession>> {
        let mut cache = self.sftp_cache.lock().await;
        if let Some(ref existing) = *cache {
            return Ok(Arc::clone(existing));
        }
        let channel = tokio::time::timeout(
            Duration::from_secs(10),
            self.handle.channel_open_session(),
        )
        .await
        .map_err(|_| BastionError::Sftp("打开 SFTP 通道超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("打开 SFTP 通道失败: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| BastionError::Sftp(format!("请求 SFTP 子系统失败: {e}")))?;
        let sftp = tokio::time::timeout(
            Duration::from_secs(10),
            russh_sftp::client::SftpSession::new(channel.into_stream()),
        )
        .await
        .map_err(|_| BastionError::Sftp("初始化 SFTP 会话超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("初始化 SFTP 会话失败: {e}")))?;
        let arc = Arc::new(sftp);
        *cache = Some(Arc::clone(&arc));
        Ok(arc)
    }

    pub async fn disconnect(&self) -> Result<()> {
        *self.sftp_cache.lock().await = None;
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.handle.disconnect(Disconnect::ByApplication, "bye", "en"),
        )
        .await;
        Ok(())
    }
}
