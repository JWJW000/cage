use super::tunnel::{ActiveConnGuard, CountingStream, TunnelCounters};
use super::{
    parse_host_port, ConnectHooks, ConnectRequest, HostKeyPolicy, TerminalExitEvent,
    TerminalOutputChunk,
};
use crate::known_hosts::{
    default_known_hosts_path, fingerprint_sha256, trust_host_key_at, verify_host_key_at,
    HostKeyCheckResult,
};
use crate::ssh_config::{is_private_key_encrypted_fast, parse_default_ssh_config};
use crate::vault::{expand_tilde, load_vault};
use crate::{BastionError, Result};
use base64::Engine as _;
use russh::client::{self, AuthResult, Config, Handle, Msg};
use russh::keys::agent::client::AgentClient;
use russh::keys::{
    load_public_key, load_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKey,
    PublicKeyOrCertificate,
};
use russh::{Channel, ChannelMsg, Disconnect, MethodKind, MethodSet};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Mutex, RwLock};

const AUTH_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const AGENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const AGENT_FWD_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const POST_EOF_GRACE: Duration = Duration::from_millis(500);
const POST_EOF_EXIT_GRACE: Duration = Duration::from_millis(50);
const SHELL_WRITE_COALESCE_MAX: usize = 32 * 1024;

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

#[derive(Clone)]
pub(crate) struct RemoteForwardEntry {
    pub(crate) target_host: String,
    pub(crate) target_port: u16,
    pub(crate) counters: Arc<TunnelCounters>,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
}

pub(crate) type RemoteForwardMap = Arc<RwLock<HashMap<(String, u16), RemoteForwardEntry>>>;

struct HostKeyDecisionSlot {
    error: Option<BastionError>,
}

pub struct BastionClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    expected_host_key_fingerprint: Option<String>,
    known_hosts_file: Option<PathBuf>,
    host_key_error: Arc<StdMutex<HostKeyDecisionSlot>>,
    remote_forwards: RemoteForwardMap,
    allow_agent_forward: bool,
}

fn lookup_remote_forward(
    map: &HashMap<(String, u16), RemoteForwardEntry>,
    connected_address: &str,
    port: u16,
) -> Option<RemoteForwardEntry> {
    let lower = connected_address.trim().to_ascii_lowercase();
    let candidates = [
        connected_address,
        lower.as_str(),
        "127.0.0.1",
        "localhost",
        "::1",
        "0.0.0.0",
        "::",
        "",
    ];
    for addr in candidates {
        if let Some(entry) = map.get(&(addr.to_string(), port)) {
            return Some(entry.clone());
        }
    }
    // Also tolerate case differences on stored bind hosts such as "LOCALHOST".
    map.iter()
        .find(|((h, p), _)| *p == port && h.eq_ignore_ascii_case("localhost"))
        .map(|(_, entry)| entry.clone())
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
        let host = self.host.clone();
        let port = self.port;

        let check_res: Result<HostKeyCheckResult> = match kh_path.clone() {
            Some(p) => {
                let pk = pubkey.clone();
                let h = host.clone();
                tokio::task::spawn_blocking(move || verify_host_key_at(&p, &h, port, &pk))
                    .await
                    .unwrap_or_else(|e| Err(BastionError::Ssh(format!("校验主机密钥任务异常: {e}"))))
            }
            None => Ok(HostKeyCheckResult::Unknown {
                key_type: pubkey.algorithm().to_string(),
                fingerprint: fingerprint_sha256(&pubkey),
            }),
        };

        let check = match check_res {
            Ok(c) => c,
            Err(err) => {
                if let Ok(mut slot) = self.host_key_error.lock() {
                    slot.error = Some(err);
                }
                return Ok(false);
            }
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
                        host,
                        port,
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
                HostKeyPolicy::Strict => {
                    if let Ok(mut slot) = self.host_key_error.lock() {
                        slot.error = Some(BastionError::HostKeyUnknown {
                            host,
                            port,
                            key_type,
                            fingerprint,
                        });
                    }
                    Ok(false)
                }
                HostKeyPolicy::AcceptOnce | HostKeyPolicy::TrustAndSave => {
                    if let Some(expected) = self
                        .expected_host_key_fingerprint
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if expected != fingerprint {
                            if let Ok(mut slot) = self.host_key_error.lock() {
                                slot.error = Some(BastionError::HostKeyMismatch {
                                    host,
                                    port,
                                    key_type,
                                    expected_fingerprint: expected.to_string(),
                                    actual_fingerprint: fingerprint,
                                });
                            }
                            return Ok(false);
                        }
                    }

                    if self.policy == HostKeyPolicy::AcceptOnce {
                        return Ok(true);
                    }

                    let Some(p) = kh_path else {
                        if let Ok(mut slot) = self.host_key_error.lock() {
                            slot.error = Some(BastionError::Ssh(
                                "无法定位 known_hosts 路径，拒绝保存主机密钥".into(),
                            ));
                        }
                        return Ok(false);
                    };
                    let pk = pubkey.clone();
                    let h = host.clone();
                    let save_res = tokio::task::spawn_blocking(move || {
                        trust_host_key_at(&p, &h, port, &pk)
                    })
                    .await
                    .unwrap_or_else(|e| Err(BastionError::Ssh(format!("写入 known_hosts 任务异常: {e}"))));

                    match save_res {
                        Ok(()) => Ok(true),
                        Err(err) => {
                            if let Ok(mut slot) = self.host_key_error.lock() {
                                slot.error = Some(err);
                            }
                            Ok(false)
                        }
                    }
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
        let entry = {
            let map = self.remote_forwards.read().await;
            lookup_remote_forward(&map, connected_address, port_u16)
        };

        let Some(mut entry) = entry else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        if *entry.shutdown_rx.borrow() {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        reply.accept().await;

        tokio::spawn(async move {
            let _guard = ActiveConnGuard::enter(Arc::clone(&entry.counters));
            let connect_res = tokio::select! {
                _ = entry.shutdown_rx.changed() => return,
                res = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect((entry.target_host.as_str(), entry.target_port)),
                ) => res,
            };
            if let Ok(Ok(local_stream)) = connect_res {
                let _ = local_stream.set_nodelay(true);
                let mut counted_local =
                    CountingStream::new(local_stream, Arc::clone(&entry.counters), false);
                let mut ssh_stream = channel.into_stream();
                tokio::select! {
                    _ = entry.shutdown_rx.changed() => {}
                    _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut counted_local) => {}
                }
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
            let trimmed = sock_path.trim().to_string();
            if trimmed.is_empty() {
                reply
                    .reject(russh::ChannelOpenFailure::ConnectFailed)
                    .await;
                return Ok(());
            }
            // Spawn agent socket dial so a stalled local ssh-agent never blocks the multiplexed
            // SSH event loop for other open channels.
            tokio::spawn(async move {
                match tokio::time::timeout(
                    AGENT_FWD_CONNECT_TIMEOUT,
                    tokio::net::UnixStream::connect(&trimmed),
                )
                .await
                {
                    Ok(Ok(mut agent_stream)) => {
                        reply.accept().await;
                        let mut ssh_stream = channel.into_stream();
                        let _ =
                            tokio::io::copy_bidirectional(&mut ssh_stream, &mut agent_stream).await;
                    }
                    _ => {
                        reply
                            .reject(russh::ChannelOpenFailure::ConnectFailed)
                            .await;
                    }
                }
            });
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
    pub(crate) remote_forwards: RemoteForwardMap,
    forward_agent: bool,
    _jump_guard: Option<Box<ConnectedSshSession>>,
    sftp_cache: Mutex<Option<Arc<russh_sftp::client::SftpSession>>>,
    raw_sftp_cache: Mutex<Option<Arc<russh_sftp::client::RawSftpSession>>>,
    pub(crate) prev_cpu_sample: StdMutex<Option<(u64, u64)>>,
    pub(crate) is_windows_remote: AtomicBool,
    remote_shell_kind: AtomicU8,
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
}

/// True RFC 8305 Happy-Eyeballs TCP dialer with explicit TCP_NODELAY:
/// - Skips DNS completely for IP literals.
/// - Orders IPv4 ahead of IPv6 on mixed LANs where AAAA often blackholes.
/// - Launches the next candidate immediately when an earlier address fails early (e.g. ECONNREFUSED)
///   OR after 100ms stagger, avoiding unnecessary dead stalls.
#[cfg(target_os = "macos")]
fn is_private_lan_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_link_local() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn format_tcp_connect_error(host: &str, port: u16, addr: Option<SocketAddr>, err: std::io::Error) -> BastionError {
    #[cfg(target_os = "macos")]
    {
        let is_ehostunreach = err.raw_os_error() == Some(65);
        let is_lan = addr.is_some_and(|a| is_private_lan_addr(a.ip()))
            || host.parse::<IpAddr>().is_ok_and(is_private_lan_addr)
            || host.to_ascii_lowercase().ends_with(".local");
        if is_ehostunreach && is_lan {
            return BastionError::Ssh(format!(
                "连接 {host}:{port} 被 macOS 本地网络权限拦截 (os error 65)，请在「系统设置 → 隐私与安全性 → 本地网络」允许 Bastion 后重启应用"
            ));
        }
    }
    let _ = addr;
    BastionError::Ssh(format!("连接 {host}:{port} 失败: {err}"))
}

pub(crate) async fn connect_tcp_fast(
    host: &str,
    port: u16,
    timeout_dur: Duration,
    hooks: &ConnectHooks,
) -> Result<TcpStream> {
    let clean_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| host.trim());
    let ordered: Vec<SocketAddr> = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        hooks.emit("resolving", Some(clean_host.to_string()));
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            timeout_dur,
            tokio::net::lookup_host((clean_host, port)),
        )
        .await
        .map_err(|_| BastionError::Ssh(format!("解析主机 {clean_host} 超时")))?
        .map_err(|e| BastionError::Ssh(format!("无法解析主机 {clean_host}: {e}")))?
        .collect();

        if addrs.is_empty() {
            return Err(BastionError::Ssh(format!("无法解析主机 {host}")));
        }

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
        ordered
    };

    hooks.emit("tcp_connecting", Some(format!("{host}:{port}")));

    if ordered.len() == 1 {
        let stream = tokio::time::timeout(timeout_dur, TcpStream::connect(ordered[0]))
            .await
            .map_err(|_| BastionError::Ssh(format!("连接 {host}:{port} 超时")))?
            .map_err(|e| format_tcp_connect_error(host, port, Some(ordered[0]), e))?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let candidates: Vec<SocketAddr> = ordered.into_iter().take(6).collect();
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut join_set = tokio::task::JoinSet::new();
    let mut last_err: Option<std::io::Error> = None;

    join_set.spawn(TcpStream::connect(candidates[0]));
    let mut next_idx = 1usize;

    loop {
        if next_idx < candidates.len() {
            let stagger = tokio::time::sleep(Duration::from_millis(100));
            tokio::pin!(stagger);

            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    join_set.abort_all();
                    break;
                }
                _ = &mut stagger => {
                    join_set.spawn(TcpStream::connect(candidates[next_idx]));
                    next_idx += 1;
                }
                maybe_res = join_set.join_next() => {
                    match maybe_res {
                        Some(Ok(Ok(stream))) => {
                            let _ = stream.set_nodelay(true);
                            join_set.abort_all();
                            return Ok(stream);
                        }
                        Some(Ok(Err(e))) => {
                            last_err = Some(e);
                            join_set.spawn(TcpStream::connect(candidates[next_idx]));
                            next_idx += 1;
                        }
                        Some(Err(_)) => {
                            join_set.spawn(TcpStream::connect(candidates[next_idx]));
                            next_idx += 1;
                        }
                        None => {
                            join_set.spawn(TcpStream::connect(candidates[next_idx]));
                            next_idx += 1;
                        }
                    }
                }
            }
        } else {
            match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                Ok(Some(Ok(Ok(stream)))) => {
                    let _ = stream.set_nodelay(true);
                    join_set.abort_all();
                    return Ok(stream);
                }
                Ok(Some(Ok(Err(e)))) => last_err = Some(e),
                Ok(Some(Err(_))) => {}
                Ok(None) | Err(_) => {
                    join_set.abort_all();
                    break;
                }
            }
        }
    }

    match last_err {
        Some(e) => Err(format_tcp_connect_error(host, port, candidates.first().copied(), e)),
        None => Err(BastionError::Ssh(format!("连接 {host}:{port} 超时"))),
    }
}

pub(crate) struct ResolvedJumpTarget {
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub identity_file: Option<String>,
    pub identity_files: Vec<String>,
    pub identities_only: bool,
    pub nested_proxy_jump: Option<String>,
    pub keychain_account: Option<String>,
}

pub(crate) async fn resolve_jump_spec(spec: &str, default_user: &str) -> ResolvedJumpTarget {
    let trimmed = spec.trim().to_string();
    let fallback_user = default_user.to_string();
    tokio::task::spawn_blocking(move || {
        // Check Bastion vault hosts first, then ~/.ssh/config aliases
        for h in load_vault().hosts {
            if h.name.eq_ignore_ascii_case(&trimmed) {
                let acct = crate::keychain::host_account_key(&h);
                return ResolvedJumpTarget {
                    hostname: h.hostname,
                    port: h.port,
                    username: h.username,
                    identity_file: h.identity_file,
                    identity_files: h.identity_files,
                    identities_only: h.identities_only,
                    nested_proxy_jump: h.proxy_jump,
                    keychain_account: Some(acct),
                };
            }
        }
        for h in parse_default_ssh_config() {
            if h.name.eq_ignore_ascii_case(&trimmed) {
                let acct = crate::keychain::host_account_key(&h);
                return ResolvedJumpTarget {
                    hostname: h.hostname,
                    port: h.port,
                    username: h.username,
                    identity_file: h.identity_file,
                    identity_files: h.identity_files,
                    identities_only: h.identities_only,
                    nested_proxy_jump: h.proxy_jump,
                    keychain_account: Some(acct),
                };
            }
        }
        let (user, rest) = match trimmed.split_once('@') {
            Some((u, r)) => (u.trim().to_string(), r.trim()),
            None => (fallback_user, trimmed.as_str()),
        };
        let (host, port) = parse_host_port(rest, 22);
        ResolvedJumpTarget {
            hostname: host,
            port,
            username: user,
            identity_file: None,
            identity_files: Vec::new(),
            identities_only: false,
            nested_proxy_jump: None,
            keychain_account: None,
        }
    })
    .await
    .unwrap_or_else(|_| ResolvedJumpTarget {
        hostname: spec.trim().to_string(),
        port: 22,
        username: default_user.to_string(),
        identity_file: None,
        identity_files: Vec::new(),
        identities_only: false,
        nested_proxy_jump: None,
        keychain_account: None,
    })
}

pub(crate) fn lazy_keychain_resolver(
    account: Option<String>,
) -> Option<crate::ssh::LazyPasswordResolver> {
    account.map(|acct| {
        Arc::new(move || {
            let a = acct.clone();
            Box::pin(async move {
                tokio::task::spawn_blocking(move || crate::keychain::get_host_password(&a))
                    .await
                    .ok()
                    .flatten()
            })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>
        }) as crate::ssh::LazyPasswordResolver
    })
}

fn method_allowed(allowed: &Option<MethodSet>, kind: MethodKind) -> bool {
    match allowed {
        None => true,
        Some(set) if set.is_empty() => true,
        Some(set) => set.contains(&kind),
    }
}

fn record_auth_failure(res: AuthResult, allowed: &mut Option<MethodSet>) {
    if let AuthResult::Failure {
        remaining_methods, ..
    } = res
    {
        if !remaining_methods.is_empty() {
            *allowed = Some(remaining_methods);
        }
    }
}

/// Lazily fetches `server-sig-algs` ONLY when an RSA key is actually being offered.
/// Calling `best_supported_rsa_hash()` unconditionally can stall up to 1000ms per hop on
/// servers that don't emit RFC 8308 `EXT_INFO` (older OpenSSH, Dropbear, routers, bastions).
async fn resolve_rsa_hash(
    session: &Handle<BastionClientHandler>,
    cache: &mut Option<Option<HashAlg>>,
) -> Option<HashAlg> {
    if let Some(cached) = *cache {
        return cached;
    }
    let best = session
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();
    *cache = Some(best);
    best
}

async fn load_secret_key_async(
    key_path: PathBuf,
    passphrase: Option<String>,
) -> std::result::Result<russh::keys::PrivateKey, String> {
    tokio::task::spawn_blocking(move || {
        load_secret_key(&key_path, passphrase.as_deref()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn read_companion_pubkey_fp(key_path: &std::path::Path) -> Option<String> {
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    tokio::task::spawn_blocking(move || {
        if !pub_path.is_file() {
            return None;
        }
        load_public_key(&pub_path)
            .ok()
            .map(|pk| fingerprint_sha256(&pk))
    })
    .await
    .ok()
    .flatten()
}

async fn is_key_file_encrypted(key_path: PathBuf) -> bool {
    tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&key_path)
            .map(|raw| is_private_key_encrypted_fast(&raw))
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

async fn authenticate_handle(
    session: &mut Handle<BastionClientHandler>,
    req: &ConnectRequest,
    hooks: &ConnectHooks,
) -> Result<()> {
    hooks.emit("authenticating", None);
    let auth_kind = req.auth_kind.trim().to_ascii_lowercase();
    let mut attempts: Vec<String> = Vec::new();
    let mut rsa_hash_cache: Option<Option<HashAlg>> = None;
    let mut tried_pubkeys: HashSet<String> = HashSet::new();
    let mut allowed_methods: Option<MethodSet> = None;

    // Collect all configured explicit identity files (preserving order, deduplicated).
    let mut explicit_key_paths: Vec<PathBuf> = Vec::new();
    if let Some(ref primary) = req.identity_file {
        let t = primary.trim();
        if !t.is_empty() {
            explicit_key_paths.push(expand_tilde(t));
        }
    }
    for extra in &req.identity_files {
        let t = extra.trim();
        if !t.is_empty() {
            let p = expand_tilde(t);
            if !explicit_key_paths.contains(&p) {
                explicit_key_paths.push(p);
            }
        }
    }

    // Track companion `.pub` fingerprints for explicit keys so `IdentitiesOnly yes` and
    // encrypted keys can still be signed via `ssh-agent`.
    let mut explicit_pub_fps: HashSet<String> = HashSet::new();
    let mut had_encrypted_explicit_without_passphrase = false;

    // 1. Explicit private key files first (1-RTT direct auth, no redundant unsigned probe RTT)
    if matches!(auth_kind.as_str(), "auto" | "key") {
        for key_path in &explicit_key_paths {
            if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                break;
            }
            if let Some(fp) = read_companion_pubkey_fp(key_path).await {
                explicit_pub_fps.insert(fp);
            }
            if !key_path.is_file() {
                attempts.push(format!("私钥不存在: {}", key_path.display()));
                continue;
            }
            if req.passphrase.is_none() && is_key_file_encrypted(key_path.clone()).await {
                had_encrypted_explicit_without_passphrase = true;
                continue;
            }
            match load_secret_key_async(key_path.clone(), req.passphrase.clone()).await {
                Ok(key_pair) => {
                    let fp = fingerprint_sha256(key_pair.public_key());
                    explicit_pub_fps.insert(fp.clone());
                    if !tried_pubkeys.insert(fp) {
                        continue;
                    }
                    let hash_alg = if key_pair.algorithm().is_rsa() {
                        resolve_rsa_hash(session, &mut rsa_hash_cache).await
                    } else {
                        None
                    };
                    let key_arc = Arc::new(key_pair);
                    let direct_res = tokio::time::timeout(
                        AUTH_RPC_TIMEOUT,
                        session.authenticate_publickey_direct(
                            req.username.clone(),
                            PrivateKeyWithHashAlg::new(Arc::clone(&key_arc), hash_alg),
                        ),
                    )
                    .await;
                    match direct_res {
                        Ok(Ok(AuthResult::Success)) => return Ok(()),
                        Ok(Ok(res)) => {
                            record_auth_failure(res, &mut allowed_methods);
                            attempts.push(format!("私钥被拒绝: {}", key_path.display()));
                        }
                        Ok(Err(_)) => {
                            // Fallback to 2-step probe+sign for strict legacy servers
                            match tokio::time::timeout(
                                AUTH_RPC_TIMEOUT,
                                session.authenticate_publickey(
                                    req.username.clone(),
                                    PrivateKeyWithHashAlg::new(key_arc, hash_alg),
                                ),
                            )
                            .await
                            {
                                Ok(Ok(AuthResult::Success)) => return Ok(()),
                                Ok(Ok(res)) => {
                                    record_auth_failure(res, &mut allowed_methods);
                                    attempts.push(format!("私钥被拒绝: {}", key_path.display()));
                                }
                                Ok(Err(e)) => attempts.push(format!("私钥认证异常: {e}")),
                                Err(_) => attempts.push("私钥认证超时".into()),
                            }
                        }
                        Err(_) => attempts.push("私钥认证超时".into()),
                    }
                }
                Err(e) => {
                    attempts.push(format!(
                        "无法解密私钥 {}: {e}",
                        key_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("key")
                    ));
                }
            }
        }
    }

    // 2. SSH Agent (when auth_kind is "agent"/"auto", or when an explicit IdentityFile is
    //    encrypted and may be unlocked in ssh-agent; honors `IdentitiesOnly yes`).
    let allow_agent_for_encrypted_key = auth_kind == "key"
        && had_encrypted_explicit_without_passphrase
        && !explicit_pub_fps.is_empty();
    if (matches!(auth_kind.as_str(), "auto" | "agent") || allow_agent_for_encrypted_key)
        && method_allowed(&allowed_methods, MethodKind::PublicKey)
    {
        #[cfg(unix)]
        if let Ok(Ok(mut agent)) =
            tokio::time::timeout(AGENT_CONNECT_TIMEOUT, AgentClient::connect_env()).await
        {
            if let Ok(Ok(identities)) =
                tokio::time::timeout(AGENT_CONNECT_TIMEOUT, agent.request_identities()).await
            {
                let restrict_to_explicit =
                    (req.identities_only || allow_agent_for_encrypted_key) && !explicit_pub_fps.is_empty();
                let mut tried_any_agent_key = false;
                for ident in identities {
                    if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                        break;
                    }
                    let pubkey = ident.public_key().into_owned();
                    let fp = fingerprint_sha256(&pubkey);
                    if restrict_to_explicit && !explicit_pub_fps.contains(&fp) {
                        continue;
                    }
                    if !tried_pubkeys.insert(fp) {
                        continue;
                    }
                    tried_any_agent_key = true;
                    let alg = if pubkey.algorithm().is_rsa() {
                        resolve_rsa_hash(session, &mut rsa_hash_cache).await
                    } else {
                        None
                    };
                    match tokio::time::timeout(
                        AUTH_RPC_TIMEOUT,
                        session.authenticate_publickey_with(
                            req.username.clone(),
                            pubkey,
                            alg,
                            &mut agent,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(AuthResult::Success)) => return Ok(()),
                        Ok(Ok(res)) => record_auth_failure(res, &mut allowed_methods),
                        Ok(Err(e)) => {
                            attempts.push(format!("ssh-agent: {e}"));
                            break;
                        }
                        Err(_) => {
                            attempts.push("ssh-agent 签名超时".into());
                            break;
                        }
                    }
                }
                if tried_any_agent_key {
                    attempts.push("ssh-agent 未匹配".into());
                }
            }
        }
    }

    if had_encrypted_explicit_without_passphrase && attempts.is_empty() {
        attempts.push("已配置加密私钥但未提供口令，且 ssh-agent 未解锁匹配密钥".into());
    }

    // 3. Standard ~/.ssh default private key files (deduplicated against ssh-agent keys via `.pub`
    //    and skipping encrypted keys when no passphrase is provided to avoid wasted KDF work)
    if matches!(auth_kind.as_str(), "auto" | "key")
        && explicit_key_paths.is_empty()
        && !req.identities_only
        && method_allowed(&allowed_methods, MethodKind::PublicKey)
    {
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
            if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                break;
            }
            if let Some(pub_fp) = read_companion_pubkey_fp(&key_path).await {
                if tried_pubkeys.contains(&pub_fp) {
                    continue;
                }
            }
            if req.passphrase.is_none() && is_key_file_encrypted(key_path.clone()).await {
                continue;
            }
            match load_secret_key_async(key_path.clone(), req.passphrase.clone()).await {
                Ok(key_pair) => {
                    let fp = fingerprint_sha256(key_pair.public_key());
                    if !tried_pubkeys.insert(fp) {
                        continue;
                    }
                    let hash_alg = if key_pair.algorithm().is_rsa() {
                        resolve_rsa_hash(session, &mut rsa_hash_cache).await
                    } else {
                        None
                    };
                    match tokio::time::timeout(
                        AUTH_RPC_TIMEOUT,
                        session.authenticate_publickey(
                            req.username.clone(),
                            PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg),
                        ),
                    )
                    .await
                    {
                        Ok(Ok(AuthResult::Success)) => return Ok(()),
                        Ok(Ok(res)) => {
                            record_auth_failure(res, &mut allowed_methods);
                            attempts.push(format!("私钥被拒绝: {}", key_path.display()));
                        }
                        Ok(Err(e)) => attempts.push(format!("私钥认证异常: {e}")),
                        Err(_) => attempts.push("私钥认证超时".into()),
                    }
                }
                Err(e) => {
                    attempts.push(format!(
                        "无法解密私钥 {}: {e}",
                        key_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("key")
                    ));
                }
            }
        }
    }

    // 4. Password & keyboard-interactive fallback (with lazy Keychain resolution so key/agent
    //    connections incur 0ms Keychain latency and password connections overlap Keychain with KEX)
    let wants_password_auth = req.password.as_deref().is_some_and(|s| !s.is_empty())
        || matches!(auth_kind.as_str(), "auto" | "password");
    if wants_password_auth
        && (method_allowed(&allowed_methods, MethodKind::Password)
            || method_allowed(&allowed_methods, MethodKind::KeyboardInteractive))
    {
        let resolved_pwd: Option<String> = match req.password.as_deref().filter(|s| !s.is_empty()) {
            Some(p) => Some(p.to_string()),
            None => match hooks.resolve_password {
                Some(ref resolver) => (resolver)().await.filter(|s| !s.is_empty()),
                None => None,
            },
        };

        if let Some(pwd) = resolved_pwd {
            if method_allowed(&allowed_methods, MethodKind::Password) {
                match tokio::time::timeout(
                    AUTH_RPC_TIMEOUT,
                    session.authenticate_password(req.username.clone(), pwd.clone()),
                )
                .await
                {
                    Ok(Ok(AuthResult::Success)) => return Ok(()),
                    Ok(Ok(res)) => {
                        record_auth_failure(res, &mut allowed_methods);
                        attempts.push("密码认证被拒绝".into());
                    }
                    Ok(Err(e)) => attempts.push(format!("密码认证异常: {e}")),
                    Err(_) => attempts.push("密码认证超时".into()),
                }
            }

            if method_allowed(&allowed_methods, MethodKind::KeyboardInteractive) {
                let mut kb_res = tokio::time::timeout(
                    AUTH_RPC_TIMEOUT,
                    session.authenticate_keyboard_interactive_start(req.username.clone(), None),
                )
                .await;
                for _round in 0..4 {
                    match kb_res {
                        Ok(Ok(russh::client::KeyboardInteractiveAuthResponse::Success)) => {
                            return Ok(());
                        }
                        Ok(Ok(russh::client::KeyboardInteractiveAuthResponse::InfoRequest {
                            prompts,
                            ..
                        })) => {
                            let responses = if prompts.is_empty() {
                                Vec::new()
                            } else {
                                vec![pwd.clone(); prompts.len()]
                            };
                            kb_res = tokio::time::timeout(
                                AUTH_RPC_TIMEOUT,
                                session.authenticate_keyboard_interactive_respond(responses),
                            )
                            .await;
                        }
                        Ok(Ok(russh::client::KeyboardInteractiveAuthResponse::Failure {
                            remaining_methods,
                            ..
                        })) => {
                            if !remaining_methods.is_empty() {
                                allowed_methods = Some(remaining_methods);
                            }
                            break;
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
            }
        }
    }

    // 5. Try `none` auth only if the server hasn't already ruled it out
    if method_allowed(&allowed_methods, MethodKind::None) {
        if let Ok(Ok(res)) = tokio::time::timeout(
            AUTH_RPC_TIMEOUT,
            session.authenticate_none(req.username.clone()),
        )
        .await
        {
            if res.success() {
                return Ok(());
            }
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

fn resolve_hop_host_key_policy(
    req: &ConnectRequest,
    hop_host: &str,
    hop_port: u16,
    is_jump_hop: bool,
) -> (HostKeyPolicy, Option<String>) {
    if req.host_key_policy == HostKeyPolicy::Strict {
        return (HostKeyPolicy::Strict, None);
    }
    if let Some(target_host) = req
        .expected_host_key_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let host_matches = target_host.eq_ignore_ascii_case(hop_host);
        let port_matches = req.expected_host_key_port.is_none_or(|p| p == hop_port);
        if host_matches && port_matches {
            return (req.host_key_policy, req.expected_host_key_fingerprint.clone());
        }
        return (HostKeyPolicy::Strict, None);
    }
    // Without an explicit jump-hop host binding, NEVER inherit blanket `TrustAndSave` /
    // `AcceptOnce` into intermediate ProxyJump hops.
    if is_jump_hop {
        return (HostKeyPolicy::Strict, None);
    }
    (req.host_key_policy, req.expected_host_key_fingerprint.clone())
}

impl ConnectedSshSession {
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
                sftp_cache: Mutex::new(None),
                raw_sftp_cache: Mutex::new(None),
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
            let _ = channel.data(line.as_bytes()).await;
        }

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ShellCommand>();

        tokio::spawn(async move {
            let mut reason = "连接已关闭".to_string();
            let mut eof_deadline: Option<tokio::time::Instant> = None;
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
                        if let Some(deadline) = eof_deadline {
                            tokio::time::sleep_until(deadline).await;
                        }
                    }, if eof_deadline.is_some() => {
                        let _ = channel.close().await;
                        break;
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
                                eof_deadline.get_or_insert_with(|| tokio::time::Instant::now() + POST_EOF_GRACE);
                            }
                            Some(ChannelMsg::Close) | None => {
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
        let deadline = tokio::time::Instant::now() + dur;
        let open_started = std::time::Instant::now();
        let mut channel = tokio::time::timeout_at(deadline, self.handle.channel_open_session())
            .await
            .map_err(|_| BastionError::Ssh("打开 exec 通道超时".into()))?
            .map_err(|e| BastionError::Ssh(format!("打开 exec 通道失败: {e}")))?;
        let rtt_ms = open_started.elapsed().as_millis() as u64;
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
        *self.sftp_cache.lock().await = None;
        *self.raw_sftp_cache.lock().await = None;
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
        tokio::time::timeout(
            Duration::from_secs(10),
            channel.request_subsystem(true, "sftp"),
        )
        .await
        .map_err(|_| BastionError::Sftp("请求 SFTP 子系统超时".into()))?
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

    pub async fn get_or_open_raw_sftp(&self) -> Result<Arc<russh_sftp::client::RawSftpSession>> {
        let mut cache = self.raw_sftp_cache.lock().await;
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
        tokio::time::timeout(
            Duration::from_secs(10),
            channel.request_subsystem(true, "sftp"),
        )
        .await
        .map_err(|_| BastionError::Sftp("请求 SFTP 子系统超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("请求 SFTP 子系统失败: {e}")))?;
        let raw = russh_sftp::client::RawSftpSession::new(channel.into_stream());
        raw.set_timeout(20);
        tokio::time::timeout(Duration::from_secs(10), raw.init())
            .await
            .map_err(|_| BastionError::Sftp("初始化 SFTP 会话超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("初始化 SFTP 会话失败: {e}")))?;
        let arc = Arc::new(raw);
        *cache = Some(Arc::clone(&arc));
        Ok(arc)
    }

    pub async fn disconnect(&self) -> Result<()> {
        let mut current: Option<&ConnectedSshSession> = Some(self);
        while let Some(sess) = current {
            if let Ok(mut guard) =
                tokio::time::timeout(Duration::from_millis(200), sess.sftp_cache.lock()).await
            {
                *guard = None;
            }
            if let Ok(mut guard) =
                tokio::time::timeout(Duration::from_millis(200), sess.raw_sftp_cache.lock()).await
            {
                *guard = None;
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

#[cfg(all(test, target_os = "macos"))]
mod macos_lan_error_tests {
    use super::*;

    #[test]
    fn detects_private_and_cgnat_lan_ips() {
        assert!(is_private_lan_addr("192.168.31.117".parse().unwrap()));
        assert!(is_private_lan_addr("10.0.0.1".parse().unwrap()));
        assert!(is_private_lan_addr("172.16.5.2".parse().unwrap()));
        assert!(is_private_lan_addr("100.64.0.1".parse().unwrap()));
        assert!(is_private_lan_addr("169.254.1.2".parse().unwrap()));
        assert!(is_private_lan_addr("fe80::1".parse().unwrap()));
        assert!(is_private_lan_addr("fd00::1".parse().unwrap()));
        assert!(!is_private_lan_addr("8.8.8.8".parse().unwrap()));
        assert!(!is_private_lan_addr("43.165.64.253".parse().unwrap()));
    }

    #[test]
    fn formats_macos_ehostunreach_on_lan_with_actionable_hint() {
        let addr: SocketAddr = "192.168.31.117:22".parse().unwrap();
        let err = std::io::Error::from_raw_os_error(65);
        let msg = format_tcp_connect_error("192.168.31.117", 22, Some(addr), err).to_string();
        assert!(msg.contains("本地网络权限"), "unexpected msg: {msg}");

        let pub_addr: SocketAddr = "43.165.64.253:22".parse().unwrap();
        let pub_err = std::io::Error::from_raw_os_error(65);
        let pub_msg =
            format_tcp_connect_error("43.165.64.253", 22, Some(pub_addr), pub_err).to_string();
        assert!(!pub_msg.contains("本地网络权限"), "unexpected pub msg: {pub_msg}");

        let refused = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let refused_msg =
            format_tcp_connect_error("192.168.31.117", 22, Some(addr), refused).to_string();
        assert!(
            !refused_msg.contains("本地网络权限"),
            "unexpected refused msg: {refused_msg}"
        );
    }
}
