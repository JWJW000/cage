use crate::known_hosts::{
    default_known_hosts_path, fingerprint_sha256, trust_host_key_at, verify_host_key_at,
    HostKeyCheckResult,
};
use crate::ssh::tunnel::{ActiveConnGuard, CountingStream, TunnelCounters};
use crate::ssh::{ConnectRequest, HostKeyPolicy};
use crate::{BastionError, Result};
use russh::client::{self, Msg};
use russh::keys::{PublicKey, PublicKeyOrCertificate};
use russh::Channel;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{watch, RwLock};

#[cfg(unix)]
const AGENT_FWD_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub(crate) struct RemoteForwardEntry {
    pub(crate) target_host: String,
    pub(crate) target_port: u16,
    pub(crate) counters: Arc<TunnelCounters>,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
}

pub(crate) type RemoteForwardMap = Arc<RwLock<HashMap<(String, u16), RemoteForwardEntry>>>;

pub(super) struct HostKeyDecisionSlot {
    pub(super) error: Option<BastionError>,
    pub(super) verified_fingerprint: Option<String>,
}

pub struct BastionClientHandler {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) policy: HostKeyPolicy,
    pub(super) expected_host_key_fingerprint: Option<String>,
    pub(super) known_hosts_file: Option<PathBuf>,
    pub(super) host_key_error: Arc<StdMutex<HostKeyDecisionSlot>>,
    pub(super) remote_forwards: RemoteForwardMap,
    pub(super) allow_agent_forward: bool,
}

pub(super) fn resolve_hop_host_key_policy(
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
            HostKeyCheckResult::Verified { fingerprint, .. } => {
                if let Ok(mut slot) = self.host_key_error.lock() {
                    slot.verified_fingerprint = Some(fingerprint);
                }
                Ok(true)
            }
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
                        if let Ok(mut slot) = self.host_key_error.lock() {
                            slot.verified_fingerprint = Some(fingerprint);
                        }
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
                    let save_res =
                        tokio::task::spawn_blocking(move || trust_host_key_at(&p, &h, port, &pk))
                            .await
                            .unwrap_or_else(|e| {
                                Err(BastionError::Ssh(format!("写入 known_hosts 任务异常: {e}")))
                            });

                    match save_res {
                        Ok(()) => {
                            if let Ok(mut slot) = self.host_key_error.lock() {
                                slot.verified_fingerprint = Some(fingerprint);
                            }
                            Ok(true)
                        }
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
            // Spawn agent socket dial with an explicit timeout so a stalled local ssh-agent
            // never blocks the multiplexed SSH event loop for other open channels.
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
