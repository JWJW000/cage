use super::ConnectedSshSession;
use crate::vault::TunnelSpec;
use crate::{BastionError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, RwLock};
use tokio::task::JoinHandle;

const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveTunnelInfo {
    pub tunnel_id: String,
    pub session_id: String,
    pub name: String,
    pub kind: String,
    pub bind_host: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub active_connections: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub started_at: DateTime<Utc>,
}

struct TunnelCounters {
    active_connections: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

struct ActiveConnGuard {
    counters: Arc<TunnelCounters>,
}

impl ActiveConnGuard {
    fn enter(counters: Arc<TunnelCounters>) -> Self {
        counters.active_connections.fetch_add(1, Ordering::Relaxed);
        Self { counters }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counters
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

struct RunningTunnel {
    spec: TunnelSpec,
    session_id: String,
    started_at: DateTime<Utc>,
    counters: Arc<TunnelCounters>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    remote_cleanup: Option<(Arc<ConnectedSshSession>, String, u16)>,
}

#[derive(Default)]
pub struct TunnelManager {
    running: RwLock<HashMap<String, RunningTunnel>>,
}

impl TunnelManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn start_tunnel(
        &self,
        session_id: String,
        session: Arc<ConnectedSshSession>,
        spec: TunnelSpec,
    ) -> Result<ActiveTunnelInfo> {
        if self.running.read().await.contains_key(&spec.id) {
            return Err(BastionError::InvalidInput("该转发隧道已在运行中".into()));
        }

        let counters = Arc::new(TunnelCounters {
            active_connections: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
        });
        let started_at = Utc::now();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        match spec.kind.as_str() {
            "remote" => {
                let bind_host = spec.bind_host.clone();
                let bind_port = spec.bind_port;
                session
                    .remote_forwards
                    .write()
                    .await
                    .insert(
                        (bind_host.clone(), bind_port),
                        (spec.target_host.clone(), spec.target_port),
                    );

                let actual_port = tokio::time::timeout(
                    CHANNEL_OPEN_TIMEOUT,
                    session
                        .handle
                        .tcpip_forward(bind_host.clone(), u32::from(bind_port)),
                )
                .await
                .map_err(|_| BastionError::Ssh("开启远端转发 (-R) 超时".into()))?
                .map_err(|e| BastionError::Ssh(format!("开启远端转发 (-R) 失败: {e}")))?;

                let effective_port = u16::try_from(actual_port).unwrap_or(bind_port);
                if effective_port > 0 && effective_port != bind_port {
                    let mut map = session.remote_forwards.write().await;
                    map.remove(&(bind_host.clone(), bind_port));
                    map.insert(
                        (bind_host.clone(), effective_port),
                        (spec.target_host.clone(), spec.target_port),
                    );
                }
                let mut stored_spec = spec.clone();
                if effective_port > 0 {
                    stored_spec.bind_port = effective_port;
                }

                let info = ActiveTunnelInfo {
                    tunnel_id: stored_spec.id.clone(),
                    session_id: session_id.clone(),
                    name: stored_spec.name.clone(),
                    kind: stored_spec.kind.clone(),
                    bind_host: stored_spec.bind_host.clone(),
                    bind_port: stored_spec.bind_port,
                    target_host: stored_spec.target_host.clone(),
                    target_port: stored_spec.target_port,
                    active_connections: 0,
                    bytes_up: 0,
                    bytes_down: 0,
                    started_at,
                };
                self.running.write().await.insert(
                    stored_spec.id.clone(),
                    RunningTunnel {
                        spec: stored_spec,
                        session_id,
                        started_at,
                        counters,
                        shutdown_tx,
                        task: None,
                        remote_cleanup: Some((session, bind_host, effective_port)),
                    },
                );
                Ok(info)
            }
            "dynamic" => {
                let listener = TcpListener::bind((spec.bind_host.as_str(), spec.bind_port))
                    .await
                    .map_err(|e| {
                        BastionError::Io(std::io::Error::new(
                            e.kind(),
                            format!(
                                "无法监听 SOCKS5 端口 {}:{}: {e}",
                                spec.bind_host, spec.bind_port
                            ),
                        ))
                    })?;
                let actual_port = listener.local_addr()?.port();
                let mut stored_spec = spec.clone();
                stored_spec.bind_port = actual_port;

                let c_ref = Arc::clone(&counters);
                let s_ref = Arc::clone(&session);
                let mut accept_shutdown = shutdown_rx.clone();
                let task = tokio::spawn(async move {
                    loop {
                        let accepted = tokio::select! {
                            _ = accept_shutdown.changed() => break,
                            res = listener.accept() => res,
                        };
                        let Ok((stream, peer)) = accepted else {
                            break;
                        };
                        let _ = stream.set_nodelay(true);
                        let c = Arc::clone(&c_ref);
                        let s = Arc::clone(&s_ref);
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _guard = ActiveConnGuard::enter(Arc::clone(&c));
                            tokio::select! {
                                _ = conn_shutdown.changed() => {}
                                _ = handle_socks5_client(
                                    stream,
                                    peer.ip().to_string(),
                                    peer.port(),
                                    s,
                                    c,
                                ) => {}
                            }
                        });
                    }
                });

                let info = ActiveTunnelInfo {
                    tunnel_id: stored_spec.id.clone(),
                    session_id: session_id.clone(),
                    name: stored_spec.name.clone(),
                    kind: stored_spec.kind.clone(),
                    bind_host: stored_spec.bind_host.clone(),
                    bind_port: stored_spec.bind_port,
                    target_host: "*".into(),
                    target_port: 0,
                    active_connections: 0,
                    bytes_up: 0,
                    bytes_down: 0,
                    started_at,
                };
                self.running.write().await.insert(
                    stored_spec.id.clone(),
                    RunningTunnel {
                        spec: stored_spec,
                        session_id,
                        started_at,
                        counters,
                        shutdown_tx,
                        task: Some(task),
                        remote_cleanup: None,
                    },
                );
                Ok(info)
            }
            _ => {
                let listener = TcpListener::bind((spec.bind_host.as_str(), spec.bind_port))
                    .await
                    .map_err(|e| {
                        BastionError::Io(std::io::Error::new(
                            e.kind(),
                            format!(
                                "无法监听本地端口 {}:{}: {e}",
                                spec.bind_host, spec.bind_port
                            ),
                        ))
                    })?;
                let actual_port = listener.local_addr()?.port();
                let mut stored_spec = spec.clone();
                stored_spec.bind_port = actual_port;

                let target_host = stored_spec.target_host.clone();
                let target_port = stored_spec.target_port;
                let c_ref = Arc::clone(&counters);
                let s_ref = Arc::clone(&session);
                let mut accept_shutdown = shutdown_rx.clone();
                let task = tokio::spawn(async move {
                    loop {
                        let accepted = tokio::select! {
                            _ = accept_shutdown.changed() => break,
                            res = listener.accept() => res,
                        };
                        let Ok((mut tcp, peer)) = accepted else {
                            break;
                        };
                        let _ = tcp.set_nodelay(true);
                        let c = Arc::clone(&c_ref);
                        let s = Arc::clone(&s_ref);
                        let th = target_host.clone();
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _guard = ActiveConnGuard::enter(Arc::clone(&c));
                            let ch_res = tokio::time::timeout(
                                CHANNEL_OPEN_TIMEOUT,
                                s.handle.channel_open_direct_tcpip(
                                    th,
                                    u32::from(target_port),
                                    peer.ip().to_string(),
                                    u32::from(peer.port()),
                                ),
                            )
                            .await;
                            if let Ok(Ok(ch)) = ch_res {
                                let mut ssh_stream = ch.into_stream();
                                tokio::select! {
                                    _ = conn_shutdown.changed() => {}
                                    res = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream) => {
                                        if let Ok((up, down)) = res {
                                            c.bytes_up.fetch_add(up, Ordering::Relaxed);
                                            c.bytes_down.fetch_add(down, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                        });
                    }
                });

                let info = ActiveTunnelInfo {
                    tunnel_id: stored_spec.id.clone(),
                    session_id: session_id.clone(),
                    name: stored_spec.name.clone(),
                    kind: stored_spec.kind.clone(),
                    bind_host: stored_spec.bind_host.clone(),
                    bind_port: stored_spec.bind_port,
                    target_host: stored_spec.target_host.clone(),
                    target_port: stored_spec.target_port,
                    active_connections: 0,
                    bytes_up: 0,
                    bytes_down: 0,
                    started_at,
                };
                self.running.write().await.insert(
                    stored_spec.id.clone(),
                    RunningTunnel {
                        spec: stored_spec,
                        session_id,
                        started_at,
                        counters,
                        shutdown_tx,
                        task: Some(task),
                        remote_cleanup: None,
                    },
                );
                Ok(info)
            }
        }
    }

    pub async fn stop_tunnel(&self, tunnel_id: &str) -> bool {
        let Some(rt) = self.running.write().await.remove(tunnel_id) else {
            return false;
        };
        let _ = rt.shutdown_tx.send(true);
        if let Some(handle) = rt.task {
            let _ = tokio::time::timeout(Duration::from_millis(250), handle).await;
        }
        if let Some((session, bind_host, bind_port)) = rt.remote_cleanup {
            session
                .remote_forwards
                .write()
                .await
                .remove(&(bind_host.clone(), bind_port));
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                session
                    .handle
                    .cancel_tcpip_forward(bind_host, u32::from(bind_port)),
            )
            .await;
        }
        true
    }

    pub async fn stop_for_session(&self, session_id: &str) {
        let ids: Vec<String> = self
            .running
            .read()
            .await
            .iter()
            .filter(|(_, rt)| rt.session_id == session_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.stop_tunnel(&id).await;
        }
    }

    pub async fn stop_all(&self) {
        let ids: Vec<String> = self.running.read().await.keys().cloned().collect();
        for id in ids {
            self.stop_tunnel(&id).await;
        }
    }

    pub async fn list_active(&self) -> Vec<ActiveTunnelInfo> {
        self.running
            .read()
            .await
            .values()
            .map(|rt| ActiveTunnelInfo {
                tunnel_id: rt.spec.id.clone(),
                session_id: rt.session_id.clone(),
                name: rt.spec.name.clone(),
                kind: rt.spec.kind.clone(),
                bind_host: rt.spec.bind_host.clone(),
                bind_port: rt.spec.bind_port,
                target_host: rt.spec.target_host.clone(),
                target_port: rt.spec.target_port,
                active_connections: rt.counters.active_connections.load(Ordering::Relaxed),
                bytes_up: rt.counters.bytes_up.load(Ordering::Relaxed),
                bytes_down: rt.counters.bytes_down.load(Ordering::Relaxed),
                started_at: rt.started_at,
            })
            .collect()
    }
}

async fn socks5_handshake(stream: &mut TcpStream) -> std::io::Result<Option<(String, u16)>> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(None);
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(None);
    }

    let target_host = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).into_owned()
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(None);
        }
    };
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);
    Ok(Some((target_host, target_port)))
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    peer_ip: String,
    peer_port: u16,
    session: Arc<ConnectedSshSession>,
    counters: Arc<TunnelCounters>,
) -> std::io::Result<()> {
    let Ok(Ok(Some((target_host, target_port)))) =
        tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, socks5_handshake(&mut stream)).await
    else {
        return Ok(());
    };

    let ch_res = tokio::time::timeout(
        CHANNEL_OPEN_TIMEOUT,
        session.handle.channel_open_direct_tcpip(
            target_host,
            u32::from(target_port),
            peer_ip,
            u32::from(peer_port),
        ),
    )
    .await;
    let Ok(Ok(ch)) = ch_res else {
        let _ = stream
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    };

    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut ssh_stream = ch.into_stream();
    if let Ok((up, down)) = tokio::io::copy_bidirectional(&mut stream, &mut ssh_stream).await {
        counters.bytes_up.fetch_add(up, Ordering::Relaxed);
        counters.bytes_down.fetch_add(down, Ordering::Relaxed);
    }
    Ok(())
}
