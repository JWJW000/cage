use super::client::RemoteForwardEntry;
use super::ConnectedSshSession;
use crate::vault::TunnelSpec;
use crate::{BastionError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;

const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_CONNS_PER_TUNNEL: usize = 256;
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(500);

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

pub(crate) struct TunnelCounters {
    pub(crate) active_connections: AtomicU64,
    pub(crate) bytes_up: AtomicU64,
    pub(crate) bytes_down: AtomicU64,
}

impl TunnelCounters {
    pub(crate) fn new() -> Self {
        Self {
            active_connections: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
        }
    }
}

pub(crate) struct ActiveConnGuard {
    counters: Arc<TunnelCounters>,
}

impl ActiveConnGuard {
    pub(crate) fn enter(counters: Arc<TunnelCounters>) -> Self {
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

/// Live byte-counting stream wrapper so long-lived tunnel connections report real-time
/// `bytes_up` / `bytes_down` even before `copy_bidirectional` terminates or on reset/cancel.
pub(crate) struct CountingStream<S> {
    inner: S,
    counters: Arc<TunnelCounters>,
    /// When true (local/SOCKS5 client socket): reads from local socket are `bytes_up`
    /// and writes to local socket are `bytes_down`. When false (reverse `-R` local target socket):
    /// reads from local target are `bytes_up` and writes to local target are `bytes_down`.
    read_is_up: bool,
}

impl<S> CountingStream<S> {
    pub(crate) fn new(inner: S, counters: Arc<TunnelCounters>, read_is_up: bool) -> Self {
        Self {
            inner,
            counters,
            read_is_up,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let delta = (buf.filled().len() - before) as u64;
            if delta > 0 {
                if self.read_is_up {
                    self.counters.bytes_up.fetch_add(delta, Ordering::Relaxed);
                } else {
                    self.counters.bytes_down.fetch_add(delta, Ordering::Relaxed);
                }
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            let delta = *n as u64;
            if delta > 0 {
                if self.read_is_up {
                    self.counters.bytes_down.fetch_add(delta, Ordering::Relaxed);
                } else {
                    self.counters.bytes_up.fetch_add(delta, Ordering::Relaxed);
                }
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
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

enum TunnelSlot {
    Starting,
    Running(Box<RunningTunnel>),
}

struct StartReservationGuard<'a> {
    map: &'a StdRwLock<HashMap<String, TunnelSlot>>,
    tunnel_id: String,
    active: bool,
}

impl<'a> StartReservationGuard<'a> {
    fn commit(mut self, rt: RunningTunnel) {
        let mut map = self.map.write().unwrap_or_else(|e| e.into_inner());
        map.insert(self.tunnel_id.clone(), TunnelSlot::Running(Box::new(rt)));
        self.active = false;
    }
}

impl Drop for StartReservationGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut map = self.map.write().unwrap_or_else(|e| e.into_inner());
            if matches!(map.get(&self.tunnel_id), Some(TunnelSlot::Starting)) {
                map.remove(&self.tunnel_id);
            }
        }
    }
}

#[derive(Default)]
pub struct TunnelManager {
    running: StdRwLock<HashMap<String, TunnelSlot>>,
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
        // Atomically reserve `spec.id` so concurrent start_tunnel calls for the same ID
        // cannot race, overwrite each other, or leak listeners/forwards.
        let reservation = {
            let mut map = self.running.write().unwrap_or_else(|e| e.into_inner());
            if map.contains_key(&spec.id) {
                return Err(BastionError::InvalidInput("该转发隧道已在运行中".into()));
            }
            map.insert(spec.id.clone(), TunnelSlot::Starting);
            StartReservationGuard {
                map: &self.running,
                tunnel_id: spec.id.clone(),
                active: true,
            }
        };

        let counters = Arc::new(TunnelCounters::new());
        let started_at = Utc::now();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        match spec.kind.as_str() {
            "remote" => {
                let bind_host = spec.bind_host.clone();
                let bind_port = spec.bind_port;
                let fwd_entry = RemoteForwardEntry {
                    target_host: spec.target_host.clone(),
                    target_port: spec.target_port,
                    counters: Arc::clone(&counters),
                    shutdown_rx: shutdown_rx.clone(),
                };
                session
                    .remote_forwards
                    .write()
                    .await
                    .insert((bind_host.clone(), bind_port), fwd_entry.clone());

                let fwd_res = tokio::time::timeout(
                    CHANNEL_OPEN_TIMEOUT,
                    session
                        .handle
                        .tcpip_forward(bind_host.clone(), u32::from(bind_port)),
                )
                .await;

                let actual_port = match fwd_res {
                    Ok(Ok(p)) => p,
                    Ok(Err(e)) => {
                        session
                            .remote_forwards
                            .write()
                            .await
                            .remove(&(bind_host.clone(), bind_port));
                        return Err(BastionError::Ssh(format!("开启远端转发 (-R) 失败: {e}")));
                    }
                    Err(_) => {
                        session
                            .remote_forwards
                            .write()
                            .await
                            .remove(&(bind_host.clone(), bind_port));
                        return Err(BastionError::Ssh("开启远端转发 (-R) 超时".into()));
                    }
                };

                let effective_port = u16::try_from(actual_port).unwrap_or(bind_port);
                let final_port = if effective_port > 0 {
                    effective_port
                } else {
                    bind_port
                };
                if final_port != bind_port {
                    let mut map = session.remote_forwards.write().await;
                    map.remove(&(bind_host.clone(), bind_port));
                    map.insert((bind_host.clone(), final_port), fwd_entry);
                }
                let mut stored_spec = spec.clone();
                stored_spec.bind_port = final_port;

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
                reservation.commit(RunningTunnel {
                    spec: stored_spec,
                    session_id,
                    started_at,
                    counters,
                    shutdown_tx,
                    task: None,
                    remote_cleanup: Some((session, bind_host, final_port)),
                });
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
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS_PER_TUNNEL));
                let mut accept_shutdown = shutdown_rx.clone();
                let task = tokio::spawn(async move {
                    let mut backoff = ACCEPT_BACKOFF_MIN;
                    loop {
                        let accepted = tokio::select! {
                            _ = accept_shutdown.changed() => break,
                            res = listener.accept() => res,
                        };
                        let (stream, peer) = match accepted {
                            Ok(pair) => {
                                backoff = ACCEPT_BACKOFF_MIN;
                                pair
                            }
                            Err(_) => {
                                tokio::select! {
                                    _ = accept_shutdown.changed() => break,
                                    _ = tokio::time::sleep(backoff) => {}
                                }
                                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                                continue;
                            }
                        };
                        let permit = tokio::select! {
                            _ = accept_shutdown.changed() => break,
                            p = Arc::clone(&sem).acquire_owned() => match p {
                                Ok(permit) => permit,
                                Err(_) => break,
                            },
                        };
                        let _ = stream.set_nodelay(true);
                        let c = Arc::clone(&c_ref);
                        let s = Arc::clone(&s_ref);
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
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
                reservation.commit(RunningTunnel {
                    spec: stored_spec,
                    session_id,
                    started_at,
                    counters,
                    shutdown_tx,
                    task: Some(task),
                    remote_cleanup: None,
                });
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
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS_PER_TUNNEL));
                let mut accept_shutdown = shutdown_rx.clone();
                let task = tokio::spawn(async move {
                    let mut backoff = ACCEPT_BACKOFF_MIN;
                    loop {
                        let accepted = tokio::select! {
                            _ = accept_shutdown.changed() => break,
                            res = listener.accept() => res,
                        };
                        let (tcp, peer) = match accepted {
                            Ok(pair) => {
                                backoff = ACCEPT_BACKOFF_MIN;
                                pair
                            }
                            Err(_) => {
                                tokio::select! {
                                    _ = accept_shutdown.changed() => break,
                                    _ = tokio::time::sleep(backoff) => {}
                                }
                                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                                continue;
                            }
                        };
                        let permit = tokio::select! {
                            _ = accept_shutdown.changed() => break,
                            p = Arc::clone(&sem).acquire_owned() => match p {
                                Ok(permit) => permit,
                                Err(_) => break,
                            },
                        };
                        let _ = tcp.set_nodelay(true);
                        let c = Arc::clone(&c_ref);
                        let s = Arc::clone(&s_ref);
                        let th = target_host.clone();
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _guard = ActiveConnGuard::enter(Arc::clone(&c));
                            let ch_res = tokio::select! {
                                _ = conn_shutdown.changed() => return,
                                res = tokio::time::timeout(
                                    CHANNEL_OPEN_TIMEOUT,
                                    s.handle.channel_open_direct_tcpip(
                                        th,
                                        u32::from(target_port),
                                        peer.ip().to_string(),
                                        u32::from(peer.port()),
                                    ),
                                ) => res,
                            };
                            if let Ok(Ok(ch)) = ch_res {
                                let mut counted_tcp = CountingStream::new(tcp, Arc::clone(&c), true);
                                let mut ssh_stream = ch.into_stream();
                                tokio::select! {
                                    _ = conn_shutdown.changed() => {}
                                    _ = tokio::io::copy_bidirectional(&mut counted_tcp, &mut ssh_stream) => {}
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
                reservation.commit(RunningTunnel {
                    spec: stored_spec,
                    session_id,
                    started_at,
                    counters,
                    shutdown_tx,
                    task: Some(task),
                    remote_cleanup: None,
                });
                Ok(info)
            }
        }
    }

    pub async fn stop_tunnel(&self, tunnel_id: &str) -> bool {
        let maybe_rt = {
            let mut map = self.running.write().unwrap_or_else(|e| e.into_inner());
            match map.get(tunnel_id) {
                Some(TunnelSlot::Running(_)) => match map.remove(tunnel_id) {
                    Some(TunnelSlot::Running(rt)) => Some(*rt),
                    _ => None,
                },
                _ => None,
            }
        };
        let Some(rt) = maybe_rt else {
            return false;
        };
        let _ = rt.shutdown_tx.send(true);
        if let Some(mut handle) = rt.task {
            if tokio::time::timeout(Duration::from_millis(250), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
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
        let ids: Vec<String> = {
            let map = self.running.read().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .filter_map(|(id, slot)| match slot {
                    TunnelSlot::Running(rt) if rt.session_id == session_id => Some(id.clone()),
                    _ => None,
                })
                .collect()
        };
        for id in ids {
            self.stop_tunnel(&id).await;
        }
    }

    pub async fn stop_all(&self) {
        let ids: Vec<String> = {
            let map = self.running.read().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .filter_map(|(id, slot)| match slot {
                    TunnelSlot::Running(_) => Some(id.clone()),
                    _ => None,
                })
                .collect()
        };
        for id in ids {
            self.stop_tunnel(&id).await;
        }
    }

    pub async fn list_active(&self) -> Vec<ActiveTunnelInfo> {
        let map = self.running.read().unwrap_or_else(|e| e.into_inner());
        map.values()
            .filter_map(|slot| match slot {
                TunnelSlot::Running(rt) => Some(ActiveTunnelInfo {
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
                }),
                TunnelSlot::Starting => None,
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
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Ok(None);
    }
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
            if len[0] == 0 {
                stream
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(None);
            }
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            let Ok(name) = String::from_utf8(domain) else {
                stream
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(None);
            };
            if name.trim().is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
                stream
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(None);
            }
            name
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
    if target_port == 0 {
        stream
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(None);
    }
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
    let mut counted = CountingStream::new(stream, counters, true);
    let mut ssh_stream = ch.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut counted, &mut ssh_stream).await;
    Ok(())
}
