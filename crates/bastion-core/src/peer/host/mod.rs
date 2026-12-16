mod account;
mod macos_agent;
mod runtime;

#[cfg(test)]
mod tests;

use super::discovery::{
    list_local_lan_ipv4s_cached, merge_discovered_peers, probe_lan_peers_once,
    probe_tailscale_peers, LanPeerCache,
};
use super::identity::{
    format_device_id, hash_access_password, load_or_create_identity, normalize_relay_addr,
    pubkey_fingerprint, save_identity_at, save_identity_preserving_pins, PeerIdentityFile,
    TrustedPeer, RELAY_TOKEN_KEYCHAIN_ACCOUNT,
};
use super::protocol::ApprovalDecision;
use super::relay::{relay_list_peers, DiscoveredPeer};
use crate::keychain;
use crate::{BastionError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch, Mutex, RwLock, Semaphore};

pub(crate) use account::resolve_relay_auth;
#[cfg(test)]
pub(crate) use macos_agent::{format_security_import_stdin, parse_codesign_identities};
pub use macos_agent::{
    check_local_stream_permissions, ensure_local_macos_stream_app, find_macos_signing_identity,
    request_local_stream_permissions, setup_local_macos_signer, LOCAL_SIGNER_CN,
};

pub const DEFAULT_PEER_TCP_PORT: u16 = 21118;
pub(super) const MAX_CONCURRENT_INCOMING_HANDSHAKES: usize = 16;
const RELAY_TOKEN_PROBE_TTL: Duration = Duration::from_secs(30);
const LAN_ADDRS_PROBE_TTL: Duration = Duration::from_secs(10);
const SIGNER_PROBE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalStreamPermissions {
    pub screen_recording: bool,
    pub accessibility: bool,
    pub agent_ready: bool,
    pub supported: bool,
    #[serde(default)]
    pub stable_signer: bool,
    #[serde(default)]
    pub signer_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveIncomingPeerSession {
    pub id: String,
    pub controller_device_id: String,
    pub controller_name: String,
    pub transport: String,
    pub connected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingApprovalEvent {
    pub request_id: String,
    pub controller_device_id: String,
    pub formatted_device_id: String,
    pub controller_name: String,
    pub controller_pubkey_b64: String,
    pub verification_code: String,
    pub transport: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRuntimeStatus {
    pub device_id: String,
    pub formatted_device_id: String,
    pub device_name: String,
    pub pubkey_b64: String,
    pub fingerprint: String,
    pub host_enabled: bool,
    pub allow_approval: bool,
    pub has_access_password: bool,
    pub relay_addr: Option<String>,
    #[serde(default)]
    pub account_username: Option<String>,
    pub has_relay_token: bool,
    pub relay_connected: bool,
    pub relay_error: Option<String>,
    pub lan_listen_port: Option<u16>,
    pub lan_addrs: Vec<String>,
    pub active_incoming: Vec<ActiveIncomingPeerSession>,
    pub trusted_peers: Vec<TrustedPeer>,
    pub permissions: LocalStreamPermissions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PeerGithubPollResponse {
    Pending { interval: u64 },
    Completed { status: Box<PeerRuntimeStatus> },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerHostConfigUpdate {
    pub device_name: Option<String>,
    pub host_enabled: Option<bool>,
    pub allow_approval: Option<bool>,
    /// `Some("")` clears the unattended password; `Some(pw)` hashes and sets it; `None` leaves unchanged.
    pub access_password: Option<String>,
    /// `Some("")` clears the relay server; `Some(addr)` sets it; `None` leaves unchanged.
    pub relay_addr: Option<String>,
    /// `Some("")` clears the relay token from Keychain; `Some(tok)` saves it; `None` leaves unchanged.
    pub relay_token: Option<String>,
}

#[derive(Debug, Clone)]
pub enum PeerHostEvent {
    IncomingApproval(IncomingApprovalEvent),
    StatusChanged,
}

pub type PeerEventCallback = Arc<dyn Fn(PeerHostEvent) + Send + Sync>;

pub(super) struct ActiveSessionHandle {
    pub(super) info: ActiveIncomingPeerSession,
    pub(super) abort: tokio::task::AbortHandle,
}

#[derive(Default, Clone)]
pub(super) struct RelayLiveState {
    pub(super) connected: bool,
    pub(super) error: Option<String>,
}

struct CachedProbe<T> {
    value: T,
    fetched_at: Instant,
}

impl<T: Clone> CachedProbe<T> {
    fn get_fresh(&self, ttl: Duration) -> Option<T> {
        if self.fetched_at.elapsed() < ttl {
            Some(self.value.clone())
        } else {
            None
        }
    }
}

#[derive(Default)]
struct StatusProbeCache {
    has_relay_token: Option<CachedProbe<bool>>,
    lan_addrs: Option<CachedProbe<Vec<String>>>,
    signer_identity: Option<CachedProbe<Option<(String, String)>>>,
    pubkey_cache: Option<(String, String, String)>,
}

pub struct PeerHostManager {
    pub(super) identity: Arc<RwLock<PeerIdentityFile>>,
    pub(super) identity_path: Option<PathBuf>,
    pub(super) identity_generation: Arc<AtomicU64>,
    pub(super) lan_cache: LanPeerCache,
    pub(super) lan_listen_port: Arc<AtomicU16>,
    pub(super) relay_state: Arc<RwLock<RelayLiveState>>,
    pub(super) pending_approvals: Arc<Mutex<HashMap<String, oneshot::Sender<ApprovalDecision>>>>,
    pub(super) pending_approval_pubkeys: Arc<Mutex<HashSet<String>>>,
    pub(super) incoming_handshake_sem: Arc<Semaphore>,
    pub(super) active_sessions: Arc<Mutex<HashMap<String, ActiveSessionHandle>>>,
    pub(super) host_tasks: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
    pub(super) sync_lock: Arc<Mutex<()>>,
    pub(super) runtime_generation: Arc<AtomicU64>,
    pub(super) discovery_started: Arc<Mutex<bool>>,
    pub(super) discovery_thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
    pub(super) shutdown_tx: watch::Sender<bool>,
    status_probes: Arc<Mutex<StatusProbeCache>>,
    pub(super) event_cb: Arc<RwLock<Option<PeerEventCallback>>>,
}

impl PeerHostManager {
    pub fn new() -> Self {
        let identity = load_or_create_identity().unwrap_or_default();
        Self::build(identity, None, LanPeerCache::shared().clone())
    }

    #[cfg(test)]
    pub(super) fn new_isolated_for_test(identity: PeerIdentityFile, path: PathBuf) -> Self {
        Self::build(identity, Some(path), LanPeerCache::default())
    }

    fn build(
        identity: PeerIdentityFile,
        identity_path: Option<PathBuf>,
        lan_cache: LanPeerCache,
    ) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            identity: Arc::new(RwLock::new(identity)),
            identity_path,
            identity_generation: Arc::new(AtomicU64::new(1)),
            lan_cache,
            lan_listen_port: Arc::new(AtomicU16::new(0)),
            relay_state: Arc::new(RwLock::new(RelayLiveState::default())),
            pending_approvals: Arc::new(Mutex::new(HashMap::new())),
            pending_approval_pubkeys: Arc::new(Mutex::new(HashSet::new())),
            incoming_handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_INCOMING_HANDSHAKES)),
            active_sessions: Arc::new(Mutex::new(HashMap::new())),
            host_tasks: Arc::new(Mutex::new(Vec::new())),
            sync_lock: Arc::new(Mutex::new(())),
            runtime_generation: Arc::new(AtomicU64::new(0)),
            discovery_started: Arc::new(Mutex::new(false)),
            discovery_thread: std::sync::Mutex::new(None),
            shutdown_tx,
            status_probes: Arc::new(Mutex::new(StatusProbeCache::default())),
            event_cb: Arc::new(RwLock::new(None)),
        }
    }

    pub(super) fn current_lan_listen_port(&self) -> Option<u16> {
        let p = self.lan_listen_port.load(Ordering::Acquire);
        (p != 0).then_some(p)
    }

    pub(super) fn set_lan_listen_port(&self, port: Option<u16>) {
        self.lan_listen_port
            .store(port.unwrap_or(0), Ordering::Release);
    }

    pub(super) fn bump_identity_generation(&self) {
        self.identity_generation.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) async fn update_cached_lan_addrs(&self, addrs: Vec<String>) {
        let mut cache = self.status_probes.lock().await;
        cache.lan_addrs = Some(CachedProbe {
            value: addrs,
            fetched_at: Instant::now(),
        });
    }

    pub(super) async fn persist_identity_snapshot(
        &self,
        mut snapshot: PeerIdentityFile,
    ) -> Result<()> {
        let custom_path = self.identity_path.clone();
        let merged_pins = tokio::task::spawn_blocking(move || -> Result<HashMap<String, String>> {
            if let Some(ref p) = custom_path {
                save_identity_at(p, &snapshot)?;
                Ok(snapshot.pinned_relays)
            } else {
                save_identity_preserving_pins(&mut snapshot)?;
                Ok(snapshot.pinned_relays)
            }
        })
        .await
        .map_err(|_| BastionError::Desktop("保存设备身份任务失败".into()))??;

        let mut id = self.identity.write().await;
        for (addr, pk) in merged_pins {
            id.pinned_relays.entry(addr).or_insert(pk);
        }
        Ok(())
    }

    pub async fn set_event_callback(&self, cb: PeerEventCallback) {
        *self.event_cb.write().await = Some(cb);
    }

    pub(super) async fn emit(&self, ev: PeerHostEvent) {
        if let Some(cb) = self.event_cb.read().await.clone() {
            cb(ev);
        }
    }

    pub async fn current_identity(&self) -> PeerIdentityFile {
        self.identity.read().await.clone()
    }

    /// Gracefully stops all host listeners, relay tasks, active incoming streams,
    /// pending approvals, and the background LAN discovery thread.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.runtime_generation.fetch_add(1, Ordering::SeqCst);
        self.set_lan_listen_port(None);

        {
            let mut tasks = self.host_tasks.lock().await;
            for abort in tasks.drain(..) {
                abort.abort();
            }
        }
        let _ = self.disconnect_all_incoming().await;
        {
            self.pending_approvals.lock().await.clear();
            self.pending_approval_pubkeys.lock().await.clear();
        }
        {
            let mut rs = self.relay_state.write().await;
            rs.connected = false;
            rs.error = None;
        }

        let handle = self
            .discovery_thread
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some(h) = handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = h.join();
            })
            .await;
        }
    }

    pub async fn update_config(
        self: &Arc<Self>,
        patch: PeerHostConfigUpdate,
    ) -> Result<PeerRuntimeStatus> {
        // Run PBKDF2 off-lock in spawn_blocking before acquiring self.identity write lock
        let new_pw_hash: Option<Option<String>> = match patch.access_password {
            None => None,
            Some(pw) if pw.trim().is_empty() => Some(None),
            Some(pw) => {
                let hashed = tokio::task::spawn_blocking(move || hash_access_password(&pw))
                    .await
                    .map_err(|_| BastionError::Desktop("计算访问密码哈希任务失败".into()))??;
                Some(Some(hashed))
            }
        };

        let snapshot = {
            let mut id = self.identity.write().await;
            if let Some(name) = patch.device_name {
                let clean = name.trim().to_string();
                if !clean.is_empty() {
                    id.device_name = clean;
                }
            }
            if let Some(enabled) = patch.host_enabled {
                id.host_enabled = enabled;
            }
            if let Some(allow) = patch.allow_approval {
                id.allow_approval = allow;
            }
            if let Some(pw_hash_opt) = new_pw_hash {
                id.access_password_hash = pw_hash_opt;
            }
            if let Some(addr) = patch.relay_addr {
                id.relay_addr = normalize_relay_addr(&addr);
            }
            self.bump_identity_generation();
            id.clone()
        };
        self.persist_identity_snapshot(snapshot).await?;

        if let Some(tok) = patch.relay_token {
            let has_tok = !tok.trim().is_empty();
            tokio::task::spawn_blocking(move || {
                if tok.trim().is_empty() {
                    let _ = keychain::delete_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT);
                } else {
                    let _ = keychain::save_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT, tok.trim());
                }
            })
            .await
            .ok();
            let mut cache = self.status_probes.lock().await;
            cache.has_relay_token = Some(CachedProbe {
                value: has_tok,
                fetched_at: Instant::now(),
            });
        }

        self.sync_host_runtime().await;
        Ok(self.status(false).await)
    }

    pub async fn revoke_trusted_peer(&self, pubkey_b64: &str) -> Result<PeerRuntimeStatus> {
        let snapshot = {
            let mut id = self.identity.write().await;
            id.revoke_trusted_peer(pubkey_b64);
            self.bump_identity_generation();
            id.clone()
        };
        self.persist_identity_snapshot(snapshot).await?;
        self.emit(PeerHostEvent::StatusChanged).await;
        Ok(self.status(false).await)
    }

    async fn cached_pubkey_and_fingerprint(&self, id: &PeerIdentityFile) -> (String, String) {
        {
            let cache = self.status_probes.lock().await;
            if let Some((ref pkcs8, ref pub_b64, ref fp)) = cache.pubkey_cache {
                if pkcs8 == &id.ed25519_pkcs8_b64 {
                    return (pub_b64.clone(), fp.clone());
                }
            }
        }
        let pubkey_b64 = id.pubkey_b64().unwrap_or_default();
        let fingerprint = if pubkey_b64.is_empty() {
            String::new()
        } else {
            pubkey_fingerprint(&pubkey_b64)
        };
        let mut cache = self.status_probes.lock().await;
        cache.pubkey_cache = Some((
            id.ed25519_pkcs8_b64.clone(),
            pubkey_b64.clone(),
            fingerprint.clone(),
        ));
        (pubkey_b64, fingerprint)
    }

    pub async fn status(&self, check_perms: bool) -> PeerRuntimeStatus {
        let id = self.identity.read().await.clone();
        let (pubkey_b64, fingerprint) = self.cached_pubkey_and_fingerprint(&id).await;
        let relay = self.relay_state.read().await.clone();
        let lan_listen_port = self.current_lan_listen_port();
        let active_incoming: Vec<ActiveIncomingPeerSession> = self
            .active_sessions
            .lock()
            .await
            .values()
            .map(|h| h.info.clone())
            .collect();

        // Check cached probes first to avoid spawning 3 subprocesses (security x2, ifconfig) on every UI poll
        let (cached_tok, cached_addrs, cached_signer) = {
            let cache = self.status_probes.lock().await;
            (
                cache
                    .has_relay_token
                    .as_ref()
                    .and_then(|c| c.get_fresh(RELAY_TOKEN_PROBE_TTL)),
                cache
                    .lan_addrs
                    .as_ref()
                    .and_then(|c| c.get_fresh(LAN_ADDRS_PROBE_TTL)),
                if check_perms {
                    None
                } else {
                    cache
                        .signer_identity
                        .as_ref()
                        .and_then(|c| c.get_fresh(SIGNER_PROBE_TTL))
                },
            )
        };

        let (has_relay_token, lan_addrs, permissions) = match (
            check_perms,
            cached_tok,
            cached_addrs,
            cached_signer,
        ) {
            (false, Some(tok), Some(addrs), Some(signer)) => {
                let perms = LocalStreamPermissions {
                    supported: cfg!(target_os = "macos"),
                    stable_signer: signer.is_some(),
                    signer_name: signer.map(|(_, name)| name),
                    ..Default::default()
                };
                (tok, addrs, perms)
            }
            (_, cached_tok, cached_addrs, cached_signer) => {
                let need_tok = cached_tok.is_none();
                let need_addrs = cached_addrs.is_none();
                let need_signer = !check_perms && cached_signer.is_none();

                let (fresh_tok, fresh_addrs, fresh_signer, full_perms) =
                    tokio::task::spawn_blocking(move || {
                        let tok = need_tok
                            .then(|| keychain::has_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT));
                        let addrs =
                            need_addrs.then(|| list_local_lan_ipv4s_cached(LAN_ADDRS_PROBE_TTL));
                        let (signer, perms) = if check_perms {
                            let p = check_local_stream_permissions();
                            let s = if p.stable_signer {
                                Some((
                                    String::new(),
                                    p.signer_name.clone().unwrap_or_default(),
                                ))
                            } else {
                                None
                            };
                            (Some(s), Some(p))
                        } else if need_signer {
                            (Some(find_macos_signing_identity()), None)
                        } else {
                            (None, None)
                        };
                        (tok, addrs, signer, perms)
                    })
                    .await
                    .unwrap_or((None, None, None, None));

                let now = Instant::now();
                {
                    let mut cache = self.status_probes.lock().await;
                    if let Some(tok) = fresh_tok {
                        cache.has_relay_token = Some(CachedProbe {
                            value: tok,
                            fetched_at: now,
                        });
                    }
                    if let Some(ref addrs) = fresh_addrs {
                        cache.lan_addrs = Some(CachedProbe {
                            value: addrs.clone(),
                            fetched_at: now,
                        });
                    }
                    if let Some(ref signer) = fresh_signer {
                        cache.signer_identity = Some(CachedProbe {
                            value: signer.clone(),
                            fetched_at: now,
                        });
                    }
                }

                let tok = fresh_tok.or(cached_tok).unwrap_or(false);
                let addrs = fresh_addrs.or(cached_addrs).unwrap_or_default();
                let perms = match full_perms {
                    Some(p) => p,
                    None => {
                        let signer = fresh_signer.or(cached_signer).flatten();
                        LocalStreamPermissions {
                            supported: cfg!(target_os = "macos"),
                            stable_signer: signer.is_some(),
                            signer_name: signer.map(|(_, name)| name),
                            ..Default::default()
                        }
                    }
                };
                (tok, addrs, perms)
            }
        };

        PeerRuntimeStatus {
            formatted_device_id: format_device_id(&id.device_id),
            device_id: id.device_id,
            device_name: id.device_name,
            pubkey_b64,
            fingerprint,
            host_enabled: id.host_enabled,
            allow_approval: id.allow_approval,
            has_access_password: id.access_password_hash.is_some(),
            relay_addr: id.relay_addr,
            account_username: id.account_username,
            has_relay_token,
            relay_connected: relay.connected,
            relay_error: relay.error,
            lan_listen_port,
            lan_addrs,
            active_incoming,
            trusted_peers: id.trusted_peers,
            permissions,
        }
    }

    pub async fn discover_peers(&self) -> Result<Vec<DiscoveredPeer>> {
        let id = self.identity.read().await.clone();
        let my_id = id.device_id.clone();
        let trusted_pubkeys: HashSet<String> = id
            .trusted_peers
            .iter()
            .map(|p| p.pubkey_b64.clone())
            .collect();

        let my_id_lan = my_id.clone();
        let lan_fut = tokio::task::spawn_blocking(move || {
            probe_lan_peers_once(&my_id_lan, Duration::from_millis(320))
        });

        let ts_fut = probe_tailscale_peers(&id, DEFAULT_PEER_TCP_PORT, Duration::from_millis(650));

        let relay_fut = async {
            let Some(relay_addr) = id.relay_addr.clone().filter(|s| !s.trim().is_empty()) else {
                return Vec::new();
            };
            let auth = resolve_relay_auth(&id).await;
            relay_list_peers(&relay_addr, &auth, &my_id)
                .await
                .unwrap_or_default()
        };

        let (probed_lan_res, ts_peers, relay_peers) = tokio::join!(lan_fut, ts_fut, relay_fut);
        let mut lan_peers = self.lan_cache.snapshot();
        if let Ok(probed) = probed_lan_res {
            for p in probed {
                self.lan_cache.upsert(p.clone());
                lan_peers.push(p);
            }
        }

        let my_acct_tag = id.account_tag();
        Ok(merge_discovered_peers(
            lan_peers,
            ts_peers,
            relay_peers,
            &trusted_pubkeys,
            my_acct_tag.as_deref(),
        ))
    }
}

impl Drop for PeerHostManager {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.runtime_generation.fetch_add(1, Ordering::SeqCst);
        self.set_lan_listen_port(None);
        if let Ok(mut tasks) = self.host_tasks.try_lock() {
            for abort in tasks.drain(..) {
                abort.abort();
            }
        }
        if let Ok(mut sessions) = self.active_sessions.try_lock() {
            for (_, h) in sessions.drain() {
                h.abort.abort();
            }
        }
        if let Ok(mut pending) = self.pending_approvals.try_lock() {
            pending.clear();
        }
        if let Ok(mut pks) = self.pending_approval_pubkeys.try_lock() {
            pks.clear();
        }
    }
}

impl Default for PeerHostManager {
    fn default() -> Self {
        Self::new()
    }
}
