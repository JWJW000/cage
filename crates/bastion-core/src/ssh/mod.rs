pub mod client;
pub mod sftp;
pub mod sftp_batch;
pub mod sftp_wire;
pub mod telemetry;
pub mod tunnel;

use crate::vault::HostProfile;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};

pub use client::{ConnectedSshSession, SshShellSender};
pub use sftp::{
    SftpBatchDirection, SftpBatchItem, SftpBatchResult, SftpDirListing, SftpEntry,
    SftpTransferProgress,
};
pub use sftp_wire::SftpWireSession;
pub use telemetry::ServerTelemetry;
pub use tunnel::{ActiveTunnelInfo, TunnelManager};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyPolicy {
    #[default]
    Strict,
    TrustAndSave,
    AcceptOnce,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectRequest {
    pub host_id: Option<String>,
    pub name: Option<String>,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    /// "auto" | "agent" | "key" | "password"
    pub auth_kind: String,
    pub password: Option<String>,
    pub identity_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_files: Vec<String>,
    #[serde(default)]
    pub identities_only: bool,
    pub passphrase: Option<String>,
    pub proxy_jump: Option<String>,
    pub keepalive_secs: u64,
    #[serde(default)]
    pub forward_agent: bool,
    pub cols: u32,
    pub rows: u32,
    pub startup_command: Option<String>,
    pub host_key_policy: HostKeyPolicy,
    /// Optional SHA-256 fingerprint pin (e.g. `SHA256:...`) binding interactive `TrustAndSave` /
    /// `AcceptOnce` to a specific server key so a TOCTOU MITM swap cannot be silently trusted.
    #[serde(default)]
    pub expected_host_key_fingerprint: Option<String>,
    /// Optional hostname binding for `expected_host_key_fingerprint` (used to approve a specific
    /// `ProxyJump` hop without blindly trusting the target host or unrelated hops).
    #[serde(default)]
    pub expected_host_key_host: Option<String>,
    /// Optional port binding for `expected_host_key_host`.
    #[serde(default)]
    pub expected_host_key_port: Option<u16>,
    /// Optional override for known_hosts path (used by tests & isolated environments)
    pub known_hosts_path: Option<PathBuf>,
}

impl Default for ConnectRequest {
    fn default() -> Self {
        Self {
            host_id: None,
            name: None,
            hostname: String::new(),
            port: 22,
            username: std::env::var("USER").unwrap_or_else(|_| "root".into()),
            auth_kind: "auto".into(),
            password: None,
            identity_file: None,
            identity_files: Vec::new(),
            identities_only: false,
            passphrase: None,
            proxy_jump: None,
            keepalive_secs: 20,
            forward_agent: false,
            cols: 120,
            rows: 32,
            startup_command: None,
            host_key_policy: HostKeyPolicy::Strict,
            expected_host_key_fingerprint: None,
            expected_host_key_host: None,
            expected_host_key_port: None,
            known_hosts_path: None,
        }
    }
}

impl ConnectRequest {
    pub fn from_host_profile(h: &HostProfile, cols: u32, rows: u32) -> Self {
        let account_key = crate::keychain::host_account_key(h);
        Self {
            host_id: Some(h.id.clone()),
            name: Some(h.name.clone()),
            hostname: h.hostname.clone(),
            port: h.port,
            username: h.username.clone(),
            auth_kind: h.auth_kind.clone(),
            password: crate::keychain::get_host_password(&account_key),
            identity_file: h.identity_file.clone(),
            identity_files: h.identity_files.clone(),
            identities_only: h.identities_only,
            passphrase: None,
            proxy_jump: h.proxy_jump.clone(),
            keepalive_secs: h.keepalive_secs,
            forward_agent: h.forward_agent,
            cols,
            rows,
            startup_command: h.startup_command.clone(),
            host_key_policy: HostKeyPolicy::Strict,
            expected_host_key_fingerprint: None,
            expected_host_key_host: None,
            expected_host_key_port: None,
            known_hosts_path: None,
        }
    }
}

/// IPv6-safe `[host]:port` / `host:port` / bare IPv6 parser.
/// - `[::1]:2222` -> `("::1", 2222)`
/// - `[::1]` -> `("::1", default_port)`
/// - `2001:db8::1` -> `("2001:db8::1", default_port)` (multiple colons without brackets)
/// - `example.com:2222` -> `("example.com", 2222)`
/// - `example.com` -> `("example.com", default_port)`
pub fn parse_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((host, rest)) = after_open.split_once(']') {
            let clean_host = host.trim().to_string();
            if let Some(port_str) = rest.trim().strip_prefix(':') {
                if let Ok(p) = port_str.trim().parse::<u16>() {
                    if p > 0 {
                        return (clean_host, p);
                    }
                }
            }
            return (clean_host, default_port);
        }
    }
    // Unbracketed bare IPv6 literal has 2+ colons and must not be split on the last colon.
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        if let Some((h, p)) = trimmed.split_once(':') {
            if let Ok(port_num) = p.trim().parse::<u16>() {
                if port_num > 0 {
                    return (h.trim().to_string(), port_num);
                }
            }
        }
    }
    (trimmed.to_string(), default_port)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub host_id: Option<String>,
    pub label: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub connected_at: DateTime<Utc>,
    /// "ssh" | "local" | "rdp" | "vnc"
    pub kind: String,
    #[serde(default)]
    pub desktop_width: Option<u16>,
    #[serde(default)]
    pub desktop_height: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalOutputChunk {
    pub session_id: String,
    /// Base64-encoded raw terminal bytes (lossless UTF-8 / ANSI / binary)
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalExitEvent {
    pub session_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectPhaseEvent {
    pub phase: String,
    pub detail: Option<String>,
}

pub type ConnectPhaseCallback = Arc<dyn Fn(ConnectPhaseEvent) + Send + Sync>;
pub type LazyPasswordResolver = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone, Default)]
pub struct ConnectHooks {
    pub on_phase: Option<ConnectPhaseCallback>,
    pub resolve_password: Option<LazyPasswordResolver>,
}

impl ConnectHooks {
    pub fn emit(&self, phase: &str, detail: Option<String>) {
        if let Some(ref cb) = self.on_phase {
            cb(ConnectPhaseEvent {
                phase: phase.to_string(),
                detail,
            });
        }
    }

    pub fn for_jump(&self) -> Self {
        Self {
            on_phase: self.on_phase.clone(),
            resolve_password: None,
        }
    }
}

pub struct ManagedSshEntry {
    pub summary: SessionSummary,
    pub session: Arc<ConnectedSshSession>,
    pub shell: SshShellSender,
}

/// Thread-safe registry of live SSH sessions and their multiplexed SFTP / tunnel handles.
#[derive(Default)]
pub struct SshSessionRegistry {
    sessions: Arc<RwLock<HashMap<String, Arc<ManagedSshEntry>>>>,
    pub tunnels: Arc<TunnelManager>,
}

impl SshSessionRegistry {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            tunnels: Arc::new(TunnelManager::new()),
        }
    }

    pub async fn connect_with_shell(
        &self,
        req: ConnectRequest,
        output_tx: mpsc::UnboundedSender<TerminalOutputChunk>,
        exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    ) -> crate::Result<SessionSummary> {
        self.connect_with_shell_with_hooks(req, output_tx, exit_tx, ConnectHooks::default())
            .await
    }

    pub async fn connect_with_shell_with_hooks(
        &self,
        req: ConnectRequest,
        output_tx: mpsc::UnboundedSender<TerminalOutputChunk>,
        exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
        hooks: ConnectHooks,
    ) -> crate::Result<SessionSummary> {
        let session_id = format!("ssh-{}", uuid::Uuid::new_v4().simple());
        let connected = Arc::new(ConnectedSshSession::connect_with_hooks(&req, hooks.clone()).await?);
        hooks.emit("opening_shell", None);

        let (inner_exit_tx, mut inner_exit_rx) = mpsc::unbounded_channel::<TerminalExitEvent>();
        let shell = match connected
            .open_pty_shell(
                session_id.clone(),
                req.cols.max(20),
                req.rows.max(8),
                req.startup_command.clone(),
                output_tx,
                inner_exit_tx,
            )
            .await
        {
            Ok(s) => s,
            Err(err) => {
                let _ = connected.disconnect().await;
                return Err(err);
            }
        };

        let label = req
            .name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{}@{}", req.username, req.hostname));

        let summary = SessionSummary {
            session_id: session_id.clone(),
            host_id: req.host_id.clone(),
            label,
            hostname: req.hostname.clone(),
            port: req.port,
            username: req.username.clone(),
            connected_at: Utc::now(),
            kind: "ssh".into(),
            desktop_width: None,
            desktop_height: None,
        };

        if let Some(hid) = req.host_id.clone() {
            tokio::task::spawn_blocking(move || crate::vault::touch_host_connected(&hid));
        }

        let entry = Arc::new(ManagedSshEntry {
            summary: summary.clone(),
            session: connected,
            shell,
        });
        let (inserted_tx, inserted_rx) = tokio::sync::oneshot::channel::<()>();
        self.sessions.write().await.insert(session_id.clone(), entry);
        let _ = inserted_tx.send(());

        // Auto-remove exited sessions and tear down their tunnels + SSH transport so
        // remote shell exits or network drops never leak ghost sessions or open tunnels.
        let sessions_weak = Arc::downgrade(&self.sessions);
        let tunnels_ref = Arc::clone(&self.tunnels);
        let sid_cleanup = session_id.clone();
        tokio::spawn(async move {
            if let Some(evt) = inner_exit_rx.recv().await {
                let _ = inserted_rx.await;
                tunnels_ref.stop_for_session(&sid_cleanup).await;
                if let Some(map_arc) = sessions_weak.upgrade() {
                    if let Some(removed) = map_arc.write().await.remove(&sid_cleanup) {
                        let sess = Arc::clone(&removed.session);
                        tokio::spawn(async move {
                            let _ = sess.disconnect().await;
                        });
                    }
                }
                let _ = exit_tx.send(evt);
            }
        });

        Ok(summary)
    }

    pub async fn get(&self, session_id: &str) -> crate::Result<Arc<ManagedSshEntry>> {
        self.sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| crate::BastionError::NotFound(format!("SSH 会话不存在: {session_id}")))
    }

    pub async fn list(&self) -> Vec<SessionSummary> {
        self.sessions
            .read()
            .await
            .values()
            .map(|e| e.summary.clone())
            .collect()
    }

    pub async fn write(&self, session_id: &str, bytes: &[u8]) -> crate::Result<()> {
        let entry = self.get(session_id).await?;
        entry.shell.write(bytes).await
    }

    pub async fn resize(&self, session_id: &str, cols: u32, rows: u32) -> crate::Result<()> {
        let entry = self.get(session_id).await?;
        entry.shell.resize(cols, rows).await
    }

    pub async fn disconnect(&self, session_id: &str) -> crate::Result<()> {
        self.tunnels.stop_for_session(session_id).await;
        if let Some(entry) = self.sessions.write().await.remove(session_id) {
            entry.shell.close();
            // Tear down the remote SSH transport in the background so closing or reconnecting
            // a stalled/dead session returns in <1ms instead of waiting for disconnect ACK timeout.
            let session = Arc::clone(&entry.session);
            tokio::spawn(async move {
                let _ = session.disconnect().await;
            });
        }
        Ok(())
    }

    pub async fn disconnect_all(&self) {
        let entries: Vec<(String, Arc<ManagedSshEntry>)> =
            self.sessions.write().await.drain().collect();
        let mut handles = Vec::with_capacity(entries.len());
        for (id, entry) in entries {
            self.tunnels.stop_for_session(&id).await;
            entry.shell.close();
            handles.push(tokio::spawn(async move {
                let _ = entry.session.disconnect().await;
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }
}
