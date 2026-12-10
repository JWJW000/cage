pub mod client;
pub mod sftp;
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
pub use sftp::{SftpDirListing, SftpEntry, SftpTransferProgress};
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
    pub passphrase: Option<String>,
    pub proxy_jump: Option<String>,
    pub keepalive_secs: u64,
    #[serde(default)]
    pub forward_agent: bool,
    pub cols: u32,
    pub rows: u32,
    pub startup_command: Option<String>,
    pub host_key_policy: HostKeyPolicy,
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
            passphrase: None,
            proxy_jump: None,
            keepalive_secs: 20,
            forward_agent: false,
            cols: 120,
            rows: 32,
            startup_command: None,
            host_key_policy: HostKeyPolicy::Strict,
            known_hosts_path: None,
        }
    }
}

impl ConnectRequest {
    pub fn from_host_profile(h: &HostProfile, cols: u32, rows: u32) -> Self {
        Self {
            host_id: Some(h.id.clone()),
            name: Some(h.name.clone()),
            hostname: h.hostname.clone(),
            port: h.port,
            username: h.username.clone(),
            auth_kind: h.auth_kind.clone(),
            password: crate::keychain::get_host_password(&h.id),
            identity_file: h.identity_file.clone(),
            passphrase: None,
            proxy_jump: h.proxy_jump.clone(),
            keepalive_secs: h.keepalive_secs,
            forward_agent: h.forward_agent,
            cols,
            rows,
            startup_command: h.startup_command.clone(),
            host_key_policy: HostKeyPolicy::Strict,
            known_hosts_path: None,
        }
    }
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
    sessions: RwLock<HashMap<String, Arc<ManagedSshEntry>>>,
    pub tunnels: Arc<TunnelManager>,
}

impl SshSessionRegistry {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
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
        let shell = connected
            .open_pty_shell(
                session_id.clone(),
                req.cols.max(20),
                req.rows.max(8),
                req.startup_command.clone(),
                output_tx,
                exit_tx,
            )
            .await?;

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
        self.sessions.write().await.insert(session_id, entry);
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
