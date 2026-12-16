#[cfg(feature = "desktop")]
pub mod desktop;
pub mod keychain;
pub mod known_hosts;
pub mod local_pty;
pub mod peer;
pub mod ssh;
pub mod ssh_config;
pub mod test_server;
pub mod vault;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BastionError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("SSH error: {0}")]
    Ssh(String),

    #[error("SFTP error: {0}")]
    Sftp(String),

    #[error("远程桌面错误: {0}")]
    Desktop(String),

    #[error("认证失败: {0}")]
    AuthFailed(String),

    #[error("未知主机密钥 ({host}:{port} · {key_type} · {fingerprint})")]
    HostKeyUnknown {
        host: String,
        port: u16,
        key_type: String,
        fingerprint: String,
    },

    #[error("主机密钥不匹配，存在中间人风险 ({host}:{port} · 预期 {expected_fingerprint}，实际 {actual_fingerprint})")]
    HostKeyMismatch {
        host: String,
        port: u16,
        key_type: String,
        expected_fingerprint: String,
        actual_fingerprint: String,
    },

    #[error("未找到: {0}")]
    NotFound(String),

    #[error("无效参数: {0}")]
    InvalidInput(String),

    #[error("安全策略拦截: {0}")]
    SafetyBlocked(String),
}

impl BastionError {
    pub fn to_structured_json(&self) -> serde_json::Value {
        match self {
            BastionError::HostKeyUnknown {
                host,
                port,
                key_type,
                fingerprint,
            } => serde_json::json!({
                "code": "HOST_KEY_UNKNOWN",
                "message": self.to_string(),
                "host": host,
                "port": port,
                "key_type": key_type,
                "fingerprint": fingerprint,
            }),
            BastionError::HostKeyMismatch {
                host,
                port,
                key_type,
                expected_fingerprint,
                actual_fingerprint,
            } => serde_json::json!({
                "code": "HOST_KEY_MISMATCH",
                "message": self.to_string(),
                "host": host,
                "port": port,
                "key_type": key_type,
                "expected_fingerprint": expected_fingerprint,
                "actual_fingerprint": actual_fingerprint,
            }),
            BastionError::AuthFailed(msg) => serde_json::json!({
                "code": "AUTH_FAILED",
                "message": msg,
            }),
            _ => serde_json::json!({
                "code": "ERROR",
                "message": self.to_string(),
            }),
        }
    }
}

pub type Result<T> = std::result::Result<T, BastionError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceBootstrap {
    pub vault_hosts: Vec<vault::HostProfile>,
    pub ssh_config_hosts: Vec<vault::HostProfile>,
    pub tunnels: Vec<vault::TunnelSpec>,
    pub snippets: Vec<vault::CommandSnippet>,
    pub local_keys: Vec<ssh_config::LocalSshKeyInfo>,
    pub settings: vault::BastionSettings,
    pub ssh_agent_available: bool,
    pub default_user: String,
}

fn is_ssh_auth_sock_alive(path: &std::path::Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    #[cfg(unix)]
    {
        std::os::unix::net::UnixStream::connect(path).is_ok()
    }
    #[cfg(not(unix))]
    {
        path.exists()
    }
}

pub fn ssh_agent_available() -> bool {
    let Some(sock) = std::env::var_os("SSH_AUTH_SOCK") else {
        return false;
    };
    is_ssh_auth_sock_alive(&std::path::PathBuf::from(sock))
}

pub fn load_workspace_bootstrap() -> WorkspaceBootstrap {
    let mut vault_data = vault::load_vault();
    let mut ssh_config_hosts =
        ssh_config::deduplicate_ssh_config_hosts(ssh_config::parse_default_ssh_config());

    let mut keychain_keys = Vec::with_capacity(vault_data.hosts.len() + ssh_config_hosts.len());
    for h in &vault_data.hosts {
        keychain_keys.push(keychain::host_account_key(h));
    }
    for h in &ssh_config_hosts {
        keychain_keys.push(keychain::host_account_key(h));
    }
    let saved_accounts = keychain::existing_password_accounts(&keychain_keys);
    for h in &mut vault_data.hosts {
        h.has_saved_password = saved_accounts.contains(&keychain::host_account_key(h));
    }
    for h in &mut ssh_config_hosts {
        h.has_saved_password = saved_accounts.contains(&keychain::host_account_key(h));
    }

    let local_keys = ssh_config::scan_local_ssh_keys();
    let ssh_agent_available = ssh_agent_available();
    let default_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into());

    WorkspaceBootstrap {
        vault_hosts: vault_data.hosts,
        ssh_config_hosts,
        tunnels: vault_data.tunnels,
        snippets: vault_data.snippets,
        local_keys,
        settings: vault_data.settings,
        ssh_agent_available,
        default_user,
    }
}

#[cfg(all(test, unix))]
mod ssh_agent_liveness_tests {
    use super::is_ssh_auth_sock_alive;
    use std::os::unix::net::UnixListener;

    #[test]
    fn ssh_auth_sock_checks_live_unix_socket_not_stale_file() {
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let dir = std::path::PathBuf::from(format!("/tmp/bsock-{short_id}"));
        std::fs::create_dir_all(&dir).unwrap();

        // Stale regular file must NOT be treated as a live ssh-agent socket
        let stale = dir.join("s.sock");
        std::fs::write(&stale, b"not a socket").unwrap();
        assert!(!is_ssh_auth_sock_alive(&stale));

        // Real bound Unix domain listener must be detected as alive
        let live = dir.join("a.sock");
        let _listener = UnixListener::bind(&live).unwrap();
        assert!(is_ssh_auth_sock_alive(&live));

        drop(_listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
