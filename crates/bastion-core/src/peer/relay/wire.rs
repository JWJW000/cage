use super::{DEFAULT_GITHUB_CLIENT_ID, MAX_LINE_BYTES, WRITE_TIMEOUT};
use crate::{BastionError, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub relay_token: String,
    pub data_dir: Option<PathBuf>,
    pub github_client_id: Option<String>,
    /// Optional lowercase GitHub login allowlist (e.g. ["jwjw000"]).
    /// When non-empty, only listed GitHub users can sign in (no invite code needed).
    pub github_allowlist: Vec<String>,
    pub github_web_base: String,
    pub github_api_base: String,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            relay_token: String::new(),
            data_dir: None,
            github_client_id: Some(DEFAULT_GITHUB_CLIENT_ID.to_string()),
            github_allowlist: Vec::new(),
            github_web_base: "https://github.com".to_string(),
            github_api_base: "https://api.github.com".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub device_name: String,
    pub pubkey_b64: String,
    pub fingerprint: String,
    pub os: String,
    pub arch: String,
    pub lan_addrs: Vec<String>,
    pub via_lan: bool,
    #[serde(default)]
    pub via_tailscale: bool,
    pub via_relay: bool,
    pub has_password: bool,
    pub allow_approval: bool,
    pub is_trusted: bool,
    #[serde(default)]
    pub same_account: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_tag: Option<String>,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone)]
pub enum RelayAuth {
    SharedToken(String),
    Account {
        username: String,
        session_token: String,
    },
}

impl RelayAuth {
    pub(super) fn account_name(&self) -> Option<String> {
        match self {
            RelayAuth::SharedToken(_) => None,
            RelayAuth::Account { username, .. } => Some(username.clone()),
        }
    }

    pub(super) fn secret(&self) -> &str {
        match self {
            RelayAuth::SharedToken(tok) => tok,
            RelayAuth::Account { session_token, .. } => session_token,
        }
    }

    pub(super) fn is_account(&self) -> bool {
        matches!(self, RelayAuth::Account { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayAccountLoginResult {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub session_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_pub_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_cert_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubDeviceStartResult {
    pub flow_id: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GithubDevicePollResult {
    Pending { interval: u64 },
    Completed(RelayAccountLoginResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHostRegistration {
    pub device_id: String,
    pub device_name: String,
    pub pubkey_b64: String,
    pub os: String,
    pub arch: String,
    pub lan_addrs: Vec<String>,
    pub has_password: bool,
    pub allow_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum RelayServerMsg {
    Challenge {
        nonce: String,
        version: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_version: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_version: Option<u16>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        x25519_pub_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_pubkey_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge_sig_b64: Option<String>,
    },
    Registered {
        device_id: String,
    },
    Pong,
    Peers {
        peers: Vec<RelayHostRegistration>,
    },
    Incoming {
        session_token: String,
        from_device_id: String,
    },
    Bridged,
    AccountAuthed {
        ciphertext_b64: String,
    },
    LoggedOut,
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum RelayClientMsg {
    RegisterHost {
        proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        host: RelayHostRegistration,
    },
    Ping,
    ListPeers {
        proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        device_id: String,
    },
    Connect {
        proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        from_device_id: String,
        target_device_id: String,
    },
    Accept {
        proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        device_id: String,
        session_token: String,
    },
    AccountAuth {
        client_x25519_pub_b64: String,
        ciphertext_b64: String,
    },
    LogoutAccount {
        account: String,
        device_id: String,
        proof: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(super) enum AccountAuthPayload {
    Register {
        username: String,
        auth_secret_hex: String,
        invite_code: String,
        device_id: String,
        device_name: String,
    },
    Login {
        username: String,
        auth_secret_hex: String,
        device_id: String,
        device_name: String,
    },
    GithubStart {
        #[serde(default)]
        invite_code: String,
    },
    GithubPoll {
        flow_id: String,
        device_id: String,
        device_name: String,
        device_pubkey_b64: String,
    },
}

#[derive(Debug)]
pub(super) enum RelayOpError {
    /// Auth/validation/protocol error returned to the client as `RelayServerMsg::Error`.
    Client(String),
    /// Socket/transport error where the connection is terminated.
    Transport(BastionError),
}

impl From<String> for RelayOpError {
    fn from(msg: String) -> Self {
        Self::Client(msg)
    }
}

impl From<&str> for RelayOpError {
    fn from(msg: &str) -> Self {
        Self::Client(msg.to_string())
    }
}

impl From<BastionError> for RelayOpError {
    fn from(err: BastionError) -> Self {
        Self::Transport(err)
    }
}

/// Cancel-safe, bounded `\n`-terminated UTF-8 line reader backed by `BufReader`.
/// Safe to use directly inside `tokio::select!` because its sole `.await` point is `fill_buf()`;
/// cancelling mid-line never discards partial bytes already read from the socket.
pub(super) struct BoundedLineReader<R> {
    reader: BufReader<R>,
    buf: Vec<u8>,
    max_bytes: usize,
}

impl<R: AsyncRead + Unpin> BoundedLineReader<R> {
    pub(super) fn new(inner: R, max_bytes: usize) -> Self {
        Self {
            reader: BufReader::new(inner),
            buf: Vec::with_capacity(256),
            max_bytes,
        }
    }

    pub(super) async fn next_line(&mut self) -> Result<String> {
        loop {
            let available = self
                .reader
                .fill_buf()
                .await
                .map_err(|e| BastionError::Desktop(format!("读取中继控制帧失败: {e}")))?;
            if available.is_empty() {
                return Err(BastionError::Desktop("中继连接已关闭".into()));
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if self.buf.len() + take > self.max_bytes {
                    return Err(BastionError::Desktop("中继控制帧超过长度上限".into()));
                }
                self.buf.extend_from_slice(&available[..pos]);
                self.reader.consume(take);
                if self.buf.last() == Some(&b'\r') {
                    self.buf.pop();
                }
                let raw = std::mem::take(&mut self.buf);
                return String::from_utf8(raw)
                    .map_err(|_| BastionError::Desktop("中继控制帧非有效 UTF-8".into()));
            }
            let avail_len = available.len();
            if self.buf.len() + avail_len > self.max_bytes {
                return Err(BastionError::Desktop("中继控制帧超过长度上限".into()));
            }
            self.buf.extend_from_slice(available);
            self.reader.consume(avail_len);
        }
    }
}

/// Reads exactly one `\n`-terminated UTF-8 line without ever over-reading past `\n`,
/// so raw binary protocol bytes immediately following the newline stay intact in the socket.
/// Used strictly on non-`select!` pre-splice paths (`Challenge`, initial op, `Connect`/`Accept`).
pub(super) async fn read_line_exact(stream: &mut TcpStream) -> Result<String> {
    let mut line = Vec::with_capacity(256);
    let mut peek_buf = [0u8; 512];
    loop {
        let n = stream
            .peek(&mut peek_buf)
            .await
            .map_err(|e| BastionError::Desktop(format!("读取中继控制帧失败: {e}")))?;
        if n == 0 {
            return Err(BastionError::Desktop("中继连接已关闭".into()));
        }
        if let Some(pos) = peek_buf[..n].iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len() + take > MAX_LINE_BYTES {
                return Err(BastionError::Desktop("中继控制帧超过长度上限".into()));
            }
            let mut exact = vec![0u8; take];
            stream
                .read_exact(&mut exact)
                .await
                .map_err(|e| BastionError::Desktop(format!("读取中继控制帧失败: {e}")))?;
            line.extend_from_slice(&exact[..pos]);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return String::from_utf8(line)
                .map_err(|_| BastionError::Desktop("中继控制帧非有效 UTF-8".into()));
        }
        if line.len() + n > MAX_LINE_BYTES {
            return Err(BastionError::Desktop("中继控制帧超过长度上限".into()));
        }
        let mut chunk = vec![0u8; n];
        stream
            .read_exact(&mut chunk)
            .await
            .map_err(|e| BastionError::Desktop(format!("读取中继控制帧失败: {e}")))?;
        line.extend_from_slice(&chunk);
    }
}

pub(super) async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    stream: &mut W,
    msg: &T,
) -> Result<()> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(&bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| BastionError::Desktop("写入中继消息超时".into()))?
    .map_err(|e| BastionError::Desktop(format!("写入中继消息失败: {e}")))?;
    Ok(())
}
