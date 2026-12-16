use super::identity::{
    append_lp_bytes, append_lp_str, normalize_device_id, pubkey_fingerprint,
    verify_access_password, verify_ed25519_sig, PeerIdentityFile,
};
use crate::ssh::ConnectHooks;
use crate::{BastionError, Result};
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, X25519};
use ring::digest::{self, Context as Sha256Context, SHA256};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

pub const PEER_PROTOCOL_VERSION: u16 = 2;
const MIN_SUPPORTED_PEER_PROTOCOL_VERSION: u16 = 1;
const DEFAULT_PEER_CAPABILITIES: &[&str] = &["e2e_v2", "h264", "hevc", "account_cert"];
const MAX_HANDSHAKE_FRAME_BYTES: usize = 64 * 1024;
const HANDSHAKE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const CTRL_DIR_CLIENT_TO_HOST: u8 = 0xA1;
const CTRL_DIR_HOST_TO_CLIENT: u8 = 0xA2;

struct FixedKeyLen(usize);
impl KeyType for FixedKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientHello {
    version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_version: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_version: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
    device_id: String,
    device_name: String,
    ed25519_pub_b64: String,
    x25519_pub_b64: String,
    nonce_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerHello {
    version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_version: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_version: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
    device_id: String,
    device_name: String,
    ed25519_pub_b64: String,
    x25519_pub_b64: String,
    nonce_b64: String,
    sig_b64: String,
    auth_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    has_password: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allow_approval: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientAuth {
    transcript_sig_b64: String,
    password: Option<String>,
    request_trust: bool,
    width: u16,
    height: u16,
    fps: u16,
    bitrate: u32,
    #[serde(default)]
    codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_device_cert_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ServerAuthReply {
    Approved {
        width: u16,
        height: u16,
    },
    PendingApproval {
        verification_code: String,
        allow_password: bool,
    },
    NeedPassword {
        verification_code: String,
        message: String,
    },
    Rejected {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct DerivedPeerKeys {
    pub session_key: [u8; 32],
    pub ctrl_key: [u8; 32],
    pub transcript: [u8; 32],
    pub verification_code: String,
}

#[derive(Debug, Clone)]
pub struct PeerClientHandshakeOutcome {
    pub host_device_id: String,
    pub host_device_name: String,
    pub host_pubkey_b64: String,
    pub session_key: [u8; 32],
    pub width: u16,
    pub height: u16,
    pub verification_code: String,
}

#[derive(Debug, Clone)]
pub struct IncomingApprovalRequest {
    pub controller_device_id: String,
    pub controller_name: String,
    pub controller_pubkey_b64: String,
    pub verification_code: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Allow { remember: bool },
    Reject,
}

#[derive(Debug, Clone)]
pub struct ProbedPeerHello {
    pub device_id: String,
    pub device_name: String,
    pub pubkey_b64: String,
    pub fingerprint: String,
    pub has_password: bool,
    pub allow_approval: bool,
    pub account_tag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PeerServerApprovedSession {
    pub controller_device_id: String,
    pub controller_name: String,
    pub controller_pubkey_b64: String,
    pub remember_device: bool,
    pub session_key: [u8; 32],
    pub requested_width: u16,
    pub requested_height: u16,
    pub requested_fps: u16,
    pub requested_bitrate: u32,
    pub requested_codec: Option<String>,
}

fn default_peer_capabilities() -> Vec<String> {
    DEFAULT_PEER_CAPABILITIES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn negotiate_peer_version(
    version: u16,
    min_version: Option<u16>,
    max_version: Option<u16>,
) -> Option<u16> {
    let peer_min = min_version.unwrap_or(version).min(version);
    let peer_max = max_version.unwrap_or(version).max(version);
    let lo = peer_min.max(MIN_SUPPORTED_PEER_PROTOCOL_VERSION);
    let hi = peer_max.min(PEER_PROTOCOL_VERSION);
    if lo <= hi {
        Some(hi)
    } else {
        None
    }
}

fn make_ctrl_nonce(dir: u8, seq: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[0] = dir;
    bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn build_ctrl_aead(raw: &[u8; 32]) -> Result<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, raw)
        .map_err(|_| BastionError::Desktop("初始化控制信道加密失败".into()))?;
    Ok(LessSafeKey::new(unbound))
}

/// Authenticated AES-256-GCM length-prefixed JSON control channel with monotonic per-direction nonces.
struct FramedCtrlChannel {
    aead: LessSafeKey,
    tx_dir: u8,
    rx_dir: u8,
    tx_seq: u64,
    rx_seq: u64,
}

impl FramedCtrlChannel {
    fn client(ctrl_key: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            aead: build_ctrl_aead(ctrl_key)?,
            tx_dir: CTRL_DIR_CLIENT_TO_HOST,
            rx_dir: CTRL_DIR_HOST_TO_CLIENT,
            tx_seq: 0,
            rx_seq: 0,
        })
    }

    fn host(ctrl_key: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            aead: build_ctrl_aead(ctrl_key)?,
            tx_dir: CTRL_DIR_HOST_TO_CLIENT,
            rx_dir: CTRL_DIR_CLIENT_TO_HOST,
            tx_seq: 0,
            rx_seq: 0,
        })
    }

    async fn send_json<W: AsyncWrite + Unpin, T: Serialize>(
        &mut self,
        writer: &mut W,
        value: &T,
    ) -> Result<()> {
        let mut buf = serde_json::to_vec(value)?;
        let next_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| BastionError::AuthFailed("控制信道加密序号溢出".into()))?;
        let nonce = make_ctrl_nonce(self.tx_dir, self.tx_seq);
        self.tx_seq = next_seq;
        self.aead
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
            .map_err(|_| BastionError::Desktop("加密认证消息失败".into()))?;
        write_framed(writer, &buf).await
    }

    async fn recv_json<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
        &mut self,
        reader: &mut R,
    ) -> Result<T> {
        let mut buf = read_framed(reader).await?;
        let next_seq = self
            .rx_seq
            .checked_add(1)
            .ok_or_else(|| BastionError::AuthFailed("控制信道解密序号溢出".into()))?;
        let nonce = make_ctrl_nonce(self.rx_dir, self.rx_seq);
        self.rx_seq = next_seq;
        let plain = self
            .aead
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| BastionError::AuthFailed("加密认证帧校验失败".into()))?;
        serde_json::from_slice(plain).map_err(BastionError::from)
    }
}

async fn write_framed<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(BastionError::Desktop("握手数据包过大".into()));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| BastionError::Desktop("握手数据包过大".into()))?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    tokio::time::timeout(HANDSHAKE_WRITE_TIMEOUT, async {
        writer.write_all(&frame).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| BastionError::Desktop("发送握手数据超时".into()))?
    .map_err(|e| BastionError::Desktop(format!("发送握手数据失败: {e}")))?;
    Ok(())
}

async fn read_framed<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| BastionError::Desktop(format!("读取握手帧头失败: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(BastionError::Desktop(format!("握手帧长度异常: {len}")));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| BastionError::Desktop(format!("读取握手负载失败: {e}")))?;
    Ok(buf)
}

fn server_hello_sig_input_v1(
    client_hello_raw: &[u8],
    host_x25519_pub_b64: &str,
    host_nonce_b64: &str,
) -> Vec<u8> {
    let mut h = Sha256Context::new(&SHA256);
    h.update(b"bastion-peer-server-hello-v1");
    h.update(client_hello_raw);
    h.update(host_x25519_pub_b64.as_bytes());
    h.update(host_nonce_b64.as_bytes());
    h.finish().as_ref().to_vec()
}

fn server_hello_sig_input_v2(client_hello_raw: &[u8], hello: &ServerHello) -> Vec<u8> {
    let mut canonical = Vec::with_capacity(256 + client_hello_raw.len());
    append_lp_str(&mut canonical, "bastion-peer-server-hello-v2");
    append_lp_bytes(&mut canonical, client_hello_raw);
    append_lp_bytes(&mut canonical, &hello.version.to_be_bytes());
    append_lp_str(&mut canonical, &hello.device_id);
    append_lp_str(&mut canonical, &hello.device_name);
    append_lp_str(&mut canonical, &hello.ed25519_pub_b64);
    append_lp_str(&mut canonical, &hello.x25519_pub_b64);
    append_lp_str(&mut canonical, &hello.nonce_b64);
    append_lp_str(&mut canonical, &hello.auth_hint);
    let hp_bytes: [u8; 2] = match hello.has_password {
        Some(v) => [1, u8::from(v)],
        None => [0, 0],
    };
    append_lp_bytes(&mut canonical, &hp_bytes);
    let aa_bytes: [u8; 2] = match hello.allow_approval {
        Some(v) => [1, u8::from(v)],
        None => [0, 0],
    };
    append_lp_bytes(&mut canonical, &aa_bytes);
    match hello.account_tag.as_deref() {
        Some(tag) => {
            append_lp_bytes(&mut canonical, &[1]);
            append_lp_str(&mut canonical, tag);
        }
        None => {
            append_lp_bytes(&mut canonical, &[0]);
        }
    }
    digest::digest(&SHA256, &canonical).as_ref().to_vec()
}

fn verify_server_hello_signature(client_hello_raw: &[u8], hello: &ServerHello) -> Result<()> {
    let sig_input = if hello.version >= 2 {
        server_hello_sig_input_v2(client_hello_raw, hello)
    } else {
        server_hello_sig_input_v1(client_hello_raw, &hello.x25519_pub_b64, &hello.nonce_b64)
    };
    verify_ed25519_sig(&hello.ed25519_pub_b64, &sig_input, &hello.sig_b64)
}

fn derive_keys(
    my_priv: EphemeralPrivateKey,
    peer_x25519_pub_b64: &str,
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
) -> Result<DerivedPeerKeys> {
    let peer_pub = base64::engine::general_purpose::STANDARD
        .decode(peer_x25519_pub_b64.trim())
        .map_err(|_| BastionError::AuthFailed("无效的 X25519 公钥".into()))?;

    let mut t_hasher = Sha256Context::new(&SHA256);
    t_hasher.update(b"bastion-peer-v1");
    t_hasher.update(client_hello_raw);
    t_hasher.update(server_hello_raw);
    let transcript_digest = t_hasher.finish();
    let mut transcript = [0u8; 32];
    transcript.copy_from_slice(transcript_digest.as_ref());

    let code_num =
        u32::from_be_bytes([transcript[0], transcript[1], transcript[2], transcript[3]])
            % 1_000_000;
    let verification_code = format!("{:03} {:03}", code_num / 1000, code_num % 1000);

    let peer_key = agreement::UnparsedPublicKey::new(&X25519, &peer_pub);
    let (session_key, ctrl_key) = agreement::agree_ephemeral(my_priv, &peer_key, |shared| {
        let salt = Salt::new(HKDF_SHA256, &transcript);
        let prk = salt.extract(shared);
        let mut s_key = [0u8; 32];
        let mut c_key = [0u8; 32];
        prk.expand(&[b"bastion-stream-aes256gcm"], FixedKeyLen(32))
            .expect("hkdf expand session_key")
            .fill(&mut s_key)
            .expect("hkdf fill session_key");
        prk.expand(&[b"bastion-peer-ctrl-aes256gcm"], FixedKeyLen(32))
            .expect("hkdf expand ctrl_key")
            .fill(&mut c_key)
            .expect("hkdf fill ctrl_key");
        (s_key, c_key)
    })
    .map_err(|_| BastionError::AuthFailed("X25519 密钥协商失败".into()))?;

    Ok(DerivedPeerKeys {
        session_key,
        ctrl_key,
        transcript,
        verification_code,
    })
}

struct ExchangedClientHello {
    eph_priv: EphemeralPrivateKey,
    client_hello_raw: Vec<u8>,
    server_hello_raw: Vec<u8>,
    server_hello: ServerHello,
}

async fn exchange_hello<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    my_identity: &PeerIdentityFile,
    io_timeout: Duration,
) -> Result<ExchangedClientHello> {
    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| BastionError::Desktop("生成临时协商密钥失败".into()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| BastionError::Desktop("计算临时公钥失败".into()))?;
    let mut nonce_c = [0u8; 32];
    rng.fill(&mut nonce_c)
        .map_err(|_| BastionError::Desktop("生成握手随机数失败".into()))?;

    let client_hello = ClientHello {
        version: PEER_PROTOCOL_VERSION,
        min_version: Some(MIN_SUPPORTED_PEER_PROTOCOL_VERSION),
        max_version: Some(PEER_PROTOCOL_VERSION),
        capabilities: default_peer_capabilities(),
        device_id: my_identity.device_id.clone(),
        device_name: my_identity.device_name.clone(),
        ed25519_pub_b64: my_identity.pubkey_b64()?,
        x25519_pub_b64: base64::engine::general_purpose::STANDARD.encode(eph_pub.as_ref()),
        nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_c),
    };
    let client_hello_raw = serde_json::to_vec(&client_hello)?;
    tokio::time::timeout(io_timeout, write_framed(stream, &client_hello_raw))
        .await
        .map_err(|_| BastionError::Desktop("发送握手数据超时".into()))??;

    let server_hello_raw = tokio::time::timeout(io_timeout, read_framed(stream))
        .await
        .map_err(|_| BastionError::Desktop("等待远端设备响应超时".into()))??;
    let server_hello: ServerHello = serde_json::from_slice(&server_hello_raw)?;
    if !(MIN_SUPPORTED_PEER_PROTOCOL_VERSION..=PEER_PROTOCOL_VERSION)
        .contains(&server_hello.version)
    {
        return Err(BastionError::Desktop(format!(
            "远端 Bastion 协议版本不兼容 (v{})",
            server_hello.version
        )));
    }
    verify_server_hello_signature(&client_hello_raw, &server_hello)?;

    Ok(ExchangedClientHello {
        eph_priv,
        client_hello_raw,
        server_hello_raw,
        server_hello,
    })
}

/// Read-only, zero-popup peer discovery probe over TCP (e.g. Tailscale `100.x.y.z:21118`).
/// Exchanges only ClientHello -> ServerHello and verifies the host's Ed25519 signature,
/// closing immediately before ClientAuth so no approval prompt is ever triggered on the host.
pub async fn probe_peer_hello(
    addr: &str,
    my_identity: &PeerIdentityFile,
    timeout: Duration,
) -> Option<ProbedPeerHello> {
    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);

    let exchanged = exchange_hello(&mut stream, my_identity, timeout)
        .await
        .ok()?;
    let server_hello = exchanged.server_hello;
    if server_hello.device_id == my_identity.device_id {
        return None;
    }

    let has_password = server_hello.has_password.unwrap_or(matches!(
        server_hello.auth_hint.as_str(),
        "password_or_approve" | "password_only"
    ));
    let allow_approval = server_hello.allow_approval.unwrap_or(matches!(
        server_hello.auth_hint.as_str(),
        "password_or_approve" | "approve_only"
    ));
    let account_tag = if server_hello.version >= 2 {
        server_hello.account_tag
    } else {
        // Legacy v1 did not sign account_tag; ignore to prevent MITM badge spoofing
        None
    };
    let fingerprint = pubkey_fingerprint(&server_hello.ed25519_pub_b64);
    Some(ProbedPeerHello {
        device_id: server_hello.device_id,
        device_name: server_hello.device_name,
        pubkey_b64: server_hello.ed25519_pub_b64,
        fingerprint,
        has_password,
        allow_approval,
        account_tag,
    })
}

/// Controller side of the E2E encrypted peer handshake.
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    my_identity: &PeerIdentityFile,
    expected_host_pubkey: Option<&str>,
    password: Option<String>,
    request_trust: bool,
    width: u16,
    height: u16,
    fps: u16,
    bitrate: u32,
    preferred_codec: Option<&str>,
    hooks: &ConnectHooks,
) -> Result<PeerClientHandshakeOutcome> {
    client_handshake_for_target(
        stream,
        my_identity,
        None,
        expected_host_pubkey,
        password,
        request_trust,
        width,
        height,
        fps,
        bitrate,
        preferred_codec,
        hooks,
    )
    .await
}

/// Controller side of the E2E encrypted peer handshake with explicit target device ID verification.
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake_for_target<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    my_identity: &PeerIdentityFile,
    expected_host_device_id: Option<&str>,
    expected_host_pubkey: Option<&str>,
    password: Option<String>,
    request_trust: bool,
    width: u16,
    height: u16,
    fps: u16,
    bitrate: u32,
    preferred_codec: Option<&str>,
    hooks: &ConnectHooks,
) -> Result<PeerClientHandshakeOutcome> {
    let ExchangedClientHello {
        eph_priv,
        client_hello_raw,
        server_hello_raw,
        server_hello,
    } = exchange_hello(stream, my_identity, Duration::from_secs(12)).await?;

    if let Some(expected_dev) = expected_host_device_id {
        let norm_expected = normalize_device_id(expected_dev);
        if !norm_expected.is_empty()
            && normalize_device_id(&server_hello.device_id) != norm_expected
        {
            return Err(BastionError::AuthFailed(
                "远端设备 ID 与目标不一致，连接已拒绝".into(),
            ));
        }
    }
    if let Some(expected_pub) = expected_host_pubkey {
        if !expected_pub.is_empty() && server_hello.ed25519_pub_b64 != expected_pub {
            return Err(BastionError::AuthFailed(
                "远端设备公钥不匹配，连接已拒绝".into(),
            ));
        }
    }

    let derived = derive_keys(
        eph_priv,
        &server_hello.x25519_pub_b64,
        &client_hello_raw,
        &server_hello_raw,
    )?;

    let mut ctrl = FramedCtrlChannel::client(&derived.ctrl_key)?;

    let transcript_sig_b64 = my_identity.sign_b64(&derived.transcript)?;
    let auth_msg = ClientAuth {
        transcript_sig_b64,
        password: password.filter(|p| !p.trim().is_empty()),
        request_trust,
        width,
        height,
        fps,
        bitrate,
        codec: preferred_codec
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty()),
        account_username: my_identity.account_username.clone(),
        account_id: my_identity.account_id.clone(),
        account_device_cert_b64: my_identity.account_device_cert_b64.clone(),
    };
    hooks.emit("authenticating", None);
    ctrl.send_json(stream, &auth_msg).await?;

    let approval_deadline = tokio::time::Instant::now() + Duration::from_secs(70);
    let mut pending_seen = false;
    loop {
        let reply: ServerAuthReply =
            tokio::time::timeout_at(approval_deadline, ctrl.recv_json(stream))
                .await
                .map_err(|_| BastionError::AuthFailed("等待远端设备确认超时".into()))??;

        match reply {
            ServerAuthReply::PendingApproval {
                verification_code, ..
            } => {
                if pending_seen {
                    return Err(BastionError::AuthFailed(
                        "远端设备返回重复的审批等待帧".into(),
                    ));
                }
                pending_seen = true;
                hooks.emit(
                    "authenticating",
                    Some(format!("等待对方同意 · 核对码 {verification_code}")),
                );
            }
            ServerAuthReply::Approved { width, height } => {
                return Ok(PeerClientHandshakeOutcome {
                    host_device_id: server_hello.device_id,
                    host_device_name: server_hello.device_name,
                    host_pubkey_b64: server_hello.ed25519_pub_b64,
                    session_key: derived.session_key,
                    width,
                    height,
                    verification_code: derived.verification_code,
                });
            }
            ServerAuthReply::NeedPassword { message, .. } => {
                return Err(BastionError::AuthFailed(message));
            }
            ServerAuthReply::Rejected { reason } => {
                return Err(BastionError::AuthFailed(reason));
            }
        }
    }
}

/// Host side of the E2E encrypted peer handshake.
/// Returns `Ok(Some((approved_session, responder)))` when authorized,
/// or `Ok(None)` if cleanly rejected/failed auth (reply already sent to peer).
pub struct ServerHandshakeResponder {
    ctrl: FramedCtrlChannel,
}

impl ServerHandshakeResponder {
    pub async fn send_approved<W: AsyncWrite + Unpin>(
        mut self,
        writer: &mut W,
        width: u16,
        height: u16,
    ) -> Result<()> {
        self.ctrl
            .send_json(writer, &ServerAuthReply::Approved { width, height })
            .await
    }

    pub async fn send_rejected<W: AsyncWrite + Unpin>(
        mut self,
        writer: &mut W,
        reason: String,
    ) -> Result<()> {
        self.ctrl
            .send_json(writer, &ServerAuthReply::Rejected { reason })
            .await
    }
}

pub async fn server_handshake<S, F, Fut>(
    stream: &mut S,
    host_identity: &PeerIdentityFile,
    request_approval: F,
) -> Result<Option<(PeerServerApprovedSession, ServerHandshakeResponder)>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(IncomingApprovalRequest) -> Fut,
    Fut: Future<Output = ApprovalDecision>,
{
    let client_hello_raw = tokio::time::timeout(Duration::from_secs(10), read_framed(stream))
        .await
        .map_err(|_| BastionError::Desktop("读取控制端握手超时".into()))??;
    let client_hello: ClientHello = serde_json::from_slice(&client_hello_raw)?;
    let Some(negotiated_version) = negotiate_peer_version(
        client_hello.version,
        client_hello.min_version,
        client_hello.max_version,
    ) else {
        return Err(BastionError::Desktop(format!(
            "不支持的客户端协议版本 v{}",
            client_hello.version
        )));
    };

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| BastionError::Desktop("生成服务端临时密钥失败".into()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| BastionError::Desktop("计算服务端临时公钥失败".into()))?;
    let mut nonce_s = [0u8; 32];
    rng.fill(&mut nonce_s)
        .map_err(|_| BastionError::Desktop("生成服务端随机数失败".into()))?;

    let x25519_pub_b64 = base64::engine::general_purpose::STANDARD.encode(eph_pub.as_ref());
    let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce_s);

    let already_trusted = host_identity.is_trusted_pubkey(&client_hello.ed25519_pub_b64);
    let has_password = host_identity.access_password_hash.is_some();
    let auth_hint = if already_trusted {
        "trusted"
    } else if has_password && host_identity.allow_approval {
        "password_or_approve"
    } else if has_password {
        "password_only"
    } else {
        "approve_only"
    };

    let mut server_hello = ServerHello {
        version: negotiated_version,
        min_version: Some(MIN_SUPPORTED_PEER_PROTOCOL_VERSION),
        max_version: Some(PEER_PROTOCOL_VERSION),
        capabilities: default_peer_capabilities(),
        device_id: host_identity.device_id.clone(),
        device_name: host_identity.device_name.clone(),
        ed25519_pub_b64: host_identity.pubkey_b64()?,
        x25519_pub_b64,
        nonce_b64,
        sig_b64: String::new(),
        auth_hint: auth_hint.into(),
        has_password: Some(has_password),
        allow_approval: Some(host_identity.allow_approval),
        account_tag: host_identity.account_tag(),
    };
    let sig_input = if negotiated_version >= 2 {
        server_hello_sig_input_v2(&client_hello_raw, &server_hello)
    } else {
        server_hello_sig_input_v1(
            &client_hello_raw,
            &server_hello.x25519_pub_b64,
            &server_hello.nonce_b64,
        )
    };
    server_hello.sig_b64 = host_identity.sign_b64(&sig_input)?;
    let server_hello_raw = serde_json::to_vec(&server_hello)?;
    write_framed(stream, &server_hello_raw).await?;

    let derived = derive_keys(
        eph_priv,
        &client_hello.x25519_pub_b64,
        &client_hello_raw,
        &server_hello_raw,
    )?;
    let mut ctrl = FramedCtrlChannel::host(&derived.ctrl_key)?;

    let client_auth: ClientAuth = tokio::time::timeout(Duration::from_secs(12), ctrl.recv_json(stream))
        .await
        .map_err(|_| BastionError::AuthFailed("等待控制端认证消息超时".into()))??;

    // Verify controller genuinely holds its Ed25519 private key
    verify_ed25519_sig(
        &client_hello.ed25519_pub_b64,
        &derived.transcript,
        &client_auth.transcript_sig_b64,
    )?;

    let peer_account_subject = client_auth
        .account_id
        .as_deref()
        .or(client_auth.account_username.as_deref());
    let same_account_verified = host_identity.is_same_account_peer(
        peer_account_subject,
        &client_hello.device_id,
        &client_hello.ed25519_pub_b64,
        client_auth.account_device_cert_b64.as_deref(),
    );

    let mut remember_device = false;
    let authorized = if already_trusted || same_account_verified {
        true
    } else if let Some(ref provided_pw) = client_auth.password {
        if let Some(ref hash) = host_identity.access_password_hash {
            let pw_owned = provided_pw.clone();
            let hash_owned = hash.clone();
            let pw_ok = tokio::task::spawn_blocking(move || {
                verify_access_password(&pw_owned, &hash_owned)
            })
            .await
            .unwrap_or(false);
            if pw_ok {
                remember_device = client_auth.request_trust;
                true
            } else {
                // Brief constant-time backoff against password brute force
                tokio::time::sleep(Duration::from_millis(800)).await;
                let _ = ctrl
                    .send_json(
                        stream,
                        &ServerAuthReply::NeedPassword {
                            verification_code: derived.verification_code.clone(),
                            message: "访问密码错误，请重试".into(),
                        },
                    )
                    .await;
                return Ok(None);
            }
        } else {
            let _ = ctrl
                .send_json(
                    stream,
                    &ServerAuthReply::Rejected {
                        reason: "被控设备未设置访问密码，请在对方设备上同意连接请求".into(),
                    },
                )
                .await;
            return Ok(None);
        }
    } else if host_identity.allow_approval {
        ctrl.send_json(
            stream,
            &ServerAuthReply::PendingApproval {
                verification_code: derived.verification_code.clone(),
                allow_password: has_password,
            },
        )
        .await?;

        let mut eof_probe = [0u8; 1];
        let decision = tokio::select! {
            d = request_approval(IncomingApprovalRequest {
                controller_device_id: client_hello.device_id.clone(),
                controller_name: client_hello.device_name.clone(),
                controller_pubkey_b64: client_hello.ed25519_pub_b64.clone(),
                verification_code: derived.verification_code.clone(),
            }) => d,
            _ = stream.read(&mut eof_probe) => {
                // Controller closed socket or violated protocol while waiting for approval
                return Ok(None);
            }
        };

        match decision {
            ApprovalDecision::Allow { remember } => {
                remember_device = remember;
                true
            }
            ApprovalDecision::Reject => {
                let _ = ctrl
                    .send_json(
                        stream,
                        &ServerAuthReply::Rejected {
                            reason: "对方拒绝了远程控制请求".into(),
                        },
                    )
                    .await;
                return Ok(None);
            }
        }
    } else {
        let _ = ctrl
            .send_json(
                stream,
                &ServerAuthReply::NeedPassword {
                    verification_code: derived.verification_code.clone(),
                    message: "请输入被控设备的访问密码".into(),
                },
            )
            .await;
        return Ok(None);
    };

    if !authorized {
        return Ok(None);
    }

    let approved = PeerServerApprovedSession {
        controller_device_id: client_hello.device_id,
        controller_name: client_hello.device_name,
        controller_pubkey_b64: client_hello.ed25519_pub_b64,
        remember_device,
        session_key: derived.session_key,
        requested_width: client_auth.width.clamp(640, 3840),
        requested_height: client_auth.height.clamp(480, 2160),
        requested_fps: client_auth.fps.clamp(15, 60),
        requested_bitrate: client_auth.bitrate.clamp(500_000, 30_000_000),
        requested_codec: client_auth.codec,
    };

    Ok(Some((approved, ServerHandshakeResponder { ctrl })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::identity::{hash_access_password, load_or_create_identity_at};

    fn make_temp_identity(name: &str) -> (PeerIdentityFile, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("bastion-proto-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut id = load_or_create_identity_at(&dir.join("id.json")).unwrap();
        id.device_name = name.into();
        (id, dir)
    }

    #[tokio::test]
    async fn e2e_handshake_supports_password_approval_and_trusted_key() {
        let (controller, d1) = make_temp_identity("Controller Mac");
        let (mut host, d2) = make_temp_identity("Mac mini");
        host.access_password_hash = Some(hash_access_password("pass-2026").unwrap());

        // 1. Unattended password auth succeeds & derives identical AES-256-GCM session_key
        let (mut c_stream, mut s_stream) = tokio::io::duplex(16 * 1024);
        let host_clone = host.clone();
        let s_task = tokio::spawn(async move {
            let (sess, resp) = server_handshake(&mut s_stream, &host_clone, |_| async {
                ApprovalDecision::Reject
            })
            .await
            .unwrap()
            .expect("password auth must succeed");
            resp.send_approved(&mut s_stream, 1920, 1080).await.unwrap();
            sess
        });
        let c_out = client_handshake(
            &mut c_stream,
            &controller,
            None,
            Some("pass-2026".into()),
            true,
            1920,
            1080,
            60,
            12_000_000,
            Some("hevc"),
            &ConnectHooks::default(),
        )
        .await
        .unwrap();
        let s_out = s_task.await.unwrap();
        assert_eq!(c_out.session_key, s_out.session_key);
        assert!(s_out.remember_device);
        assert_eq!(s_out.requested_codec.as_deref(), Some("hevc"));
        assert_eq!(c_out.width, 1920);
        assert_eq!(c_out.height, 1080);

        // 2. Interactive approval with matching 6-digit SAS code
        let (mut c2, mut s2) = tokio::io::duplex(16 * 1024);
        let host_clone2 = host.clone();
        let (code_tx, code_rx) = tokio::sync::oneshot::channel();
        let s_task2 = tokio::spawn(async move {
            let (sess, resp) = server_handshake(&mut s2, &host_clone2, |req| async move {
                let _ = code_tx.send(req.verification_code);
                ApprovalDecision::Allow { remember: true }
            })
            .await
            .unwrap()
            .expect("approval must succeed");
            resp.send_approved(&mut s2, 1600, 900).await.unwrap();
            sess
        });
        let c_out2 = client_handshake(
            &mut c2,
            &controller,
            None,
            None,
            false,
            1600,
            900,
            60,
            10_000_000,
            None,
            &ConnectHooks::default(),
        )
        .await
        .unwrap();
        let s_out2 = s_task2.await.unwrap();
        assert_eq!(c_out2.verification_code, code_rx.await.unwrap());
        assert_eq!(c_out2.session_key, s_out2.session_key);
        assert!(s_out2.remember_device);

        // 3. Trusted peer connects with zero password and zero approval prompt
        host.trust_peer(
            controller.pubkey_b64().unwrap(),
            controller.device_id.clone(),
            controller.device_name.clone(),
        );
        let (mut c3, mut s3) = tokio::io::duplex(16 * 1024);
        let host_clone3 = host.clone();
        let s_task3 = tokio::spawn(async move {
            let (sess, resp) = server_handshake(&mut s3, &host_clone3, |_| async {
                panic!("trusted peer must not trigger approval");
            })
            .await
            .unwrap()
            .expect("trusted peer must auto-approve");
            resp.send_approved(&mut s3, 1920, 1080).await.unwrap();
            sess
        });
        let c_out3 = client_handshake(
            &mut c3,
            &controller,
            Some(&host.pubkey_b64().unwrap()),
            None,
            false,
            1920,
            1080,
            60,
            12_000_000,
            Some("h264"),
            &ConnectHooks::default(),
        )
        .await
        .unwrap();
        let s_out3 = s_task3.await.unwrap();
        assert_eq!(c_out3.session_key, s_out3.session_key);

        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[tokio::test]
    async fn same_account_zero_knowledge_cert_auto_approves_and_logout_revokes() {
        use crate::peer::identity::derive_account_credentials;

        let (mut controller, d1) = make_temp_identity("MacBook");
        let (mut host, d2) = make_temp_identity("Mac mini");
        host.allow_approval = false;
        host.access_password_hash = Some(hash_access_password("unrelated-device-pw").unwrap());

        let c_creds = derive_account_credentials(
            "JW@Example.com",
            "account-pass-2026",
            &controller.device_id,
            &controller.pubkey_b64().unwrap(),
        )
        .unwrap();
        let h_creds = derive_account_credentials(
            "jw@example.com",
            "account-pass-2026",
            &host.device_id,
            &host.pubkey_b64().unwrap(),
        )
        .unwrap();
        assert_eq!(c_creds.trust_pub_b64, h_creds.trust_pub_b64);
        assert_ne!(c_creds.device_cert_b64, h_creds.device_cert_b64);

        controller.account_username = Some(c_creds.username.clone());
        controller.account_trust_pub_b64 = Some(c_creds.trust_pub_b64.clone());
        controller.account_device_cert_b64 = Some(c_creds.device_cert_b64.clone());

        host.account_username = Some(h_creds.username.clone());
        host.account_trust_pub_b64 = Some(h_creds.trust_pub_b64.clone());
        host.account_device_cert_b64 = Some(h_creds.device_cert_b64.clone());
        assert_eq!(controller.account_tag(), host.account_tag());

        // 1. Same account connects with zero password and zero approval prompt
        let (mut c_stream, mut s_stream) = tokio::io::duplex(16 * 1024);
        let host_clone = host.clone();
        let s_task = tokio::spawn(async move {
            let (sess, resp) = server_handshake(&mut s_stream, &host_clone, |_| async {
                panic!("same-account device must not trigger approval");
            })
            .await
            .unwrap()
            .expect("same-account E2E cert must auto-approve");
            resp.send_approved(&mut s_stream, 2560, 1440).await.unwrap();
            sess
        });
        let c_out = client_handshake(
            &mut c_stream,
            &controller,
            None,
            None,
            false,
            2560,
            1440,
            60,
            10_000_000,
            Some("hevc"),
            &ConnectHooks::default(),
        )
        .await
        .unwrap();
        let s_out = s_task.await.unwrap();
        assert_eq!(c_out.session_key, s_out.session_key);
        assert!(!s_out.remember_device);

        // 2. Forged cert from a different password must NOT bypass auth
        let wrong_creds = derive_account_credentials(
            "jw@example.com",
            "wrong-password-999",
            &controller.device_id,
            &controller.pubkey_b64().unwrap(),
        )
        .unwrap();
        let mut attacker = controller.clone();
        attacker.account_device_cert_b64 = Some(wrong_creds.device_cert_b64);
        let (mut c_bad, mut s_bad) = tokio::io::duplex(16 * 1024);
        let host_clone2 = host.clone();
        let s_task2 = tokio::spawn(async move {
            server_handshake(&mut s_bad, &host_clone2, |_| async {
                ApprovalDecision::Reject
            })
            .await
            .unwrap()
        });
        let bad_res = client_handshake(
            &mut c_bad,
            &attacker,
            None,
            None,
            false,
            1920,
            1080,
            60,
            8_000_000,
            None,
            &ConnectHooks::default(),
        )
        .await;
        assert!(bad_res.is_err());
        assert!(s_task2.await.unwrap().is_none());

        // 3. Logging out on host immediately revokes same-account access
        host.clear_account();
        let (mut c_rev, mut s_rev) = tokio::io::duplex(16 * 1024);
        let host_clone3 = host.clone();
        let s_task3 = tokio::spawn(async move {
            server_handshake(&mut s_rev, &host_clone3, |_| async {
                ApprovalDecision::Reject
            })
            .await
            .unwrap()
        });
        let rev_res = client_handshake(
            &mut c_rev,
            &controller,
            None,
            None,
            false,
            1920,
            1080,
            60,
            8_000_000,
            None,
            &ConnectHooks::default(),
        )
        .await;
        assert!(rev_res.is_err());
        assert!(s_task3.await.unwrap().is_none());

        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[tokio::test]
    async fn verifies_target_device_id_and_cancels_approval_on_client_eof() {
        let (controller, d1) = make_temp_identity("Controller");
        let (mut host, d2) = make_temp_identity("Host");
        host.access_password_hash = Some(hash_access_password("secret-pw").unwrap());

        // 1. Mismatched target device_id must be rejected BEFORE sending ClientAuth/password
        let (mut c_stream, mut s_stream) = tokio::io::duplex(16 * 1024);
        let host_clone = host.clone();
        let s_task = tokio::spawn(async move {
            server_handshake(&mut s_stream, &host_clone, |_| async {
                ApprovalDecision::Reject
            })
            .await
        });
        let wrong_target = if host.device_id == "111222333" {
            "999888777"
        } else {
            "111222333"
        };
        let err = client_handshake_for_target(
            &mut c_stream,
            &controller,
            Some(wrong_target),
            None,
            Some("secret-pw".into()),
            false,
            1920,
            1080,
            60,
            8_000_000,
            None,
            &ConnectHooks::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, BastionError::AuthFailed(_)));
        drop(c_stream);
        let _ = s_task.await;

        // 2. Controller disconnect during PendingApproval immediately cancels server_handshake
        let (mut c2, mut s2) = tokio::io::duplex(16 * 1024);
        let host_clone2 = host.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let s_task2 = tokio::spawn(async move {
            server_handshake(&mut s2, &host_clone2, |_req| async move {
                let _ = started_tx.send(());
                tokio::time::sleep(Duration::from_secs(60)).await;
                ApprovalDecision::Reject
            })
            .await
        });
        let c_task2 = tokio::spawn(async move {
            let _ = client_handshake_for_target(
                &mut c2,
                &controller,
                Some(&host.device_id),
                None,
                None,
                false,
                1920,
                1080,
                60,
                8_000_000,
                None,
                &ConnectHooks::default(),
            )
            .await;
        });
        started_rx.await.unwrap();
        c_task2.abort();
        let srv_res = tokio::time::timeout(Duration::from_secs(2), s_task2)
            .await
            .expect("server_handshake must cancel promptly on controller EOF")
            .unwrap()
            .unwrap();
        assert!(srv_res.is_none());

        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[test]
    fn server_hello_v2_signature_covers_all_metadata_fields() {
        let (host, dir) = make_temp_identity("Mac Studio");
        let client_raw = br#"{"version":2}"#;
        let mut hello = ServerHello {
            version: PEER_PROTOCOL_VERSION,
            min_version: Some(MIN_SUPPORTED_PEER_PROTOCOL_VERSION),
            max_version: Some(PEER_PROTOCOL_VERSION),
            capabilities: default_peer_capabilities(),
            device_id: host.device_id.clone(),
            device_name: host.device_name.clone(),
            ed25519_pub_b64: host.pubkey_b64().unwrap(),
            x25519_pub_b64: "xpub".into(),
            nonce_b64: "nonce".into(),
            sig_b64: String::new(),
            auth_hint: "trusted".into(),
            has_password: Some(true),
            allow_approval: Some(true),
            account_tag: Some("aabbccdd11223344".into()),
        };
        let sig_in = server_hello_sig_input_v2(client_raw, &hello);
        hello.sig_b64 = host.sign_b64(&sig_in).unwrap();
        verify_server_hello_signature(client_raw, &hello).unwrap();

        for mut tampered in [
            {
                let mut h = hello.clone();
                h.device_id = "000000000".into();
                h
            },
            {
                let mut h = hello.clone();
                h.device_name = "Spoofed".into();
                h
            },
            {
                let mut h = hello.clone();
                h.allow_approval = Some(false);
                h
            },
            {
                let mut h = hello.clone();
                h.account_tag = Some("deadbeefdeadbeef".into());
                h
            },
        ] {
            tampered.version = 2;
            assert!(verify_server_hello_signature(client_raw, &tampered).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn negotiates_version_ranges_and_deserializes_legacy_hellos_without_capabilities() {
        assert_eq!(negotiate_peer_version(1, None, None), Some(1));
        assert_eq!(negotiate_peer_version(2, None, None), Some(2));
        assert_eq!(negotiate_peer_version(2, Some(1), Some(2)), Some(2));
        // Future v3 client supporting v2..=v3 negotiates down to v2 cleanly
        assert_eq!(negotiate_peer_version(3, Some(2), Some(3)), Some(2));
        // Future v3-only client is rejected cleanly
        assert_eq!(negotiate_peer_version(3, Some(3), Some(3)), None);
        assert_eq!(negotiate_peer_version(0, None, None), None);

        // Legacy JSON missing min_version/max_version/capabilities deserializes with defaults
        let legacy_client: ClientHello = serde_json::from_str(
            r#"{
                "version": 2,
                "device_id": "111222333",
                "device_name": "Legacy",
                "ed25519_pub_b64": "pub",
                "x25519_pub_b64": "xpub",
                "nonce_b64": "nonce"
            }"#,
        )
        .unwrap();
        assert_eq!(legacy_client.min_version, None);
        assert_eq!(legacy_client.max_version, None);
        assert!(legacy_client.capabilities.is_empty());
    }

    #[tokio::test]
    async fn framed_ctrl_channel_round_trips_and_enforces_direction_and_sequence() {
        let key = [0x42u8; 32];
        let mut client_ch = FramedCtrlChannel::client(&key).unwrap();
        let mut host_ch = FramedCtrlChannel::host(&key).unwrap();
        let (mut c_stream, mut h_stream) = tokio::io::duplex(4096);

        let reply = ServerAuthReply::Approved {
            width: 1920,
            height: 1080,
        };
        host_ch.send_json(&mut h_stream, &reply).await.unwrap();
        let got: ServerAuthReply = client_ch.recv_json(&mut c_stream).await.unwrap();
        assert!(matches!(
            got,
            ServerAuthReply::Approved {
                width: 1920,
                height: 1080
            }
        ));

        // Same-direction misrouting must fail AEAD verification
        let mut wrong_dir_rx = FramedCtrlChannel::host(&key).unwrap();
        host_ch.send_json(&mut h_stream, &reply).await.unwrap();
        let err = wrong_dir_rx
            .recv_json::<_, ServerAuthReply>(&mut c_stream)
            .await
            .unwrap_err();
        assert!(matches!(err, BastionError::AuthFailed(_)));
    }
}
