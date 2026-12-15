use super::identity::{
    pubkey_fingerprint, verify_access_password, verify_ed25519_sig, PeerIdentityFile,
};
use crate::ssh::ConnectHooks;
use crate::{BastionError, Result};
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, X25519};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

pub const PEER_PROTOCOL_VERSION: u16 = 1;
const MAX_HANDSHAKE_FRAME_BYTES: usize = 64 * 1024;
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
    device_id: String,
    device_name: String,
    ed25519_pub_b64: String,
    x25519_pub_b64: String,
    nonce_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerHello {
    version: u16,
    device_id: String,
    device_name: String,
    ed25519_pub_b64: String,
    x25519_pub_b64: String,
    nonce_b64: String,
    sig_b64: String,
    auth_hint: String,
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

async fn write_framed<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| BastionError::Desktop("握手数据包过大".into()))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| BastionError::Desktop(format!("发送握手数据失败: {e}")))?;
    writer
        .write_all(payload)
        .await
        .map_err(|e| BastionError::Desktop(format!("发送握手负载失败: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| BastionError::Desktop(format!("刷新握手缓冲失败: {e}")))?;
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

async fn write_ctrl_json<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    key: &LessSafeKey,
    dir: u8,
    seq: &mut u64,
    value: &T,
) -> Result<()> {
    let mut buf = serde_json::to_vec(value)?;
    let nonce = make_ctrl_nonce(dir, *seq);
    *seq = seq.wrapping_add(1);
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
        .map_err(|_| BastionError::Desktop("加密认证消息失败".into()))?;
    write_framed(writer, &buf).await
}

async fn read_ctrl_json<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
    key: &LessSafeKey,
    dir: u8,
    seq: &mut u64,
) -> Result<T> {
    let mut buf = read_framed(reader).await?;
    let nonce = make_ctrl_nonce(dir, *seq);
    *seq = seq.wrapping_add(1);
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| BastionError::AuthFailed("加密认证帧校验失败".into()))?;
    serde_json::from_slice(plain).map_err(BastionError::from)
}

fn server_hello_sig_input(
    client_hello_raw: &[u8],
    host_x25519_pub_b64: &str,
    host_nonce_b64: &str,
) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"bastion-peer-server-hello-v1");
    h.update(client_hello_raw);
    h.update(host_x25519_pub_b64.as_bytes());
    h.update(host_nonce_b64.as_bytes());
    h.finalize().to_vec()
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

    let mut t_hasher = Sha256::new();
    t_hasher.update(b"bastion-peer-v1");
    t_hasher.update(client_hello_raw);
    t_hasher.update(server_hello_raw);
    let transcript_vec = t_hasher.finalize();
    let mut transcript = [0u8; 32];
    transcript.copy_from_slice(&transcript_vec);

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

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng).ok()?;
    let eph_pub = eph_priv.compute_public_key().ok()?;
    let mut nonce_c = [0u8; 32];
    rng.fill(&mut nonce_c).ok()?;

    let client_hello = ClientHello {
        version: PEER_PROTOCOL_VERSION,
        device_id: my_identity.device_id.clone(),
        device_name: my_identity.device_name.clone(),
        ed25519_pub_b64: my_identity.pubkey_b64().ok()?,
        x25519_pub_b64: base64::engine::general_purpose::STANDARD.encode(eph_pub.as_ref()),
        nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_c),
    };
    let client_hello_raw = serde_json::to_vec(&client_hello).ok()?;
    tokio::time::timeout(timeout, write_framed(&mut stream, &client_hello_raw))
        .await
        .ok()?
        .ok()?;
    let server_hello_raw = tokio::time::timeout(timeout, read_framed(&mut stream))
        .await
        .ok()?
        .ok()?;
    let server_hello: ServerHello = serde_json::from_slice(&server_hello_raw).ok()?;
    if server_hello.version != PEER_PROTOCOL_VERSION
        || server_hello.device_id == my_identity.device_id
    {
        return None;
    }
    let sig_input = server_hello_sig_input(
        &client_hello_raw,
        &server_hello.x25519_pub_b64,
        &server_hello.nonce_b64,
    );
    verify_ed25519_sig(&server_hello.ed25519_pub_b64, &sig_input, &server_hello.sig_b64).ok()?;

    let has_password = matches!(
        server_hello.auth_hint.as_str(),
        "password_or_approve" | "password_only"
    );
    let allow_approval = matches!(
        server_hello.auth_hint.as_str(),
        "password_or_approve" | "approve_only"
    );
    let fingerprint = pubkey_fingerprint(&server_hello.ed25519_pub_b64);
    Some(ProbedPeerHello {
        device_id: server_hello.device_id,
        device_name: server_hello.device_name,
        pubkey_b64: server_hello.ed25519_pub_b64,
        fingerprint,
        has_password,
        allow_approval,
        account_tag: server_hello.account_tag,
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
        device_id: my_identity.device_id.clone(),
        device_name: my_identity.device_name.clone(),
        ed25519_pub_b64: my_identity.pubkey_b64()?,
        x25519_pub_b64: base64::engine::general_purpose::STANDARD.encode(eph_pub.as_ref()),
        nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_c),
    };
    let client_hello_raw = serde_json::to_vec(&client_hello)?;
    write_framed(stream, &client_hello_raw).await?;

    let server_hello_raw = tokio::time::timeout(Duration::from_secs(12), read_framed(stream))
        .await
        .map_err(|_| BastionError::Desktop("等待远端设备响应超时".into()))??;
    let server_hello: ServerHello = serde_json::from_slice(&server_hello_raw)?;
    if server_hello.version != PEER_PROTOCOL_VERSION {
        return Err(BastionError::Desktop(format!(
            "远端 Bastion 协议版本不兼容 (v{})",
            server_hello.version
        )));
    }
    if let Some(expected_pub) = expected_host_pubkey {
        if !expected_pub.is_empty() && server_hello.ed25519_pub_b64 != expected_pub {
            return Err(BastionError::AuthFailed(
                "远端设备公钥不匹配，连接已拒绝".into(),
            ));
        }
    }

    let sig_input = server_hello_sig_input(
        &client_hello_raw,
        &server_hello.x25519_pub_b64,
        &server_hello.nonce_b64,
    );
    verify_ed25519_sig(&server_hello.ed25519_pub_b64, &sig_input, &server_hello.sig_b64)?;

    let derived = derive_keys(
        eph_priv,
        &server_hello.x25519_pub_b64,
        &client_hello_raw,
        &server_hello_raw,
    )?;

    let ctrl_aead = build_ctrl_aead(&derived.ctrl_key)?;
    let mut tx_seq = 0u64;
    let mut rx_seq = 0u64;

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
        account_device_cert_b64: my_identity.account_device_cert_b64.clone(),
    };
    hooks.emit("authenticating", None);
    write_ctrl_json(
        stream,
        &ctrl_aead,
        CTRL_DIR_CLIENT_TO_HOST,
        &mut tx_seq,
        &auth_msg,
    )
    .await?;

    loop {
        let reply: ServerAuthReply = tokio::time::timeout(
            Duration::from_secs(70),
            read_ctrl_json(stream, &ctrl_aead, CTRL_DIR_HOST_TO_CLIENT, &mut rx_seq),
        )
        .await
        .map_err(|_| BastionError::AuthFailed("等待远端设备确认超时".into()))??;

        match reply {
            ServerAuthReply::PendingApproval {
                verification_code, ..
            } => {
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
/// Returns `Ok(Some((approved_session, ctrl_key, tx_seq)))` when authorized,
/// or `Ok(None)` if cleanly rejected/failed auth (reply already sent to peer).
pub struct ServerHandshakeResponder {
    ctrl_aead: LessSafeKey,
    tx_seq: u64,
}

impl ServerHandshakeResponder {
    pub async fn send_approved<W: AsyncWrite + Unpin>(
        mut self,
        writer: &mut W,
        width: u16,
        height: u16,
    ) -> Result<()> {
        write_ctrl_json(
            writer,
            &self.ctrl_aead,
            CTRL_DIR_HOST_TO_CLIENT,
            &mut self.tx_seq,
            &ServerAuthReply::Approved { width, height },
        )
        .await
    }

    pub async fn send_rejected<W: AsyncWrite + Unpin>(
        mut self,
        writer: &mut W,
        reason: String,
    ) -> Result<()> {
        write_ctrl_json(
            writer,
            &self.ctrl_aead,
            CTRL_DIR_HOST_TO_CLIENT,
            &mut self.tx_seq,
            &ServerAuthReply::Rejected { reason },
        )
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
    if client_hello.version != PEER_PROTOCOL_VERSION {
        return Err(BastionError::Desktop(format!(
            "不支持的客户端协议版本 v{}",
            client_hello.version
        )));
    }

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
    let sig_input = server_hello_sig_input(&client_hello_raw, &x25519_pub_b64, &nonce_b64);
    let sig_b64 = host_identity.sign_b64(&sig_input)?;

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

    let server_hello = ServerHello {
        version: PEER_PROTOCOL_VERSION,
        device_id: host_identity.device_id.clone(),
        device_name: host_identity.device_name.clone(),
        ed25519_pub_b64: host_identity.pubkey_b64()?,
        x25519_pub_b64,
        nonce_b64,
        sig_b64,
        auth_hint: auth_hint.into(),
        account_tag: host_identity.account_tag(),
    };
    let server_hello_raw = serde_json::to_vec(&server_hello)?;
    write_framed(stream, &server_hello_raw).await?;

    let derived = derive_keys(
        eph_priv,
        &client_hello.x25519_pub_b64,
        &client_hello_raw,
        &server_hello_raw,
    )?;
    let ctrl_aead = build_ctrl_aead(&derived.ctrl_key)?;
    let mut tx_seq = 0u64;
    let mut rx_seq = 0u64;

    let client_auth: ClientAuth = tokio::time::timeout(
        Duration::from_secs(12),
        read_ctrl_json(stream, &ctrl_aead, CTRL_DIR_CLIENT_TO_HOST, &mut rx_seq),
    )
    .await
    .map_err(|_| BastionError::AuthFailed("等待控制端认证消息超时".into()))??;

    // Verify controller genuinely holds its Ed25519 private key
    verify_ed25519_sig(
        &client_hello.ed25519_pub_b64,
        &derived.transcript,
        &client_auth.transcript_sig_b64,
    )?;

    let same_account_verified = host_identity.is_same_account_peer(
        client_auth.account_username.as_deref(),
        &client_hello.device_id,
        &client_hello.ed25519_pub_b64,
        client_auth.account_device_cert_b64.as_deref(),
    );

    let mut remember_device = false;
    let authorized = if already_trusted || same_account_verified {
        true
    } else if let Some(ref provided_pw) = client_auth.password {
        if let Some(ref hash) = host_identity.access_password_hash {
            if verify_access_password(provided_pw, hash) {
                remember_device = client_auth.request_trust;
                true
            } else {
                // Brief constant-time backoff against password brute force
                tokio::time::sleep(Duration::from_millis(800)).await;
                let _ = write_ctrl_json(
                    stream,
                    &ctrl_aead,
                    CTRL_DIR_HOST_TO_CLIENT,
                    &mut tx_seq,
                    &ServerAuthReply::NeedPassword {
                        verification_code: derived.verification_code.clone(),
                        message: "访问密码错误，请重试".into(),
                    },
                )
                .await;
                return Ok(None);
            }
        } else {
            let _ = write_ctrl_json(
                stream,
                &ctrl_aead,
                CTRL_DIR_HOST_TO_CLIENT,
                &mut tx_seq,
                &ServerAuthReply::Rejected {
                    reason: "被控设备未设置访问密码，请在对方设备上同意连接请求".into(),
                },
            )
            .await;
            return Ok(None);
        }
    } else if host_identity.allow_approval {
        write_ctrl_json(
            stream,
            &ctrl_aead,
            CTRL_DIR_HOST_TO_CLIENT,
            &mut tx_seq,
            &ServerAuthReply::PendingApproval {
                verification_code: derived.verification_code.clone(),
                allow_password: has_password,
            },
        )
        .await?;

        let decision = request_approval(IncomingApprovalRequest {
            controller_device_id: client_hello.device_id.clone(),
            controller_name: client_hello.device_name.clone(),
            controller_pubkey_b64: client_hello.ed25519_pub_b64.clone(),
            verification_code: derived.verification_code.clone(),
        })
        .await;

        match decision {
            ApprovalDecision::Allow { remember } => {
                remember_device = remember;
                true
            }
            ApprovalDecision::Reject => {
                let _ = write_ctrl_json(
                    stream,
                    &ctrl_aead,
                    CTRL_DIR_HOST_TO_CLIENT,
                    &mut tx_seq,
                    &ServerAuthReply::Rejected {
                        reason: "对方拒绝了远程控制请求".into(),
                    },
                )
                .await;
                return Ok(None);
            }
        }
    } else {
        let _ = write_ctrl_json(
            stream,
            &ctrl_aead,
            CTRL_DIR_HOST_TO_CLIENT,
            &mut tx_seq,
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

    Ok(Some((approved, ServerHandshakeResponder { ctrl_aead, tx_seq })))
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
}
