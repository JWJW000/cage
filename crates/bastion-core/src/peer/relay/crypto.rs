use crate::peer::identity::{append_lp_bytes, append_lp_str, hex_decode, hex_encode};
use crate::{BastionError, Result};
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, X25519};
use ring::digest::{self, SHA256};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::hmac::{self, HMAC_SHA256};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};

struct RelayKeyLen(usize);
impl KeyType for RelayKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(super) fn relay_challenge_sig_input(version: u16, nonce: &str, x25519_pub_b64: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    append_lp_str(&mut out, "bastion-relay-challenge-v2");
    append_lp_bytes(&mut out, &version.to_be_bytes());
    append_lp_str(&mut out, nonce);
    append_lp_str(&mut out, x25519_pub_b64);
    out
}

pub(super) fn account_auth_transcript(
    client_x25519_pub_b64: &str,
    server_x25519_pub_b64: &str,
    nonce: &str,
    relay_pubkey_b64: &str,
) -> [u8; 32] {
    let mut canonical = Vec::with_capacity(256);
    append_lp_str(&mut canonical, "bastion-relay-acct-v2");
    append_lp_str(&mut canonical, nonce);
    append_lp_str(&mut canonical, client_x25519_pub_b64);
    append_lp_str(&mut canonical, server_x25519_pub_b64);
    append_lp_str(&mut canonical, relay_pubkey_b64);
    let digest = digest::digest(&SHA256, &canonical);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

pub(super) fn derive_account_auth_keys(
    my_priv: EphemeralPrivateKey,
    peer_pub_b64: &str,
    client_x25519_pub_b64: &str,
    server_x25519_pub_b64: &str,
    nonce: &str,
    relay_pubkey_b64: &str,
) -> Result<(LessSafeKey, LessSafeKey, [u8; 32])> {
    let peer_bytes = base64::engine::general_purpose::STANDARD
        .decode(peer_pub_b64.trim())
        .map_err(|_| BastionError::AuthFailed("无效的加密握手公钥".into()))?;
    let transcript = account_auth_transcript(
        client_x25519_pub_b64,
        server_x25519_pub_b64,
        nonce,
        relay_pubkey_b64,
    );
    let peer_key = agreement::UnparsedPublicKey::new(&X25519, &peer_bytes);
    let (c2s_raw, s2c_raw) = agreement::agree_ephemeral(my_priv, &peer_key, |shared| {
        let salt = Salt::new(HKDF_SHA256, &transcript);
        let prk = salt.extract(shared);
        let mut c2s = [0u8; 32];
        let mut s2c = [0u8; 32];
        prk.expand(&[b"bastion-relay-acct-c2s-v2", &transcript], RelayKeyLen(32))
            .expect("hkdf expand c2s")
            .fill(&mut c2s)
            .expect("hkdf fill c2s");
        prk.expand(&[b"bastion-relay-acct-s2c-v2", &transcript], RelayKeyLen(32))
            .expect("hkdf expand s2c")
            .fill(&mut s2c)
            .expect("hkdf fill s2c");
        (c2s, s2c)
    })
    .map_err(|_| BastionError::AuthFailed("账号信道密钥协商失败".into()))?;

    let c2s = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &c2s_raw)
            .map_err(|_| BastionError::Desktop("初始化账号加密密钥失败".into()))?,
    );
    let s2c = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &s2c_raw)
            .map_err(|_| BastionError::Desktop("初始化账号解密密钥失败".into()))?,
    );
    Ok((c2s, s2c, transcript))
}

fn make_account_auth_nonce(dir: u8) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[0] = dir;
    Nonce::assume_unique_for_key(bytes)
}

pub(super) fn seal_relay_json<T: Serialize>(
    key: &LessSafeKey,
    aad: &[u8],
    dir: u8,
    value: &T,
) -> Result<String> {
    let mut buf = serde_json::to_vec(value)?;
    let nonce = make_account_auth_nonce(dir);
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| BastionError::Desktop("加密账号认证载荷失败".into()))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(buf))
}

pub(super) fn open_relay_json<T: for<'de> Deserialize<'de>>(
    key: &LessSafeKey,
    aad: &[u8],
    dir: u8,
    b64: &str,
) -> Result<T> {
    let mut buf = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| BastionError::AuthFailed("账号认证密文格式错误".into()))?;
    let nonce = make_account_auth_nonce(dir);
    let plain = key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| BastionError::AuthFailed("账号认证密文校验失败".into()))?;
    serde_json::from_slice(plain).map_err(BastionError::from)
}

pub(super) fn compute_auth_proof(token: &str, nonce: &str, role: &str, device_id: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    let key = hmac::Key::new(HMAC_SHA256, token.as_bytes());
    let msg = format!("{nonce}|{role}|{device_id}");
    let tag = hmac::sign(&key, msg.as_bytes());
    hex_encode(tag.as_ref())
}

pub(super) fn constant_time_str_eq(a: &str, b: &str, domain: &str) -> bool {
    let key = hmac::Key::new(HMAC_SHA256, domain.as_bytes());
    let expected = hmac::sign(&key, b.as_bytes());
    hmac::verify(&key, a.as_bytes(), expected.as_ref()).is_ok()
}

pub(super) fn verify_auth_proof(
    token: &str,
    nonce: &str,
    role: &str,
    device_id: &str,
    proof_hex: &str,
) -> bool {
    if token.is_empty() {
        return true;
    }
    let Some(provided) = hex_decode(proof_hex) else {
        return false;
    };
    let key = hmac::Key::new(HMAC_SHA256, token.as_bytes());
    let msg = format!("{nonce}|{role}|{device_id}");
    hmac::verify(&key, msg.as_bytes(), &provided).is_ok()
}

pub(super) fn random_hex(len: usize) -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; len];
    rng.fill(&mut buf)
        .map_err(|_| BastionError::Desktop("生成随机挑战值失败".into()))?;
    Ok(hex_encode(&buf))
}
