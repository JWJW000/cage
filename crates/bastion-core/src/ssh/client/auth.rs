use super::handler::BastionClientHandler;
use crate::known_hosts::fingerprint_sha256;
use crate::ssh::{ConnectHooks, ConnectRequest};
use crate::ssh_config::is_private_key_encrypted_fast;
use crate::vault::expand_tilde;
use crate::{BastionError, Result};
use russh::client::{AuthResult, Handle};
#[cfg(unix)]
use russh::keys::agent::client::AgentClient;
use russh::keys::{load_public_key, load_secret_key, HashAlg, PrivateKeyWithHashAlg};
use russh::{MethodKind, MethodSet};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const AUTH_RPC_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(unix)]
const AGENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RSA_HASH_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

fn method_allowed(allowed: &Option<MethodSet>, kind: MethodKind) -> bool {
    match allowed {
        None => true,
        Some(set) if set.is_empty() => true,
        Some(set) => set.contains(&kind),
    }
}

fn record_auth_failure(res: AuthResult, allowed: &mut Option<MethodSet>) {
    if let AuthResult::Failure {
        remaining_methods, ..
    } = res
    {
        if !remaining_methods.is_empty() {
            *allowed = Some(remaining_methods);
        }
    }
}

/// Lazily fetches `server-sig-algs` ONLY when an RSA key is actually being offered.
/// Calling `best_supported_rsa_hash()` unconditionally can stall up to 1000ms per hop on
/// servers that don't emit RFC 8308 `EXT_INFO` (older OpenSSH, Dropbear, routers, bastions).
async fn resolve_rsa_hash(
    session: &Handle<BastionClientHandler>,
    cache: &mut Option<Option<HashAlg>>,
) -> Option<HashAlg> {
    if let Some(cached) = *cache {
        return cached;
    }
    let best = tokio::time::timeout(RSA_HASH_PROBE_TIMEOUT, session.best_supported_rsa_hash())
        .await
        .ok()
        .and_then(|r| r.ok())
        .flatten()
        .flatten();
    *cache = Some(best);
    best
}

async fn load_secret_key_async(
    key_path: PathBuf,
    passphrase: Option<String>,
) -> std::result::Result<russh::keys::PrivateKey, String> {
    tokio::task::spawn_blocking(move || {
        load_secret_key(&key_path, passphrase.as_deref()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn read_companion_pubkey_fp(key_path: &Path) -> Option<String> {
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    tokio::task::spawn_blocking(move || {
        if !pub_path.is_file() {
            return None;
        }
        load_public_key(&pub_path)
            .ok()
            .map(|pk| fingerprint_sha256(&pk))
    })
    .await
    .ok()
    .flatten()
}

async fn is_key_file_encrypted(key_path: PathBuf) -> bool {
    tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&key_path)
            .map(|raw| is_private_key_encrypted_fast(&raw))
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
async fn try_explicit_key_file(
    session: &mut Handle<BastionClientHandler>,
    username: &str,
    key_path: &Path,
    passphrase: Option<String>,
    direct_first: bool,
    tried_pubkeys: &mut HashSet<String>,
    explicit_pub_fps: &mut HashSet<String>,
    rsa_hash_cache: &mut Option<Option<HashAlg>>,
    allowed_methods: &mut Option<MethodSet>,
    attempts: &mut Vec<String>,
) -> bool {
    match load_secret_key_async(key_path.to_path_buf(), passphrase).await {
        Ok(key_pair) => {
            let fp = fingerprint_sha256(key_pair.public_key());
            explicit_pub_fps.insert(fp.clone());
            if !tried_pubkeys.insert(fp) {
                return false;
            }
            let hash_alg = if key_pair.algorithm().is_rsa() {
                resolve_rsa_hash(session, rsa_hash_cache).await
            } else {
                None
            };
            let key_arc = Arc::new(key_pair);
            if direct_first {
                let direct_res = tokio::time::timeout(
                    AUTH_RPC_TIMEOUT,
                    session.authenticate_publickey_direct(
                        username.to_string(),
                        PrivateKeyWithHashAlg::new(Arc::clone(&key_arc), hash_alg),
                    ),
                )
                .await;
                match direct_res {
                    Ok(Ok(AuthResult::Success)) => return true,
                    Ok(Ok(res)) => {
                        record_auth_failure(res, allowed_methods);
                        attempts.push(format!("私钥被拒绝: {}", key_path.display()));
                        return false;
                    }
                    Ok(Err(_)) => {
                        // Fallback to 2-step probe+sign for strict legacy servers
                    }
                    Err(_) => {
                        attempts.push("私钥认证超时".into());
                        return false;
                    }
                }
            }

            match tokio::time::timeout(
                AUTH_RPC_TIMEOUT,
                session.authenticate_publickey(
                    username.to_string(),
                    PrivateKeyWithHashAlg::new(key_arc, hash_alg),
                ),
            )
            .await
            {
                Ok(Ok(AuthResult::Success)) => true,
                Ok(Ok(res)) => {
                    record_auth_failure(res, allowed_methods);
                    attempts.push(format!("私钥被拒绝: {}", key_path.display()));
                    false
                }
                Ok(Err(e)) => {
                    attempts.push(format!("私钥认证异常: {e}"));
                    false
                }
                Err(_) => {
                    attempts.push("私钥认证超时".into());
                    false
                }
            }
        }
        Err(e) => {
            attempts.push(format!(
                "无法解密私钥 {}: {e}",
                key_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("key")
            ));
            false
        }
    }
}

pub(super) async fn authenticate_handle(
    session: &mut Handle<BastionClientHandler>,
    req: &ConnectRequest,
    hooks: &ConnectHooks,
) -> Result<()> {
    hooks.emit("authenticating", None);
    let auth_kind = req.auth_kind.trim().to_ascii_lowercase();
    let mut attempts: Vec<String> = Vec::new();
    let mut rsa_hash_cache: Option<Option<HashAlg>> = None;
    let mut tried_pubkeys: HashSet<String> = HashSet::new();
    let mut allowed_methods: Option<MethodSet> = None;

    // Collect all configured explicit identity files (preserving order, deduplicated).
    let mut explicit_key_paths: Vec<PathBuf> = Vec::new();
    if let Some(ref primary) = req.identity_file {
        let t = primary.trim();
        if !t.is_empty() {
            explicit_key_paths.push(expand_tilde(t));
        }
    }
    for extra in &req.identity_files {
        let t = extra.trim();
        if !t.is_empty() {
            let p = expand_tilde(t);
            if !explicit_key_paths.contains(&p) {
                explicit_key_paths.push(p);
            }
        }
    }

    // Track companion `.pub` fingerprints for explicit keys so `IdentitiesOnly yes` and
    // encrypted keys can still be signed via `ssh-agent`, and defer encrypted explicit keys
    // until after `ssh-agent` so already-tried keys never incur bcrypt KDF decryption.
    let mut explicit_pub_fps: HashSet<String> = HashSet::new();
    let mut had_encrypted_explicit_without_passphrase = false;
    let mut deferred_encrypted_explicit: Vec<(PathBuf, Option<String>)> = Vec::new();

    // 1. Unencrypted explicit private key files first (1-RTT direct auth, no redundant unsigned probe RTT)
    if matches!(auth_kind.as_str(), "auto" | "key") {
        for key_path in &explicit_key_paths {
            if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                break;
            }
            let pub_fp = read_companion_pubkey_fp(key_path).await;
            if let Some(ref fp) = pub_fp {
                explicit_pub_fps.insert(fp.clone());
                if tried_pubkeys.contains(fp) {
                    continue;
                }
            }
            if !key_path.is_file() {
                attempts.push(format!("私钥不存在: {}", key_path.display()));
                continue;
            }
            if is_key_file_encrypted(key_path.clone()).await {
                if req.passphrase.is_none() {
                    had_encrypted_explicit_without_passphrase = true;
                } else {
                    deferred_encrypted_explicit.push((key_path.clone(), pub_fp));
                }
                continue;
            }
            if try_explicit_key_file(
                session,
                &req.username,
                key_path,
                req.passphrase.clone(),
                true,
                &mut tried_pubkeys,
                &mut explicit_pub_fps,
                &mut rsa_hash_cache,
                &mut allowed_methods,
                &mut attempts,
            )
            .await
            {
                return Ok(());
            }
        }
    }

    // 2. SSH Agent (when auth_kind is "agent"/"auto", or when an explicit IdentityFile is
    //    encrypted and may be unlocked in ssh-agent; honors `IdentitiesOnly yes`).
    let allow_agent_for_encrypted_key = auth_kind == "key"
        && (had_encrypted_explicit_without_passphrase || !deferred_encrypted_explicit.is_empty())
        && !explicit_pub_fps.is_empty();
    if (matches!(auth_kind.as_str(), "auto" | "agent") || allow_agent_for_encrypted_key)
        && method_allowed(&allowed_methods, MethodKind::PublicKey)
    {
        #[cfg(unix)]
        if let Ok(Ok(mut agent)) =
            tokio::time::timeout(AGENT_CONNECT_TIMEOUT, AgentClient::connect_env()).await
        {
            if let Ok(Ok(identities)) =
                tokio::time::timeout(AGENT_CONNECT_TIMEOUT, agent.request_identities()).await
            {
                let restrict_to_explicit = (req.identities_only || allow_agent_for_encrypted_key)
                    && !explicit_pub_fps.is_empty();
                let mut tried_any_agent_key = false;
                for ident in identities {
                    if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                        break;
                    }
                    let pubkey = ident.public_key().into_owned();
                    let fp = fingerprint_sha256(&pubkey);
                    if restrict_to_explicit && !explicit_pub_fps.contains(&fp) {
                        continue;
                    }
                    if !tried_pubkeys.insert(fp) {
                        continue;
                    }
                    tried_any_agent_key = true;
                    let alg = if pubkey.algorithm().is_rsa() {
                        resolve_rsa_hash(session, &mut rsa_hash_cache).await
                    } else {
                        None
                    };
                    match tokio::time::timeout(
                        AUTH_RPC_TIMEOUT,
                        session.authenticate_publickey_with(
                            req.username.clone(),
                            pubkey,
                            alg,
                            &mut agent,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(AuthResult::Success)) => return Ok(()),
                        Ok(Ok(res)) => record_auth_failure(res, &mut allowed_methods),
                        Ok(Err(e)) => {
                            attempts.push(format!("ssh-agent: {e}"));
                            break;
                        }
                        Err(_) => {
                            attempts.push("ssh-agent 签名超时".into());
                            break;
                        }
                    }
                }
                if tried_any_agent_key {
                    attempts.push("ssh-agent 未匹配".into());
                }
            }
        }
    }

    // 2b. Deferred encrypted explicit keys (only decrypt if ssh-agent didn't already try their `.pub`)
    if !deferred_encrypted_explicit.is_empty()
        && method_allowed(&allowed_methods, MethodKind::PublicKey)
    {
        for (key_path, pub_fp) in deferred_encrypted_explicit {
            if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                break;
            }
            if let Some(ref fp) = pub_fp {
                if tried_pubkeys.contains(fp) {
                    continue;
                }
            }
            if try_explicit_key_file(
                session,
                &req.username,
                &key_path,
                req.passphrase.clone(),
                true,
                &mut tried_pubkeys,
                &mut explicit_pub_fps,
                &mut rsa_hash_cache,
                &mut allowed_methods,
                &mut attempts,
            )
            .await
            {
                return Ok(());
            }
        }
    }

    if had_encrypted_explicit_without_passphrase && attempts.is_empty() {
        attempts.push("已配置加密私钥但未提供口令，且 ssh-agent 未解锁匹配密钥".into());
    }

    // 3. Standard ~/.ssh default private key files (deduplicated against ssh-agent keys via `.pub`
    //    before decrypting, and skipping encrypted keys when no passphrase is provided)
    if matches!(auth_kind.as_str(), "auto" | "key")
        && explicit_key_paths.is_empty()
        && !req.identities_only
        && method_allowed(&allowed_methods, MethodKind::PublicKey)
    {
        let mut candidate_keys: Vec<PathBuf> = Vec::new();
        if let Some(home) = dirs::home_dir() {
            for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
                let p = home.join(".ssh").join(name);
                if p.is_file() {
                    candidate_keys.push(p);
                }
            }
        }

        for key_path in candidate_keys {
            if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                break;
            }
            if let Some(pub_fp) = read_companion_pubkey_fp(&key_path).await {
                if tried_pubkeys.contains(&pub_fp) {
                    continue;
                }
            }
            if req.passphrase.is_none() && is_key_file_encrypted(key_path.clone()).await {
                continue;
            }
            if try_explicit_key_file(
                session,
                &req.username,
                &key_path,
                req.passphrase.clone(),
                false,
                &mut tried_pubkeys,
                &mut explicit_pub_fps,
                &mut rsa_hash_cache,
                &mut allowed_methods,
                &mut attempts,
            )
            .await
            {
                return Ok(());
            }
        }
    }

    // 4. Password & keyboard-interactive fallback (with lazy Keychain resolution so key/agent
    //    connections incur 0ms Keychain latency and password connections overlap Keychain with KEX)
    let wants_password_auth = req.password.as_deref().is_some_and(|s| !s.is_empty())
        || matches!(auth_kind.as_str(), "auto" | "password");
    if wants_password_auth
        && (method_allowed(&allowed_methods, MethodKind::Password)
            || method_allowed(&allowed_methods, MethodKind::KeyboardInteractive))
    {
        let resolved_pwd: Option<String> = match req.password.as_deref().filter(|s| !s.is_empty()) {
            Some(p) => Some(p.to_string()),
            None => match hooks.resolve_password {
                Some(ref resolver) => (resolver)().await.filter(|s| !s.is_empty()),
                None => None,
            },
        };

        if let Some(pwd) = resolved_pwd {
            if method_allowed(&allowed_methods, MethodKind::Password) {
                match tokio::time::timeout(
                    AUTH_RPC_TIMEOUT,
                    session.authenticate_password(req.username.clone(), pwd.clone()),
                )
                .await
                {
                    Ok(Ok(AuthResult::Success)) => return Ok(()),
                    Ok(Ok(res)) => {
                        record_auth_failure(res, &mut allowed_methods);
                        attempts.push("密码认证被拒绝".into());
                    }
                    Ok(Err(e)) => attempts.push(format!("密码认证异常: {e}")),
                    Err(_) => attempts.push("密码认证超时".into()),
                }
            }

            if method_allowed(&allowed_methods, MethodKind::KeyboardInteractive) {
                let mut kb_res = tokio::time::timeout(
                    AUTH_RPC_TIMEOUT,
                    session.authenticate_keyboard_interactive_start(req.username.clone(), None),
                )
                .await;
                for _round in 0..4 {
                    match kb_res {
                        Ok(Ok(russh::client::KeyboardInteractiveAuthResponse::Success)) => {
                            return Ok(());
                        }
                        Ok(Ok(russh::client::KeyboardInteractiveAuthResponse::InfoRequest {
                            prompts,
                            ..
                        })) => {
                            let responses = if prompts.is_empty() {
                                Vec::new()
                            } else {
                                vec![pwd.clone(); prompts.len()]
                            };
                            kb_res = tokio::time::timeout(
                                AUTH_RPC_TIMEOUT,
                                session.authenticate_keyboard_interactive_respond(responses),
                            )
                            .await;
                        }
                        Ok(Ok(russh::client::KeyboardInteractiveAuthResponse::Failure {
                            remaining_methods,
                            ..
                        })) => {
                            if !remaining_methods.is_empty() {
                                allowed_methods = Some(remaining_methods);
                            }
                            break;
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
            }
        }
    }

    // 5. Try `none` auth only if the server hasn't already ruled it out
    if method_allowed(&allowed_methods, MethodKind::None) {
        if let Ok(Ok(res)) = tokio::time::timeout(
            AUTH_RPC_TIMEOUT,
            session.authenticate_none(req.username.clone()),
        )
        .await
        {
            if res.success() {
                return Ok(());
            }
        }
    }

    let detail = if attempts.is_empty() {
        "未提供可用的私钥、SSH Agent 或密码".to_string()
    } else {
        attempts.join("；")
    };
    Err(BastionError::AuthFailed(detail))
}
