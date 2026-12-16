use super::{PeerGithubPollResponse, PeerHostManager, PeerRuntimeStatus};
use crate::keychain;
use crate::peer::identity::{
    derive_account_credentials, normalize_relay_addr, verify_account_device_cert,
    DerivedAccountCredentials, PeerIdentityFile, ACCOUNT_SESSION_KEYCHAIN_ACCOUNT,
    RELAY_TOKEN_KEYCHAIN_ACCOUNT,
};
use crate::peer::relay::{
    relay_github_device_poll_verified, relay_github_device_start, relay_login_account,
    relay_logout_account, relay_register_account, GithubDevicePollResult, GithubDeviceStartResult,
    RelayAuth,
};
use crate::{BastionError, Result};
use std::sync::Arc;
use std::time::Duration;

struct AccountLoginCommit {
    relay_addr: String,
    pinned_relay_pubkey: Option<String>,
    username: String,
    account_id: Option<String>,
    trust_pub_b64: Option<String>,
    device_cert_b64: Option<String>,
    session_token: String,
}

impl PeerHostManager {
    async fn prepare_password_account_creds(
        &self,
        relay_addr: &str,
        username: String,
        password: String,
    ) -> Result<(String, String, String, DerivedAccountCredentials)> {
        let Some(norm_addr) = normalize_relay_addr(relay_addr) else {
            return Err(BastionError::InvalidInput("请输入有效的中继服务器地址".into()));
        };
        let (device_id, device_name, pubkey_b64) = {
            let id = self.identity.read().await;
            (id.device_id.clone(), id.device_name.clone(), id.pubkey_b64()?)
        };
        let dev_id_bg = device_id.clone();
        let pub_bg = pubkey_b64.clone();
        let creds = tokio::task::spawn_blocking(move || {
            derive_account_credentials(&username, &password, &dev_id_bg, &pub_bg)
        })
        .await
        .map_err(|_| BastionError::Desktop("派生账号密钥任务失败".into()))??;
        Ok((norm_addr, device_id, device_name, creds))
    }

    async fn commit_account_login(
        self: &Arc<Self>,
        commit: AccountLoginCommit,
    ) -> Result<PeerRuntimeStatus> {
        let sess_tok = commit.session_token;
        tokio::task::spawn_blocking(move || {
            keychain::save_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT, &sess_tok)
        })
        .await
        .map_err(|_| BastionError::Desktop("保存账号会话失败".into()))??;

        // Preserve user's explicit host_enabled setting; never silently auto-enable remote control
        let snapshot = {
            let mut id = self.identity.write().await;
            if let Some(relay_pub) = commit.pinned_relay_pubkey {
                id.pinned_relays
                    .entry(commit.relay_addr.clone())
                    .or_insert(relay_pub);
            }
            id.relay_addr = Some(commit.relay_addr);
            id.account_username = Some(commit.username);
            id.account_id = commit.account_id;
            id.account_trust_pub_b64 = commit.trust_pub_b64;
            id.account_device_cert_b64 = commit.device_cert_b64;
            self.bump_identity_generation();
            id.clone()
        };
        self.persist_identity_snapshot(snapshot).await?;

        self.sync_host_runtime().await;
        Ok(self.status(false).await)
    }

    pub async fn register_account(
        self: &Arc<Self>,
        relay_addr: String,
        username: String,
        password: String,
        invite_code: String,
    ) -> Result<PeerRuntimeStatus> {
        let (norm_addr, device_id, device_name, creds) = self
            .prepare_password_account_creds(&relay_addr, username, password)
            .await?;

        let authed = relay_register_account(
            &norm_addr,
            &creds.username,
            &creds.auth_secret_hex,
            invite_code.trim(),
            &device_id,
            &device_name,
        )
        .await?;

        self.commit_account_login(AccountLoginCommit {
            relay_addr: norm_addr,
            pinned_relay_pubkey: None,
            username: authed.username,
            account_id: None,
            trust_pub_b64: Some(creds.trust_pub_b64),
            device_cert_b64: Some(creds.device_cert_b64),
            session_token: authed.session_token,
        })
        .await
    }

    pub async fn login_account(
        self: &Arc<Self>,
        relay_addr: String,
        username: String,
        password: String,
    ) -> Result<PeerRuntimeStatus> {
        let (norm_addr, device_id, device_name, creds) = self
            .prepare_password_account_creds(&relay_addr, username, password)
            .await?;

        let authed = relay_login_account(
            &norm_addr,
            &creds.username,
            &creds.auth_secret_hex,
            &device_id,
            &device_name,
        )
        .await?;

        self.commit_account_login(AccountLoginCommit {
            relay_addr: norm_addr,
            pinned_relay_pubkey: None,
            username: authed.username,
            account_id: None,
            trust_pub_b64: Some(creds.trust_pub_b64),
            device_cert_b64: Some(creds.device_cert_b64),
            session_token: authed.session_token,
        })
        .await
    }

    pub async fn logout_account(self: &Arc<Self>) -> Result<PeerRuntimeStatus> {
        let (relay_addr, acct_ref, dev_id) = {
            let id = self.identity.read().await;
            (
                id.relay_addr.clone(),
                id.account_id
                    .clone()
                    .or_else(|| id.account_username.clone()),
                id.device_id.clone(),
            )
        };
        if let (Some(addr), Some(user)) = (relay_addr, acct_ref) {
            let sess_tok = tokio::task::spawn_blocking(|| {
                keychain::get_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT).unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            if !sess_tok.is_empty() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    relay_logout_account(&addr, &user, &sess_tok, &dev_id),
                )
                .await;
            }
        }
        let _ = tokio::task::spawn_blocking(|| {
            let _ = keychain::delete_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT);
        })
        .await;

        let snapshot = {
            let mut id = self.identity.write().await;
            id.clear_account();
            self.bump_identity_generation();
            id.clone()
        };
        self.persist_identity_snapshot(snapshot).await?;
        self.sync_host_runtime().await;
        Ok(self.status(false).await)
    }

    pub async fn github_device_start(
        &self,
        relay_addr: String,
        invite_code: String,
    ) -> Result<GithubDeviceStartResult> {
        let Some(norm_addr) = normalize_relay_addr(&relay_addr) else {
            return Err(BastionError::InvalidInput("请输入有效的中继服务器地址".into()));
        };
        relay_github_device_start(&norm_addr, invite_code.trim()).await
    }

    pub async fn github_device_poll(
        self: &Arc<Self>,
        relay_addr: String,
        flow_id: String,
    ) -> Result<PeerGithubPollResponse> {
        let Some(norm_addr) = normalize_relay_addr(&relay_addr) else {
            return Err(BastionError::InvalidInput("请输入有效的中继服务器地址".into()));
        };
        let (device_id, device_name, pubkey_b64) = {
            let id = self.identity.read().await;
            (id.device_id.clone(), id.device_name.clone(), id.pubkey_b64()?)
        };

        let (polled, verified_relay_pubkey) = relay_github_device_poll_verified(
            &norm_addr,
            &flow_id,
            &device_id,
            &device_name,
            &pubkey_b64,
            None,
        )
        .await?;

        match polled {
            GithubDevicePollResult::Pending { interval } => {
                Ok(PeerGithubPollResponse::Pending { interval })
            }
            GithubDevicePollResult::Completed(authed) => {
                // Strictly verify returned trust_pub & device_cert before persisting any credential
                let (Some(trust_pub), Some(device_cert)) = (
                    authed.trust_pub_b64.as_deref(),
                    authed.device_cert_b64.as_deref(),
                ) else {
                    return Err(BastionError::AuthFailed(
                        "中继未返回有效的设备信任证明，登录已中止".into(),
                    ));
                };
                let cert_subject = authed
                    .account_id
                    .as_deref()
                    .unwrap_or(authed.username.as_str());
                if trust_pub.trim() != verified_relay_pubkey
                    || !verify_account_device_cert(
                        trust_pub,
                        cert_subject,
                        &device_id,
                        &pubkey_b64,
                        device_cert,
                    )
                {
                    return Err(BastionError::AuthFailed(
                        "中继返回的设备信任证明校验失败，已拒绝保存".into(),
                    ));
                }

                let status = self
                    .commit_account_login(AccountLoginCommit {
                        relay_addr: norm_addr,
                        pinned_relay_pubkey: Some(verified_relay_pubkey),
                        username: authed.username,
                        account_id: authed.account_id,
                        trust_pub_b64: authed.trust_pub_b64,
                        device_cert_b64: authed.device_cert_b64,
                        session_token: authed.session_token,
                    })
                    .await?;
                Ok(PeerGithubPollResponse::Completed {
                    status: Box::new(status),
                })
            }
        }
    }
}

/// Resolves the active relay credential for this device: prefers a logged-in account's
/// revocable Keychain session token (using immutable `account_id` when available),
/// falling back cleanly to the legacy shared relay token.
pub(crate) async fn resolve_relay_auth(identity: &PeerIdentityFile) -> RelayAuth {
    if let Some(username) = identity
        .account_id
        .clone()
        .or_else(|| identity.account_username.clone())
        .filter(|s| !s.trim().is_empty())
    {
        let session_token = tokio::task::spawn_blocking(|| {
            keychain::get_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT).unwrap_or_default()
        })
        .await
        .unwrap_or_default();
        if !session_token.is_empty() {
            return RelayAuth::Account {
                username,
                session_token,
            };
        }
    }
    let token = tokio::task::spawn_blocking(|| {
        keychain::get_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT).unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    RelayAuth::SharedToken(token)
}
