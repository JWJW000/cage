use super::crypto::{constant_time_str_eq, random_hex};
use super::store::{PendingGithubFlow, RelayAccountUser, RelayDeviceSession, RelayRegisteredDevice, RelayState};
use super::wire::{GithubDevicePollResult, GithubDeviceStartResult, RelayAccountLoginResult, RelayOpError};
use super::MAX_PENDING_GITHUB_FLOWS;
use crate::peer::identity::{normalize_device_id, sign_account_device_cert};
use chrono::Utc;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub(super) async fn handle_github_device_start(
    state: &RelayState,
    peer_ip: IpAddr,
    nonce: &str,
    invite_code: String,
) -> std::result::Result<GithubDeviceStartResult, RelayOpError> {
    let Some(client_id) = state
        .config
        .github_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("中继服务器未启用 GitHub 登录".into());
    };

    if !state.check_github_start_rate_limit(peer_ip).await {
        return Err("GitHub 登录请求过于频繁，请稍后重试".into());
    }

    if state.config.github_allowlist.is_empty()
        && !state.config.relay_token.is_empty()
        && !constant_time_str_eq(invite_code.trim(), &state.config.relay_token, nonce)
    {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err("使用 GitHub 登录该私有中继需要填写正确的服务器邀请码".into());
    }

    {
        let mut flows = state.github_flows.lock().await;
        let now = Instant::now();
        flows.retain(|_, v| v.expires_at > now);
        if flows.len() >= MAX_PENDING_GITHUB_FLOWS {
            return Err("当前并发 GitHub 登录请求过多，请稍后重试".into());
        }
    }

    let url = format!(
        "{}/login/device/code",
        state.config.github_web_base.trim_end_matches('/')
    );
    let resp = state
        .http
        .post(&url)
        .header("Accept", "application/json")
        .form(&[("client_id", client_id), ("scope", "read:user")])
        .send()
        .await
        .map_err(|e| RelayOpError::Client(format!("请求 GitHub 授权码失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(RelayOpError::Client(format!(
            "GitHub 授权接口返回异常状态 ({})",
            resp.status()
        )));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| RelayOpError::Client(format!("解析 GitHub 授权响应失败: {e}")))?;
    if let Some(err) = body.get("error").and_then(|v| v.as_str()) {
        let desc = body
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or(err);
        return Err(RelayOpError::Client(format!("GitHub 授权初始化失败: {desc}")));
    }

    let device_code = body
        .get("device_code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let user_code = body
        .get("user_code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let verification_uri = body
        .get("verification_uri")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/login/device")
        .trim()
        .to_string();
    let expires_in = body
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(900)
        .clamp(60, 1800);
    let interval = body
        .get("interval")
        .and_then(|v| v.as_u64())
        .unwrap_or(5)
        .clamp(1, 30);

    if device_code.is_empty() || user_code.is_empty() {
        return Err("GitHub 未返回有效的设备授权码".into());
    }

    let flow_id = random_hex(16).map_err(|e| RelayOpError::Client(e.to_string()))?;
    let mut flows = state.github_flows.lock().await;
    let now = Instant::now();
    flows.retain(|_, v| v.expires_at > now);
    if flows.len() >= MAX_PENDING_GITHUB_FLOWS {
        return Err("当前并发 GitHub 登录请求过多，请稍后重试".into());
    }
    flows.insert(
        flow_id.clone(),
        PendingGithubFlow {
            device_code,
            invite_code: invite_code.trim().to_string(),
            interval_secs: interval,
            expires_at: now + Duration::from_secs(expires_in),
        },
    );

    Ok(GithubDeviceStartResult {
        flow_id,
        user_code,
        verification_uri,
        expires_in,
        interval,
    })
}

pub(super) async fn handle_github_device_poll(
    state: &RelayState,
    nonce: &str,
    flow_id: String,
    device_id: String,
    device_name: String,
    device_pubkey_b64: String,
) -> std::result::Result<GithubDevicePollResult, RelayOpError> {
    let norm_dev = normalize_device_id(&device_id);
    if norm_dev.len() != 9 {
        return Err("无效的 9 位设备 ID".into());
    }
    let clean_dev_pub = device_pubkey_b64.trim().to_string();
    if clean_dev_pub.is_empty() || clean_dev_pub.len() > 256 {
        return Err("缺少有效的设备公钥信息".into());
    }

    let Some(client_id) = state
        .config
        .github_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("中继服务器未启用 GitHub 登录".into());
    };

    let (device_code, invite_code, interval_secs) = {
        let mut flows = state.github_flows.lock().await;
        let Some(flow) = flows.get(&flow_id) else {
            return Err("GitHub 登录会话不存在或已过期，请重试".into());
        };
        if flow.expires_at <= Instant::now() {
            flows.remove(&flow_id);
            return Err("GitHub 授权码已过期，请重新获取".into());
        }
        (
            flow.device_code.clone(),
            flow.invite_code.clone(),
            flow.interval_secs,
        )
    };

    let token_url = format!(
        "{}/login/oauth/access_token",
        state.config.github_web_base.trim_end_matches('/')
    );
    let resp = state
        .http
        .post(&token_url)
        .header("Accept", "application/json")
        .form(&[
            ("client_id", client_id),
            ("device_code", device_code.as_str()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ])
        .send()
        .await
        .map_err(|e| RelayOpError::Client(format!("查询 GitHub 授权状态失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(RelayOpError::Client(format!(
            "GitHub 令牌接口返回异常状态 ({})",
            resp.status()
        )));
    }
    let token_body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| RelayOpError::Client(format!("解析 GitHub 令牌响应失败: {e}")))?;

    if let Some(err) = token_body.get("error").and_then(|v| v.as_str()) {
        return match err {
            "authorization_pending" => Ok(GithubDevicePollResult::Pending {
                interval: interval_secs,
            }),
            "slow_down" => {
                let next_iv = token_body
                    .get("interval")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(interval_secs + 5)
                    .clamp(2, 30);
                if let Some(flow) = state.github_flows.lock().await.get_mut(&flow_id) {
                    flow.interval_secs = next_iv;
                }
                Ok(GithubDevicePollResult::Pending { interval: next_iv })
            }
            "expired_token" => {
                state.github_flows.lock().await.remove(&flow_id);
                Err("GitHub 授权码已过期，请重新获取".into())
            }
            "access_denied" => {
                state.github_flows.lock().await.remove(&flow_id);
                Err("已取消 GitHub 授权".into())
            }
            other => {
                state.github_flows.lock().await.remove(&flow_id);
                Err(RelayOpError::Client(format!("GitHub 授权失败: {other}")))
            }
        };
    }

    let Some(access_token) = token_body
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(GithubDevicePollResult::Pending {
            interval: interval_secs,
        });
    };

    // Consume pending flow immediately once token is obtained
    state.github_flows.lock().await.remove(&flow_id);

    // Verify GitHub identity directly from GitHub API and discard the OAuth access token right after
    let user_url = format!("{}/user", state.config.github_api_base.trim_end_matches('/'));
    let user_resp = state
        .http
        .get(&user_url)
        .header("Accept", "application/vnd.github+json")
        .header("Authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .map_err(|e| RelayOpError::Client(format!("获取 GitHub 用户信息失败: {e}")))?;
    if !user_resp.status().is_success() {
        return Err(RelayOpError::Client(format!(
            "验证 GitHub 身份失败 ({})",
            user_resp.status()
        )));
    }
    let user_json: serde_json::Value = user_resp
        .json()
        .await
        .map_err(|e| RelayOpError::Client(format!("解析 GitHub 用户信息失败: {e}")))?;
    let Some(gh_id) = user_json.get("id").and_then(|v| v.as_u64()) else {
        return Err("无法读取 GitHub 用户 ID".into());
    };
    let Some(gh_login_raw) = user_json
        .get("login")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("无法读取 GitHub 用户名".into());
    };
    let gh_login_lower = gh_login_raw.to_ascii_lowercase();

    // Enforce server GitHub allowlist if configured
    if !state.config.github_allowlist.is_empty() {
        let allowed = state
            .config
            .github_allowlist
            .iter()
            .any(|u| u.trim().trim_start_matches('@').eq_ignore_ascii_case(&gh_login_lower));
        if !allowed {
            return Err(RelayOpError::Client(format!(
                "GitHub 账号 @{gh_login_lower} 不在此中继服务器的允许名单中"
            )));
        }
    }

    let account_key = format!("gh:{gh_id}");
    let acct_username = format!("@{gh_login_lower}");
    let now = Utc::now().timestamp_millis();
    let session_token = random_hex(32).map_err(|_| RelayOpError::Client("生成登录会话失败".into()))?;
    let device_cert_b64 =
        sign_account_device_cert(&state.relay_identity, &account_key, &norm_dev, &clean_dev_pub);
    let trust_pub_b64 = state.relay_pubkey_b64.clone();

    let allowlist_empty = state.config.github_allowlist.is_empty();
    let relay_token = state.config.relay_token.clone();
    let nonce_owned = nonce.to_string();
    let clean_dev_name = device_name.trim().to_string();

    state
        .mutate_accounts_transactional(|data| {
            let existing_key = if data.users.contains_key(&account_key) {
                Some(account_key.clone())
            } else {
                data.users
                    .iter()
                    .find(|(_, u)| u.github_id == Some(gh_id))
                    .map(|(k, _)| k.clone())
            };

            if existing_key.is_none()
                && allowlist_empty
                && !relay_token.is_empty()
                && !constant_time_str_eq(&invite_code, &relay_token, &nonce_owned)
            {
                return Err("首次使用 GitHub 登录该私有中继需要填写服务器邀请码".into());
            }

            let mut user_entry = if let Some(old_key) = existing_key {
                let mut entry = data.users.remove(&old_key).unwrap();
                entry.username = acct_username.clone();
                entry.github_id = Some(gh_id);
                entry.legacy_trust_pkcs8_b64 = None;
                entry
            } else {
                RelayAccountUser {
                    username: acct_username.clone(),
                    auth_secret_hash: String::new(),
                    github_id: Some(gh_id),
                    legacy_trust_pkcs8_b64: None,
                    created_at_ms: now,
                    sessions: HashMap::new(),
                    devices: HashMap::new(),
                }
            };

            user_entry.upsert_device(RelayRegisteredDevice {
                device_id: norm_dev.clone(),
                device_name: clean_dev_name.clone(),
                pubkey_b64: clean_dev_pub.clone(),
                updated_at_ms: now,
            });
            user_entry.upsert_session(
                norm_dev.clone(),
                RelayDeviceSession {
                    token: session_token.clone(),
                    device_name: clean_dev_name,
                    updated_at_ms: now,
                },
                now,
            );
            data.users.insert(account_key.clone(), user_entry);
            Ok(())
        })
        .await
        .map_err(RelayOpError::Client)?;

    Ok(GithubDevicePollResult::Completed(RelayAccountLoginResult {
        username: acct_username,
        account_id: Some(account_key),
        session_token,
        trust_pub_b64: Some(trust_pub_b64),
        device_cert_b64: Some(device_cert_b64),
    }))
}
