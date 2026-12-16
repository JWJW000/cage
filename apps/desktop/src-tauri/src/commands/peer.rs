use super::err_to_ipc;
use crate::AppState;
use bastion_core::peer::{
    DiscoveredPeer, GithubDeviceStartResult, LocalStreamPermissions, PeerGithubPollResponse,
    PeerHostConfigUpdate, PeerRuntimeStatus,
};
use bastion_core::BastionError;
use tauri::State;

#[tauri::command]
pub async fn get_peer_status(
    check_permissions: Option<bool>,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    Ok(state.peer.status(check_permissions.unwrap_or(false)).await)
}

#[tauri::command]
pub async fn update_peer_config(
    patch: PeerHostConfigUpdate,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    state.peer.update_config(patch).await.map_err(err_to_ipc)
}

#[tauri::command]
pub async fn discover_peers(state: State<'_, AppState>) -> Result<Vec<DiscoveredPeer>, String> {
    state.peer.discover_peers().await.map_err(err_to_ipc)
}

#[tauri::command]
pub async fn respond_peer_approval(
    request_id: String,
    allow: bool,
    remember: bool,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    Ok(state
        .peer
        .respond_approval(&request_id, allow, remember)
        .await)
}

#[tauri::command]
pub async fn revoke_trusted_peer(
    pubkey_b64: String,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    state
        .peer
        .revoke_trusted_peer(&pubkey_b64)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn disconnect_incoming_peers(state: State<'_, AppState>) -> Result<usize, String> {
    Ok(state.peer.disconnect_all_incoming().await)
}

#[tauri::command]
pub async fn request_local_stream_permissions() -> Result<LocalStreamPermissions, String> {
    tokio::task::spawn_blocking(bastion_core::peer::request_local_stream_permissions)
        .await
        .map_err(|e| err_to_ipc(BastionError::Desktop(e.to_string())))
}

#[tauri::command]
pub async fn setup_local_stream_signer() -> Result<LocalStreamPermissions, String> {
    tokio::task::spawn_blocking(bastion_core::peer::setup_local_macos_signer)
        .await
        .map_err(|e| err_to_ipc(BastionError::Desktop(e.to_string())))?
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_account_register(
    relay_addr: String,
    username: String,
    password: String,
    invite_code: String,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    state
        .peer
        .register_account(relay_addr, username, password, invite_code)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_account_login(
    relay_addr: String,
    username: String,
    password: String,
    state: State<'_, AppState>,
) -> Result<PeerRuntimeStatus, String> {
    state
        .peer
        .login_account(relay_addr, username, password)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_account_logout(state: State<'_, AppState>) -> Result<PeerRuntimeStatus, String> {
    state.peer.logout_account().await.map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_github_device_start(
    relay_addr: String,
    invite_code: String,
    state: State<'_, AppState>,
) -> Result<GithubDeviceStartResult, String> {
    state
        .peer
        .github_device_start(relay_addr, invite_code)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn peer_github_device_poll(
    relay_addr: String,
    flow_id: String,
    state: State<'_, AppState>,
) -> Result<PeerGithubPollResponse, String> {
    state
        .peer
        .github_device_poll(relay_addr, flow_id)
        .await
        .map_err(err_to_ipc)
}
