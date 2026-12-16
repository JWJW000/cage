#[cfg(feature = "desktop")]
pub mod client;
pub mod discovery;
#[cfg(feature = "desktop")]
pub mod host;
pub mod identity;
pub mod protocol;
pub mod relay;

#[cfg(feature = "desktop")]
pub use client::{connect_peer_and_spawn, PeerConnectRequest};
#[cfg(feature = "desktop")]
pub use host::{
    check_local_stream_permissions, ensure_local_macos_stream_app,
    request_local_stream_permissions, setup_local_macos_signer, ActiveIncomingPeerSession,
    IncomingApprovalEvent, LocalStreamPermissions, PeerEventCallback, PeerGithubPollResponse,
    PeerHostConfigUpdate, PeerHostEvent, PeerHostManager, PeerRuntimeStatus,
};
pub use identity::{
    format_device_id, load_or_create_identity, normalize_account_username, normalize_device_id,
    normalize_relay_addr, PeerIdentityFile, TrustedPeer, ACCOUNT_SESSION_KEYCHAIN_ACCOUNT,
    RELAY_TOKEN_KEYCHAIN_ACCOUNT,
};
pub use relay::{
    run_relay_server, run_relay_server_with_config, run_relay_server_with_shutdown,
    run_relay_server_with_store, DiscoveredPeer, GithubDevicePollResult, GithubDeviceStartResult,
    RelayAuth, RelayServer, RelayServerConfig, DEFAULT_GITHUB_CLIENT_ID, DEFAULT_RELAY_PORT,
};
