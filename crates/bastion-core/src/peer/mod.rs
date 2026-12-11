pub mod client;
pub mod discovery;
pub mod host;
pub mod identity;
pub mod protocol;
pub mod relay;

pub use client::{connect_peer_and_spawn, PeerConnectRequest};
pub use host::{
    check_local_stream_permissions, ensure_local_macos_stream_app, request_local_stream_permissions,
    ActiveIncomingPeerSession, IncomingApprovalEvent, LocalStreamPermissions, PeerEventCallback,
    PeerHostConfigUpdate, PeerHostEvent, PeerHostManager, PeerRuntimeStatus,
};
pub use identity::{
    format_device_id, load_or_create_identity, normalize_device_id, normalize_relay_addr,
    PeerIdentityFile, TrustedPeer, RELAY_TOKEN_KEYCHAIN_ACCOUNT,
};
pub use relay::{run_relay_server, DiscoveredPeer, DEFAULT_RELAY_PORT};
