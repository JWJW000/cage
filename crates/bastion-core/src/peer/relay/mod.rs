mod client;
mod crypto;
mod github;
mod server;
mod store;
mod wire;

#[cfg(test)]
mod tests;

use std::time::Duration;

pub const DEFAULT_RELAY_PORT: u16 = 24433;
/// Public GitHub OAuth App Client ID for Device Flow (no client secret required).
pub const DEFAULT_GITHUB_CLIENT_ID: &str = "Ov23liOEipAN84igsWcp";

pub(super) const RELAY_PROTOCOL_VERSION: u16 = 2;
pub(super) const MIN_SUPPORTED_RELAY_PROTOCOL_VERSION: u16 = 2;
pub(super) const RELAY_CAPABILITIES: &[&str] = &[
    "signed_challenge_v2",
    "account_auth_x25519",
    "github_device_flow",
    "mid_session_register_update",
];
pub(super) const MAX_LINE_BYTES: usize = 16 * 1024;
pub(super) const AUTH_TIMEOUT: Duration = Duration::from_secs(8);
pub(super) const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const PENDING_BRIDGE_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const HOST_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
pub(super) const HOST_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
pub(super) const MAX_PENDING_BRIDGES: usize = 256;
pub(super) const MAX_PENDING_GITHUB_FLOWS: usize = 64;
pub(super) const MAX_CONCURRENT_CONNECTIONS: usize = 512;
pub(super) const NOTIFY_CHANNEL_CAPACITY: usize = 32;
pub(super) const MAX_SESSIONS_PER_ACCOUNT: usize = 32;
pub(super) const MAX_DEVICES_PER_ACCOUNT: usize = 64;
pub(super) const SESSION_TTL_MS: i64 = 90 * 24 * 60 * 60 * 1000;
pub(super) const GITHUB_START_RATE_WINDOW: Duration = Duration::from_secs(60);
pub(super) const GITHUB_START_RATE_LIMIT_PER_IP: usize = 8;
pub(super) const MAX_TRACKED_RATE_LIMIT_IPS: usize = 4096;
pub(super) const ACCT_AUTH_DIR_C2S: u8 = 0xC2;
pub(super) const ACCT_AUTH_DIR_S2C: u8 = 0x52;
pub(super) const DUMMY_PBKDF2_HASH: &str =
    "pbkdf2_sha256$100000$00112233445566778899aabbccddeeff$00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

pub use client::{
    relay_accept_peer_stream, relay_github_device_poll, relay_github_device_start,
    relay_list_peers, relay_login_account, relay_logout_account, relay_open_peer_stream,
    relay_open_peer_stream_timed, relay_register_account, run_relay_host_session,
};
#[cfg(feature = "desktop")]
pub(crate) use client::relay_github_device_poll_verified;
#[cfg(any(feature = "desktop", test))]
pub(crate) use client::run_relay_host_session_managed;
#[cfg(test)]
pub(crate) use client::estimate_relay_steady_rtt;
pub use server::{
    run_relay_server, run_relay_server_with_config, run_relay_server_with_shutdown,
    run_relay_server_with_store, RelayServer,
};
pub use wire::{
    DiscoveredPeer, GithubDevicePollResult, GithubDeviceStartResult, RelayAccountLoginResult,
    RelayAuth, RelayHostRegistration, RelayServerConfig,
};
