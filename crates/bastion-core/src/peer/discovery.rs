use super::identity::{
    append_lp_bytes, append_lp_str, normalize_device_id, pubkey_fingerprint, verify_ed25519_sig,
    PeerIdentityFile,
};
use super::protocol::probe_peer_hello;
use super::relay::DiscoveredPeer;
use base64::Engine as _;
use chrono::Utc;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

pub const LAN_DISCOVERY_PORT: u16 = 21117;
pub const LAN_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
const BEACON_TTL_MS: i64 = 20_000;
const BEACON_MAX_SKEW_SECS: i64 = 120;
const MAX_LAN_CACHE_ENTRIES: usize = 256;
const TAILSCALE_CLI_TIMEOUT: Duration = Duration::from_secs(2);
const LOCAL_IFACE_CACHE_TTL: Duration = Duration::from_secs(10);

type LocalIfacesCache = RwLock<Option<(Instant, Vec<LocalIpv4Interface>)>>;

static TAILSCALE_CLI_CACHE: OnceLock<Option<PathBuf>> = OnceLock::new();
static SHARED_LAN_PEER_CACHE: OnceLock<LanPeerCache> = OnceLock::new();
static LOCAL_IFACES_CACHE: OnceLock<LocalIfacesCache> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalIpv4Interface {
    pub(crate) ip: Ipv4Addr,
    pub(crate) broadcast: Option<Ipv4Addr>,
}

#[derive(Debug, Clone)]
pub(crate) struct BeaconIdentitySnapshot {
    pub(crate) device_id: String,
    pub(crate) device_name: String,
    pub(crate) pubkey_b64: String,
    pub(crate) has_password: bool,
    pub(crate) allow_approval: bool,
    pub(crate) account_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LanPacket {
    Probe { from_device_id: String },
    Beacon(SignedLanBeacon),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedLanBeacon {
    version: u16,
    device_id: String,
    device_name: String,
    pubkey_b64: String,
    tcp_port: u16,
    os: String,
    arch: String,
    has_password: bool,
    allow_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_tag: Option<String>,
    ts_secs: i64,
    sig_b64: String,
}

fn beacon_sign_payload_v1(b: &SignedLanBeacon) -> String {
    format!(
        "bastion-lan-v1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        b.version,
        b.device_id,
        b.device_name,
        b.pubkey_b64,
        b.tcp_port,
        b.os,
        b.arch,
        b.has_password,
        b.ts_secs
    )
}

fn beacon_sign_payload_v2(b: &SignedLanBeacon) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    append_lp_str(&mut out, "bastion-lan-v2");
    append_lp_bytes(&mut out, &b.version.to_be_bytes());
    append_lp_str(&mut out, &b.device_id);
    append_lp_str(&mut out, &b.device_name);
    append_lp_str(&mut out, &b.pubkey_b64);
    append_lp_bytes(&mut out, &b.tcp_port.to_be_bytes());
    append_lp_str(&mut out, &b.os);
    append_lp_str(&mut out, &b.arch);
    append_lp_bytes(&mut out, &[u8::from(b.has_password)]);
    append_lp_bytes(&mut out, &[u8::from(b.allow_approval)]);
    match b.account_tag.as_deref() {
        Some(tag) => {
            append_lp_bytes(&mut out, &[1]);
            append_lp_str(&mut out, tag);
        }
        None => {
            append_lp_bytes(&mut out, &[0]);
        }
    }
    append_lp_bytes(&mut out, &b.ts_secs.to_be_bytes());
    out
}

pub(crate) fn build_signed_beacon_from_parts(
    snap: &BeaconIdentitySnapshot,
    keypair: &Ed25519KeyPair,
    tcp_port: u16,
) -> Option<Vec<u8>> {
    let mut beacon = SignedLanBeacon {
        version: 2,
        device_id: snap.device_id.clone(),
        device_name: snap.device_name.clone(),
        pubkey_b64: snap.pubkey_b64.clone(),
        tcp_port,
        os: current_os_label().into(),
        arch: std::env::consts::ARCH.into(),
        has_password: snap.has_password,
        allow_approval: snap.allow_approval,
        account_tag: snap.account_tag.clone(),
        ts_secs: Utc::now().timestamp(),
        sig_b64: String::new(),
    };
    let payload = beacon_sign_payload_v2(&beacon);
    let sig = keypair.sign(&payload);
    beacon.sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());
    serde_json::to_vec(&LanPacket::Beacon(beacon)).ok()
}

pub fn build_signed_beacon(identity: &PeerIdentityFile, tcp_port: u16) -> Option<Vec<u8>> {
    let keypair = identity.keypair().ok()?;
    let pubkey_b64 = base64::engine::general_purpose::STANDARD.encode(keypair.public_key().as_ref());
    let snap = BeaconIdentitySnapshot {
        device_id: identity.device_id.clone(),
        device_name: identity.device_name.clone(),
        pubkey_b64,
        has_password: identity.access_password_hash.is_some(),
        allow_approval: identity.allow_approval,
        account_tag: identity.account_tag(),
    };
    build_signed_beacon_from_parts(&snap, &keypair, tcp_port)
}

pub fn current_os_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else {
        "Linux"
    }
}

fn parse_ipv4_mask(raw: &str) -> Option<Ipv4Addr> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let bits = u32::from_str_radix(hex, 16).ok()?;
        return Some(Ipv4Addr::from(bits));
    }
    trimmed.parse::<Ipv4Addr>().ok()
}

fn compute_directed_broadcast(ip: Ipv4Addr, mask: Ipv4Addr) -> Option<Ipv4Addr> {
    let m = u32::from(mask);
    if m == 0 || m == u32::MAX {
        return None;
    }
    let bcast = Ipv4Addr::from(u32::from(ip) | !m);
    if bcast.is_loopback() || bcast.is_unspecified() || bcast == ip {
        return None;
    }
    Some(bcast)
}

pub(crate) fn parse_ifconfig_lan_interfaces(text: &str) -> Vec<LocalIpv4Interface> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("inet ") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Some(raw_ip) = tokens.first() else {
            continue;
        };
        let ip_str = raw_ip.strip_prefix("addr:").unwrap_or(raw_ip);
        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_usable_lan_ipv4(ip) || !seen.insert(ip) {
            continue;
        }

        let mut broadcast: Option<Ipv4Addr> = None;
        let mut netmask: Option<Ipv4Addr> = None;
        if !is_tailscale_ipv4(ip) {
            let mut idx = 1usize;
            while idx < tokens.len() {
                let tok = tokens[idx];
                if tok == "broadcast" && idx + 1 < tokens.len() {
                    if let Ok(b) = tokens[idx + 1].parse::<Ipv4Addr>() {
                        if !b.is_loopback() && !b.is_unspecified() {
                            broadcast = Some(b);
                        }
                    }
                    idx += 2;
                    continue;
                }
                if let Some(b_str) = tok.strip_prefix("Bcast:") {
                    if let Ok(b) = b_str.parse::<Ipv4Addr>() {
                        if !b.is_loopback() && !b.is_unspecified() {
                            broadcast = Some(b);
                        }
                    }
                    idx += 1;
                    continue;
                }
                if tok == "netmask" && idx + 1 < tokens.len() {
                    netmask = parse_ipv4_mask(tokens[idx + 1]);
                    idx += 2;
                    continue;
                }
                if let Some(m_str) = tok.strip_prefix("Mask:") {
                    netmask = parse_ipv4_mask(m_str);
                    idx += 1;
                    continue;
                }
                idx += 1;
            }
            if broadcast.is_none() {
                if let Some(mask) = netmask {
                    broadcast = compute_directed_broadcast(ip, mask);
                }
            }
        }

        out.push(LocalIpv4Interface { ip, broadcast });
    }
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_ip_addr_lan_interfaces(text: &str) -> Vec<LocalIpv4Interface> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("inet ") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Some(cidr) = tokens.first() else {
            continue;
        };
        let (ip_part, prefix_opt) = match cidr.split_once('/') {
            Some((i, p)) => (i, p.parse::<u32>().ok()),
            None => (*cidr, None),
        };
        let Ok(ip) = ip_part.parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_usable_lan_ipv4(ip) || !seen.insert(ip) {
            continue;
        }

        let mut broadcast: Option<Ipv4Addr> = None;
        if !is_tailscale_ipv4(ip) {
            let mut idx = 1usize;
            while idx + 1 < tokens.len() {
                if tokens[idx] == "brd" {
                    if let Ok(b) = tokens[idx + 1].parse::<Ipv4Addr>() {
                        if !b.is_loopback() && !b.is_unspecified() {
                            broadcast = Some(b);
                        }
                    }
                    break;
                }
                idx += 1;
            }
            if broadcast.is_none() {
                if let Some(prefix) = prefix_opt.filter(|&p| (1..=30).contains(&p)) {
                    let mask = Ipv4Addr::from(!0u32 << (32 - prefix));
                    broadcast = compute_directed_broadcast(ip, mask);
                }
            }
        }
        out.push(LocalIpv4Interface { ip, broadcast });
    }
    out
}

fn probe_local_lan_interfaces_uncached() -> Vec<LocalIpv4Interface> {
    let mut out = Vec::new();

    #[cfg(unix)]
    {
        if let Ok(output) = std::process::Command::new("ifconfig").output() {
            if output.status.success() {
                out = parse_ifconfig_lan_interfaces(&String::from_utf8_lossy(&output.stdout));
            }
        }
        #[cfg(target_os = "linux")]
        if out.is_empty() {
            if let Ok(output) = std::process::Command::new("ip")
                .args(["-4", "addr", "show"])
                .output()
            {
                if output.status.success() {
                    out = parse_ip_addr_lan_interfaces(&String::from_utf8_lossy(&output.stdout));
                }
            }
        }
    }

    // Fallback via default-route UDP connect trick (no packets sent)
    if out.is_empty() {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect("192.168.1.1:80").is_ok() {
                if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                    let ip = *v4.ip();
                    if is_usable_lan_ipv4(ip) {
                        out.push(LocalIpv4Interface {
                            ip,
                            broadcast: None,
                        });
                    }
                }
            }
        }
    }
    out
}

fn local_lan_interfaces_cached(max_age: Duration) -> Vec<LocalIpv4Interface> {
    let cache = LOCAL_IFACES_CACHE.get_or_init(|| RwLock::new(None));
    if !max_age.is_zero() {
        if let Ok(guard) = cache.read() {
            if let Some((fetched_at, ref ifaces)) = *guard {
                if fetched_at.elapsed() < max_age {
                    return ifaces.clone();
                }
            }
        }
    }
    let fresh = probe_local_lan_interfaces_uncached();
    if let Ok(mut guard) = cache.write() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

pub(crate) fn list_local_lan_ipv4s_cached(max_age: Duration) -> Vec<String> {
    local_lan_interfaces_cached(max_age)
        .into_iter()
        .map(|i| i.ip.to_string())
        .collect()
}

pub(crate) fn list_local_lan_broadcast_ipv4s_cached() -> Vec<Ipv4Addr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for iface in local_lan_interfaces_cached(LOCAL_IFACE_CACHE_TTL) {
        if let Some(bcast) = iface.broadcast {
            if seen.insert(bcast) {
                out.push(bcast);
            }
        }
    }
    out
}

/// Enumerates non-loopback private/LAN IPv4 addresses on the local machine.
pub fn list_local_lan_ipv4s() -> Vec<String> {
    list_local_lan_ipv4s_cached(Duration::ZERO)
}

pub fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

pub fn is_tailscale_endpoint(endpoint: &str) -> bool {
    let host = endpoint
        .trim()
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(endpoint.trim())
        .trim_matches(|c| c == '[' || c == ']');
    host.parse::<Ipv4Addr>().is_ok_and(is_tailscale_ipv4)
}

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let o = ip.octets();
    // Private RFC1918 + CGNAT / Tailscale 100.64.0.0/10
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || is_tailscale_ipv4(ip)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleNodeCandidate {
    pub host_name: String,
    pub os: String,
    pub ipv4: String,
}

fn normalize_ts_os_label(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "macos" | "darwin" => "macOS".into(),
        "windows" => "Windows".into(),
        "linux" => "Linux".into(),
        "ios" => "iOS".into(),
        "android" => "Android".into(),
        "" => "Unknown".into(),
        other => other.to_string(),
    }
}

/// Parses `tailscale status --json` output into online peer candidates with IPv4 addresses.
pub fn parse_tailscale_status_peers(json_str: &str) -> Vec<TailscaleNodeCandidate> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return Vec::new();
    };
    if val.get("BackendState").and_then(|v| v.as_str()) != Some("Running") {
        return Vec::new();
    }
    let mut self_ips = HashSet::new();
    if let Some(arr) = val
        .get("Self")
        .and_then(|s| s.get("TailscaleIPs"))
        .and_then(|a| a.as_array())
    {
        for ip in arr.iter().filter_map(|v| v.as_str()) {
            self_ips.insert(ip.to_string());
        }
    }

    let Some(peers_obj) = val.get("Peer").and_then(|p| p.as_object()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen_ips = HashSet::new();
    for peer in peers_obj.values() {
        if peer.get("Online").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        let Some(ips) = peer.get("TailscaleIPs").and_then(|a| a.as_array()) else {
            continue;
        };
        let ipv4 = ips.iter().filter_map(|v| v.as_str()).find(|ip| {
            !self_ips.contains(*ip) && ip.parse::<Ipv4Addr>().is_ok_and(is_tailscale_ipv4)
        });
        let Some(ipv4) = ipv4 else {
            continue;
        };
        if !seen_ips.insert(ipv4.to_string()) {
            continue;
        }
        let host_name = peer
            .get("HostName")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let os = normalize_ts_os_label(peer.get("OS").and_then(|v| v.as_str()).unwrap_or(""));
        out.push(TailscaleNodeCandidate {
            host_name,
            os,
            ipv4: ipv4.to_string(),
        });
    }
    out
}

fn find_tailscale_cli() -> Option<PathBuf> {
    TAILSCALE_CLI_CACHE
        .get_or_init(|| {
            let mut candidates: Vec<PathBuf> = Vec::new();
            if let Some(path_env) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path_env) {
                    candidates.push(dir.join("tailscale"));
                }
            }
            if let Some(home) = dirs::home_dir() {
                candidates.push(home.join("bin/tailscale"));
            }
            candidates.push(PathBuf::from("/opt/homebrew/bin/tailscale"));
            candidates.push(PathBuf::from("/usr/local/bin/tailscale"));
            #[cfg(target_os = "macos")]
            candidates.push(PathBuf::from(
                "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            ));

            candidates.into_iter().find(|cand| cand.is_file())
        })
        .clone()
}

/// Queries the local Tailscale daemon (`tailscale status --json`) for online peers.
/// Returns an empty list cleanly if Tailscale is not installed or not running.
pub fn discover_tailscale_online_nodes() -> Vec<TailscaleNodeCandidate> {
    let Some(bin) = find_tailscale_cli() else {
        return Vec::new();
    };
    let Ok(output) = std::process::Command::new(bin)
        .args(["status", "--json"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_tailscale_status_peers(&String::from_utf8_lossy(&output.stdout))
}

async fn discover_tailscale_online_nodes_async(timeout: Duration) -> Vec<TailscaleNodeCandidate> {
    let Some(bin) = find_tailscale_cli() else {
        return Vec::new();
    };
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(["status", "--json"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let Ok(Ok(output)) = tokio::time::timeout(timeout, cmd.output()).await else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_tailscale_status_peers(&String::from_utf8_lossy(&output.stdout))
}

/// Concurrently probes online Tailscale nodes for listening Bastion hosts via read-only ClientHello.
pub async fn probe_tailscale_peers(
    my_identity: &PeerIdentityFile,
    port: u16,
    timeout: Duration,
) -> Vec<DiscoveredPeer> {
    probe_tailscale_peers_for_target(my_identity, port, timeout, None, None).await
}

pub(crate) async fn probe_tailscale_peers_for_target(
    my_identity: &PeerIdentityFile,
    port: u16,
    timeout: Duration,
    target_device_id: Option<&str>,
    expected_pubkey: Option<&str>,
) -> Vec<DiscoveredPeer> {
    let nodes = discover_tailscale_online_nodes_async(TAILSCALE_CLI_TIMEOUT).await;
    if nodes.is_empty() {
        return Vec::new();
    }

    let norm_target = target_device_id
        .map(normalize_device_id)
        .filter(|s| !s.is_empty());
    let expected_pub = expected_pubkey.map(str::trim).filter(|s| !s.is_empty());

    let mut set = tokio::task::JoinSet::new();
    for node in nodes.into_iter().take(24) {
        let id = my_identity.clone();
        set.spawn(async move {
            let endpoint = format!("{}:{}", node.ipv4, port);
            let probed = probe_peer_hello(&endpoint, &id, timeout).await?;
            Some(DiscoveredPeer {
                device_id: probed.device_id,
                device_name: if probed.device_name.trim().is_empty() {
                    node.host_name
                } else {
                    probed.device_name
                },
                pubkey_b64: probed.pubkey_b64,
                fingerprint: probed.fingerprint,
                os: node.os,
                arch: String::new(),
                lan_addrs: vec![endpoint],
                via_lan: false,
                via_tailscale: true,
                via_relay: false,
                has_password: probed.has_password,
                allow_approval: probed.allow_approval,
                is_trusted: false,
                same_account: false,
                account_tag: probed.account_tag,
                last_seen_ms: Utc::now().timestamp_millis(),
            })
        });
    }

    let mut found = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(peer)) = res {
            let is_target_hit = norm_target.as_deref().is_some_and(|tid| {
                peer.device_id == tid
                    && expected_pub.is_none_or(|k| peer.pubkey_b64 == k)
            });
            found.push(peer);
            if is_target_hit {
                set.abort_all();
                break;
            }
        }
    }
    found
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    )
))]
fn bind_udp_v4_reuseaddr(port: u16) -> std::io::Result<UdpSocket> {
    use std::os::unix::io::FromRawFd as _;

    const AF_INET: i32 = 2;
    const SOCK_DGRAM: i32 = 2;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;

    #[cfg(target_os = "macos")]
    const SOL_SOCKET: i32 = 0xffff;
    #[cfg(target_os = "macos")]
    const SO_REUSEADDR: i32 = 0x0004;

    #[cfg(target_os = "linux")]
    const SOL_SOCKET: i32 = 1;
    #[cfg(target_os = "linux")]
    const SO_REUSEADDR: i32 = 2;

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct SockAddrIn {
        sin_len: u8,
        sin_family: u8,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    const _: () = assert!(std::mem::size_of::<SockAddrIn>() == 16);

    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            option_name: i32,
            option_value: *const std::ffi::c_void,
            option_len: u32,
        ) -> i32;
        fn bind(fd: i32, address: *const std::ffi::c_void, address_len: u32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn close(fd: i32) -> i32;
    }

    // SAFETY: Standard POSIX socket creation, SO_REUSEADDR before bind, and immediate RAII transfer to UdpSocket.
    unsafe {
        let fd = socket(AF_INET, SOCK_DGRAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _ = fcntl(fd, F_SETFD, FD_CLOEXEC);

        let reuse: i32 = 1;
        if setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&reuse as *const i32).cast::<std::ffi::c_void>(),
            std::mem::size_of::<i32>() as u32,
        ) < 0
        {
            let err = std::io::Error::last_os_error();
            close(fd);
            return Err(err);
        }

        #[cfg(target_os = "macos")]
        let addr = SockAddrIn {
            sin_len: std::mem::size_of::<SockAddrIn>() as u8,
            sin_family: AF_INET as u8,
            sin_port: port.to_be(),
            sin_addr: 0,
            sin_zero: [0; 8],
        };
        #[cfg(target_os = "linux")]
        let addr = SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: 0,
            sin_zero: [0; 8],
        };

        if bind(
            fd,
            (&addr as *const SockAddrIn).cast::<std::ffi::c_void>(),
            std::mem::size_of::<SockAddrIn>() as u32,
        ) < 0
        {
            let err = std::io::Error::last_os_error();
            close(fd);
            return Err(err);
        }

        Ok(UdpSocket::from_raw_fd(fd))
    }
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    )
)))]
fn bind_udp_v4_reuseaddr(port: u16) -> std::io::Result<UdpSocket> {
    UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
}

pub fn bind_discovery_socket(port: u16) -> std::io::Result<UdpSocket> {
    let sock = bind_udp_v4_reuseaddr(port)?;
    let _ = sock.set_broadcast(true);
    let mut joined_any = false;
    for iface in local_lan_interfaces_cached(LOCAL_IFACE_CACHE_TTL) {
        if !is_tailscale_ipv4(iface.ip)
            && sock.join_multicast_v4(&LAN_MULTICAST_V4, &iface.ip).is_ok()
        {
            joined_any = true;
        }
    }
    if !joined_any {
        let _ = sock.join_multicast_v4(&LAN_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
    Ok(sock)
}

pub fn send_lan_packet(sock: &UdpSocket, port: u16, data: &[u8]) {
    let mcast = SocketAddrV4::new(LAN_MULTICAST_V4, port);
    let _ = sock.send_to(data, mcast);

    let iface_broadcasts = list_local_lan_broadcast_ipv4s_cached();
    if iface_broadcasts.is_empty() {
        let bcast = SocketAddrV4::new(Ipv4Addr::BROADCAST, port);
        let _ = sock.send_to(data, bcast);
    } else {
        for bcast_ip in iface_broadcasts {
            let _ = sock.send_to(data, SocketAddrV4::new(bcast_ip, port));
        }
    }
}

fn probe_lan_peers_to_dests(
    my_device_id: &str,
    timeout: Duration,
    target_device_id: Option<&str>,
    expected_pubkey: Option<&str>,
    explicit_dests: Option<&[SocketAddr]>,
) -> Vec<DiscoveredPeer> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_broadcast(true);

    let probe = serde_json::to_vec(&LanPacket::Probe {
        from_device_id: my_device_id.to_string(),
    })
    .unwrap_or_default();
    if let Some(dests) = explicit_dests {
        for dest in dests {
            let _ = sock.send_to(&probe, dest);
        }
    } else {
        send_lan_packet(&sock, LAN_DISCOVERY_PORT, &probe);
    }

    let norm_target = target_device_id
        .map(normalize_device_id)
        .filter(|s| !s.is_empty());
    let expected_pub = expected_pubkey.map(str::trim).filter(|s| !s.is_empty());

    let deadline = Instant::now() + timeout;
    let mut found: HashMap<(String, String), DiscoveredPeer> = HashMap::new();
    let mut buf = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let slice = remaining.min(Duration::from_millis(50));
        let _ = sock.set_read_timeout(Some(slice.max(Duration::from_millis(1))));

        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some(peer) = parse_verified_beacon(&buf[..n], src, my_device_id) {
                    let is_target_hit = norm_target.as_deref().is_some_and(|tid| {
                        peer.device_id == tid
                            && expected_pub.is_none_or(|k| peer.pubkey_b64 == k)
                    });
                    LanPeerCache::shared().upsert(peer.clone());
                    let key = (peer.device_id.clone(), peer.pubkey_b64.clone());
                    if found.len() < MAX_LAN_CACHE_ENTRIES || found.contains_key(&key) {
                        found.insert(key, peer);
                    }
                    if is_target_hit {
                        break;
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    found.into_values().collect()
}

/// Sends a one-shot LAN discovery probe from an ephemeral UDP socket and collects
/// signed replies for `timeout`. Safe to run even when the local host responder is inactive.
pub fn probe_lan_peers_once(my_device_id: &str, timeout: Duration) -> Vec<DiscoveredPeer> {
    probe_lan_peers_to_dests(my_device_id, timeout, None, None, None)
}

/// Sends a one-shot LAN discovery probe that exits immediately once `target_device_id` replies
/// (typically ~2–10ms on a healthy LAN instead of waiting the full discovery window).
pub fn probe_lan_peers_for_target(
    my_device_id: &str,
    timeout: Duration,
    target_device_id: Option<&str>,
) -> Vec<DiscoveredPeer> {
    probe_lan_peers_to_dests(my_device_id, timeout, target_device_id, None, None)
}

#[cfg(feature = "desktop")]
pub(crate) fn probe_lan_peers_matching(
    my_device_id: &str,
    timeout: Duration,
    target_device_id: Option<&str>,
    expected_pubkey: Option<&str>,
) -> Vec<DiscoveredPeer> {
    probe_lan_peers_to_dests(my_device_id, timeout, target_device_id, expected_pubkey, None)
}

pub fn parse_verified_beacon(
    raw: &[u8],
    src: SocketAddr,
    ignore_device_id: &str,
) -> Option<DiscoveredPeer> {
    let pkt: LanPacket = serde_json::from_slice(raw).ok()?;
    let LanPacket::Beacon(b) = pkt else {
        return None;
    };
    if !(1..=2).contains(&b.version) || b.device_id == ignore_device_id || b.tcp_port == 0 {
        return None;
    }
    let now_secs = Utc::now().timestamp();
    if (now_secs - b.ts_secs).abs() > BEACON_MAX_SKEW_SECS {
        return None;
    }
    if b.version >= 2 {
        let payload = beacon_sign_payload_v2(&b);
        verify_ed25519_sig(&b.pubkey_b64, &payload, &b.sig_b64).ok()?;
    } else {
        let payload = beacon_sign_payload_v1(&b);
        verify_ed25519_sig(&b.pubkey_b64, payload.as_bytes(), &b.sig_b64).ok()?;
    }

    let lan_endpoint = format!("{}:{}", src.ip(), b.tcp_port);
    let fp = pubkey_fingerprint(&b.pubkey_b64);
    let is_ts = is_tailscale_endpoint(&lan_endpoint);
    let account_tag = if b.version >= 2 {
        b.account_tag
    } else {
        // Legacy v1 beacons did not sign account_tag; ignore to prevent badge spoofing
        None
    };
    Some(DiscoveredPeer {
        device_id: b.device_id,
        device_name: b.device_name,
        pubkey_b64: b.pubkey_b64,
        fingerprint: fp,
        os: b.os,
        arch: b.arch,
        lan_addrs: vec![lan_endpoint],
        via_lan: !is_ts,
        via_tailscale: is_ts,
        via_relay: false,
        has_password: b.has_password,
        allow_approval: b.allow_approval,
        is_trusted: false,
        same_account: false,
        account_tag,
        last_seen_ms: Utc::now().timestamp_millis(),
    })
}

pub fn is_probe_packet(raw: &[u8], my_device_id: &str) -> bool {
    matches!(
        serde_json::from_slice::<LanPacket>(raw),
        Ok(LanPacket::Probe { from_device_id }) if from_device_id != my_device_id
    )
}

#[derive(Default, Clone)]
pub struct LanPeerCache {
    inner: Arc<RwLock<HashMap<(String, String), DiscoveredPeer>>>,
}

impl LanPeerCache {
    pub fn shared() -> &'static Self {
        SHARED_LAN_PEER_CACHE.get_or_init(Self::default)
    }

    pub fn upsert(&self, peer: DiscoveredPeer) {
        if let Ok(mut guard) = self.inner.write() {
            let key = (peer.device_id.clone(), peer.pubkey_b64.clone());
            if !guard.contains_key(&key) && guard.len() >= MAX_LAN_CACHE_ENTRIES {
                let now = Utc::now().timestamp_millis();
                guard.retain(|_, p| now - p.last_seen_ms <= BEACON_TTL_MS);
                if guard.len() >= MAX_LAN_CACHE_ENTRIES {
                    if let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, p)| p.last_seen_ms)
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&oldest_key);
                    }
                }
            }
            guard.insert(key, peer);
        }
    }

    pub fn snapshot(&self) -> Vec<DiscoveredPeer> {
        let now = Utc::now().timestamp_millis();
        if let Ok(guard) = self.inner.read() {
            let has_stale = guard
                .values()
                .any(|p| now - p.last_seen_ms > BEACON_TTL_MS);
            if !has_stale {
                return guard.values().cloned().collect();
            }
        }
        let Ok(mut guard) = self.inner.write() else {
            return Vec::new();
        };
        guard.retain(|_, p| now - p.last_seen_ms <= BEACON_TTL_MS);
        guard.values().cloned().collect()
    }

    pub fn find_target(
        &self,
        device_id: &str,
        expected_pubkey: Option<&str>,
    ) -> Option<DiscoveredPeer> {
        let norm_id = normalize_device_id(device_id);
        let expected_pub = expected_pubkey.map(str::trim).filter(|s| !s.is_empty());
        let now = Utc::now().timestamp_millis();
        let guard = self.inner.read().ok()?;
        guard
            .values()
            .filter(|p| {
                now - p.last_seen_ms <= BEACON_TTL_MS
                    && p.device_id == norm_id
                    && expected_pub.is_none_or(|k| p.pubkey_b64 == k)
            })
            .max_by_key(|p| p.last_seen_ms)
            .cloned()
    }
}

/// Merges LAN, Tailscale, and Relay discovered peers into a single deduplicated list keyed by
/// `(device_id, pubkey_b64)`, preventing spoofed beacons from hijacking legitimate peers' addresses.
pub fn merge_discovered_peers(
    lan_peers: Vec<DiscoveredPeer>,
    tailscale_peers: Vec<DiscoveredPeer>,
    relay_peers: Vec<DiscoveredPeer>,
    trusted_pubkeys: &HashSet<String>,
    my_account_tag: Option<&str>,
) -> Vec<DiscoveredPeer> {
    let mut map: HashMap<(String, String), DiscoveredPeer> = HashMap::new();

    for mut p in relay_peers {
        if let Some(tag) = my_account_tag {
            if p.account_tag.as_deref() == Some(tag) {
                p.same_account = true;
            }
        }
        p.is_trusted = p.same_account || trusted_pubkeys.contains(&p.pubkey_b64);
        if p.lan_addrs.iter().any(|a| is_tailscale_endpoint(a)) {
            p.via_tailscale = true;
        }
        let key = (p.device_id.clone(), p.pubkey_b64.clone());
        map.insert(key, p);
    }

    for mut p in tailscale_peers {
        if let Some(tag) = my_account_tag {
            if p.account_tag.as_deref() == Some(tag) {
                p.same_account = true;
            }
        }
        p.is_trusted = p.same_account || trusted_pubkeys.contains(&p.pubkey_b64);
        p.via_tailscale = true;
        let key = (p.device_id.clone(), p.pubkey_b64.clone());
        if let Some(existing) = map.get_mut(&key) {
            existing.via_tailscale = true;
            existing.same_account = existing.same_account || p.same_account;
            existing.is_trusted = existing.is_trusted || p.is_trusted;
            if existing.account_tag.is_none() {
                existing.account_tag = p.account_tag;
            }
            for addr in p.lan_addrs {
                if !existing.lan_addrs.contains(&addr) {
                    existing.lan_addrs.insert(0, addr);
                }
            }
            if !p.device_name.is_empty() {
                existing.device_name = p.device_name;
            }
            if existing.os.is_empty() {
                existing.os = p.os;
            }
            existing.has_password = existing.has_password || p.has_password;
            existing.allow_approval = existing.allow_approval || p.allow_approval;
            existing.last_seen_ms = existing.last_seen_ms.max(p.last_seen_ms);
        } else {
            map.insert(key, p);
        }
    }

    for mut p in lan_peers {
        if let Some(tag) = my_account_tag {
            if p.account_tag.as_deref() == Some(tag) {
                p.same_account = true;
            }
        }
        p.is_trusted = p.same_account || trusted_pubkeys.contains(&p.pubkey_b64);
        let key = (p.device_id.clone(), p.pubkey_b64.clone());
        if let Some(existing) = map.get_mut(&key) {
            existing.via_lan = existing.via_lan || p.via_lan;
            existing.via_tailscale = existing.via_tailscale || p.via_tailscale;
            existing.same_account = existing.same_account || p.same_account;
            existing.is_trusted = existing.is_trusted || p.is_trusted;
            if existing.account_tag.is_none() {
                existing.account_tag = p.account_tag;
            }
            for addr in p.lan_addrs {
                if !existing.lan_addrs.contains(&addr) {
                    existing.lan_addrs.insert(0, addr);
                }
            }
            existing.device_name = p.device_name;
            existing.has_password = p.has_password;
            existing.allow_approval = p.allow_approval;
            existing.last_seen_ms = existing.last_seen_ms.max(p.last_seen_ms);
        } else {
            map.insert(key, p);
        }
    }

    // Order each peer's direct addresses: true LAN RFC1918 first, Tailscale 100.x next
    for peer in map.values_mut() {
        peer.lan_addrs
            .sort_by_key(|a| if is_tailscale_endpoint(a) { 1u8 } else { 0u8 });
    }

    let mut list: Vec<DiscoveredPeer> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.same_account
            .cmp(&a.same_account)
            .then_with(|| b.via_lan.cmp(&a.via_lan))
            .then_with(|| b.via_tailscale.cmp(&a.via_tailscale))
            .then_with(|| a.device_name.to_lowercase().cmp(&b.device_name.to_lowercase()))
    });
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::identity::load_or_create_identity_at;

    #[test]
    fn parses_tailscale_status_json_and_excludes_self_and_offline() {
        let sample = r#"{
            "BackendState": "Running",
            "Self": { "TailscaleIPs": ["100.77.162.105", "fd7a:115c:a1e0::1"] },
            "Peer": {
                "node1": { "HostName": "mac-mini", "OS": "macOS", "Online": true, "TailscaleIPs": ["100.90.247.34", "fd7a:115c:a1e0::2"] },
                "node2": { "HostName": "offline-box", "OS": "linux", "Online": false, "TailscaleIPs": ["100.90.247.99"] },
                "node3": { "HostName": "self-dup", "OS": "macOS", "Online": true, "TailscaleIPs": ["100.77.162.105"] }
            }
        }"#;
        let nodes = parse_tailscale_status_peers(sample);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].host_name, "mac-mini");
        assert_eq!(nodes[0].os, "macOS");
        assert_eq!(nodes[0].ipv4, "100.90.247.34");
        assert!(is_tailscale_endpoint("100.90.247.34:21118"));
        assert!(!is_tailscale_endpoint("192.168.31.117:21118"));
    }

    #[test]
    fn signs_verifies_and_merges_lan_and_relay_peers() {
        let dir = std::env::temp_dir().join(format!("bastion-disc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut id = load_or_create_identity_at(&dir.join("id.json")).unwrap();
        id.device_name = "yan-mac".into();

        let raw = build_signed_beacon(&id, 21118).unwrap();
        let src: SocketAddr = "192.168.31.117:55555".parse().unwrap();
        let parsed = parse_verified_beacon(&raw, src, "000000000").unwrap();
        assert_eq!(parsed.device_id, id.device_id);
        assert_eq!(parsed.lan_addrs, vec!["192.168.31.117:21118"]);
        assert!(parsed.via_lan);

        // Self beacons must be ignored
        assert!(parse_verified_beacon(&raw, src, &id.device_id).is_none());

        let mut ts_peer = parsed.clone();
        ts_peer.via_lan = false;
        ts_peer.via_tailscale = true;
        ts_peer.lan_addrs = vec!["100.90.247.34:21118".into()];

        let mut relay_peer = parsed.clone();
        relay_peer.via_lan = false;
        relay_peer.via_tailscale = false;
        relay_peer.via_relay = true;
        relay_peer.lan_addrs = vec!["10.0.0.5:21118".into()];

        let mut trusted = HashSet::new();
        trusted.insert(id.pubkey_b64().unwrap());

        let merged = merge_discovered_peers(vec![parsed], vec![ts_peer], vec![relay_peer], &trusted, None);
        assert_eq!(merged.len(), 1);
        assert!(merged[0].via_lan);
        assert!(merged[0].via_tailscale);
        assert!(merged[0].via_relay);
        assert!(merged[0].is_trusted);
        assert_eq!(merged[0].lan_addrs[0], "192.168.31.117:21118");
        assert!(merged[0].lan_addrs.contains(&"100.90.247.34:21118".to_string()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_discovered_peers_prevents_pubkey_collision_hijack_and_caps_lan_cache() {
        let dir = std::env::temp_dir().join(format!("bastion-disc-col-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut real_id = load_or_create_identity_at(&dir.join("real.json")).unwrap();
        real_id.device_name = "Real Mac".into();
        let mut spoof_id = load_or_create_identity_at(&dir.join("spoof.json")).unwrap();
        spoof_id.device_id = real_id.device_id.clone();
        spoof_id.device_name = "Evil Mac".into();

        let real_pub = real_id.pubkey_b64().unwrap();
        let spoof_pub = spoof_id.pubkey_b64().unwrap();
        assert_ne!(real_pub, spoof_pub);

        let relay_peer = DiscoveredPeer {
            device_id: real_id.device_id.clone(),
            device_name: "Real Mac".into(),
            pubkey_b64: real_pub.clone(),
            fingerprint: pubkey_fingerprint(&real_pub),
            os: "macOS".into(),
            arch: "aarch64".into(),
            lan_addrs: vec!["100.90.247.34:21118".into()],
            via_lan: false,
            via_tailscale: true,
            via_relay: true,
            has_password: true,
            allow_approval: false,
            is_trusted: true,
            same_account: true,
            account_tag: None,
            last_seen_ms: Utc::now().timestamp_millis(),
        };

        let spoof_raw = build_signed_beacon(&spoof_id, 21118).unwrap();
        let spoof_src: SocketAddr = "192.168.1.99:55555".parse().unwrap();
        let spoof_lan = parse_verified_beacon(&spoof_raw, spoof_src, "000000000").unwrap();

        let mut trusted = HashSet::new();
        trusted.insert(real_pub.clone());
        let merged = merge_discovered_peers(vec![spoof_lan], vec![], vec![relay_peer], &trusted, None);

        assert_eq!(merged.len(), 2);
        let real_entry = merged.iter().find(|p| p.pubkey_b64 == real_pub).unwrap();
        assert_eq!(real_entry.lan_addrs, vec!["100.90.247.34:21118"]);
        assert!(!real_entry.lan_addrs.iter().any(|a| a.contains("192.168.1.99")));

        let mut tampered_pkt: LanPacket = serde_json::from_slice(&spoof_raw).unwrap();
        if let LanPacket::Beacon(ref mut b) = tampered_pkt {
            b.allow_approval = !b.allow_approval;
        }
        let tampered_bytes = serde_json::to_vec(&tampered_pkt).unwrap();
        assert!(parse_verified_beacon(&tampered_bytes, spoof_src, "000000000").is_none());

        let mut tampered_tag: LanPacket = serde_json::from_slice(&spoof_raw).unwrap();
        if let LanPacket::Beacon(ref mut b) = tampered_tag {
            b.account_tag = Some("deadbeef12345678".into());
        }
        let tampered_tag_bytes = serde_json::to_vec(&tampered_tag).unwrap();
        assert!(parse_verified_beacon(&tampered_tag_bytes, spoof_src, "000000000").is_none());

        let cache = LanPeerCache::default();
        let now = Utc::now().timestamp_millis();
        for i in 0..300usize {
            cache.upsert(DiscoveredPeer {
                device_id: format!("{:09}", 100_000_000 + i),
                device_name: format!("Peer {i}"),
                pubkey_b64: format!("pub-{i}"),
                fingerprint: format!("{i:016x}"),
                os: "macOS".into(),
                arch: "aarch64".into(),
                lan_addrs: vec![format!("192.168.1.{}:21118", (i % 250) + 1)],
                via_lan: true,
                via_tailscale: false,
                via_relay: false,
                has_password: false,
                allow_approval: true,
                is_trusted: false,
                same_account: false,
                account_tag: None,
                last_seen_ms: now + i as i64,
            });
        }
        assert!(cache.snapshot().len() <= MAX_LAN_CACHE_ENTRIES);
        assert!(cache.find_target("100000299", Some("pub-299")).is_some());
        assert!(cache.find_target("100000299", Some("wrong-pub")).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_multi_homed_ifconfig_and_ip_addr_broadcast_addresses() {
        let macos_ifconfig = r#"
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.31.40 netmask 0xffffff00 broadcast 192.168.31.255
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 10.20.30.4 netmask 0xffff0000
utun2: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
	inet 100.77.162.105 --> 100.77.162.105 netmask 0xffffffff
"#;
        let ifaces = parse_ifconfig_lan_interfaces(macos_ifconfig);
        assert_eq!(ifaces.len(), 3);
        assert_eq!(
            ifaces[0],
            LocalIpv4Interface {
                ip: Ipv4Addr::new(192, 168, 31, 40),
                broadcast: Some(Ipv4Addr::new(192, 168, 31, 255)),
            }
        );
        assert_eq!(
            ifaces[1],
            LocalIpv4Interface {
                ip: Ipv4Addr::new(10, 20, 30, 4),
                broadcast: Some(Ipv4Addr::new(10, 20, 255, 255)),
            }
        );
        assert_eq!(
            ifaces[2],
            LocalIpv4Interface {
                ip: Ipv4Addr::new(100, 77, 162, 105),
                broadcast: None,
            }
        );

        let linux_ip_addr = r#"
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>
    inet 172.16.4.10/24 brd 172.16.4.255 scope global eth0
3: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP>
    inet 192.168.50.12/24 scope global wlan0
4: tailscale0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP>
    inet 100.90.1.5/32 scope global tailscale0
"#;
        let linux_ifaces = parse_ip_addr_lan_interfaces(linux_ip_addr);
        assert_eq!(linux_ifaces.len(), 3);
        assert_eq!(
            linux_ifaces[0].broadcast,
            Some(Ipv4Addr::new(172, 16, 4, 255))
        );
        assert_eq!(
            linux_ifaces[1].broadcast,
            Some(Ipv4Addr::new(192, 168, 50, 255))
        );
        assert_eq!(linux_ifaces[2].broadcast, None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bind_discovery_socket_sets_so_reuseaddr() {
        use std::os::unix::io::AsRawFd as _;

        const SOL_SOCKET: i32 = 0xffff;
        const SO_REUSEADDR: i32 = 0x0004;
        extern "C" {
            fn getsockopt(
                fd: i32,
                level: i32,
                option_name: i32,
                option_value: *mut std::ffi::c_void,
                option_len: *mut u32,
            ) -> i32;
        }

        let sock = bind_discovery_socket(0).unwrap();
        let mut val: i32 = 0;
        let mut len: u32 = std::mem::size_of::<i32>() as u32;
        let rc = unsafe {
            getsockopt(
                sock.as_raw_fd(),
                SOL_SOCKET,
                SO_REUSEADDR,
                (&mut val as *mut i32).cast::<std::ffi::c_void>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_ne!(val, 0, "SO_REUSEADDR must be enabled on discovery socket");
    }

    #[test]
    fn probe_lan_peers_early_exits_immediately_when_target_replies() {
        let dir = std::env::temp_dir().join(format!("bastion-early-exit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut other_id = load_or_create_identity_at(&dir.join("other.json")).unwrap();
        other_id.device_name = "Other Mac".into();
        let mut target_id = load_or_create_identity_at(&dir.join("target.json")).unwrap();
        target_id.device_name = "Target Mac".into();

        let other_beacon = build_signed_beacon(&other_id, 21118).unwrap();
        let target_beacon = build_signed_beacon(&target_id, 21118).unwrap();
        let target_dev_id = target_id.device_id.clone();

        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resp_addr = responder.local_addr().unwrap();
        responder
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let resp_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            if let Ok((n, src)) = responder.recv_from(&mut buf) {
                if is_probe_packet(&buf[..n], "000000000") {
                    // Send a non-matching beacon first, then the matching target beacon
                    let _ = responder.send_to(&other_beacon, src);
                    std::thread::sleep(Duration::from_millis(5));
                    let _ = responder.send_to(&target_beacon, src);
                }
            }
        });

        let start = Instant::now();
        let peers = probe_lan_peers_to_dests(
            "111000111",
            Duration::from_millis(1500),
            Some(&target_dev_id),
            None,
            Some(&[resp_addr]),
        );
        let elapsed = start.elapsed();
        resp_thread.join().unwrap();

        assert!(
            peers.iter().any(|p| p.device_id == target_dev_id),
            "target peer must be discovered"
        );
        assert!(
            elapsed < Duration::from_millis(400),
            "early-exit LAN probe should finish far below 1500ms timeout, took {:?}",
            elapsed
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
