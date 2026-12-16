use super::identity::{
    append_lp_bytes, append_lp_str, pubkey_fingerprint, verify_ed25519_sig, PeerIdentityFile,
};
use super::protocol::probe_peer_hello;
use super::relay::DiscoveredPeer;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

pub const LAN_DISCOVERY_PORT: u16 = 21117;
pub const LAN_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
const BEACON_TTL_MS: i64 = 20_000;
const BEACON_MAX_SKEW_SECS: i64 = 120;
const MAX_LAN_CACHE_ENTRIES: usize = 256;
const TAILSCALE_CLI_TIMEOUT: Duration = Duration::from_secs(2);

static TAILSCALE_CLI_CACHE: OnceLock<Option<PathBuf>> = OnceLock::new();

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

pub fn build_signed_beacon(identity: &PeerIdentityFile, tcp_port: u16) -> Option<Vec<u8>> {
    let pubkey_b64 = identity.pubkey_b64().ok()?;
    let mut beacon = SignedLanBeacon {
        version: 2,
        device_id: identity.device_id.clone(),
        device_name: identity.device_name.clone(),
        pubkey_b64,
        tcp_port,
        os: current_os_label().into(),
        arch: std::env::consts::ARCH.into(),
        has_password: identity.access_password_hash.is_some(),
        allow_approval: identity.allow_approval,
        account_tag: identity.account_tag(),
        ts_secs: Utc::now().timestamp(),
        sig_b64: String::new(),
    };
    let payload = beacon_sign_payload_v2(&beacon);
    beacon.sig_b64 = identity.sign_b64(&payload).ok()?;
    serde_json::to_vec(&LanPacket::Beacon(beacon)).ok()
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

/// Enumerates non-loopback private/LAN IPv4 addresses on the local machine.
pub fn list_local_lan_ipv4s() -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    #[cfg(unix)]
    {
        if let Ok(output) = std::process::Command::new("ifconfig").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("inet ") {
                        if let Some(ip_str) = rest.split_whitespace().next() {
                            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                                if is_usable_lan_ipv4(ip) && seen.insert(ip) {
                                    out.push(ip.to_string());
                                }
                            }
                        }
                    }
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
                    if is_usable_lan_ipv4(ip) && seen.insert(ip) {
                        out.push(ip.to_string());
                    }
                }
            }
        }
    }
    out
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
    let nodes = discover_tailscale_online_nodes_async(TAILSCALE_CLI_TIMEOUT).await;
    if nodes.is_empty() {
        return Vec::new();
    }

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
            found.push(peer);
        }
    }
    found
}

pub fn bind_discovery_socket(port: u16) -> std::io::Result<UdpSocket> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))?;
    let _ = sock.set_broadcast(true);
    let _ = sock.join_multicast_v4(&LAN_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    Ok(sock)
}

pub fn send_lan_packet(sock: &UdpSocket, port: u16, data: &[u8]) {
    let mcast = SocketAddrV4::new(LAN_MULTICAST_V4, port);
    let bcast = SocketAddrV4::new(Ipv4Addr::BROADCAST, port);
    let _ = sock.send_to(data, mcast);
    let _ = sock.send_to(data, bcast);
}

/// Sends a one-shot LAN discovery probe from an ephemeral UDP socket and collects
/// signed replies for `timeout`. Safe to run even when the local host responder is inactive.
pub fn probe_lan_peers_once(my_device_id: &str, timeout: Duration) -> Vec<DiscoveredPeer> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));

    let probe = serde_json::to_vec(&LanPacket::Probe {
        from_device_id: my_device_id.to_string(),
    })
    .unwrap_or_default();
    send_lan_packet(&sock, LAN_DISCOVERY_PORT, &probe);

    let deadline = std::time::Instant::now() + timeout;
    let mut found: HashMap<(String, String), DiscoveredPeer> = HashMap::new();
    let mut buf = [0u8; 2048];
    while std::time::Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some(peer) = parse_verified_beacon(&buf[..n], src, my_device_id) {
                    if found.len() < MAX_LAN_CACHE_ENTRIES
                        || found.contains_key(&(peer.device_id.clone(), peer.pubkey_b64.clone()))
                    {
                        found.insert((peer.device_id.clone(), peer.pubkey_b64.clone()), peer);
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

        // Attacker broadcasts a LAN beacon with the victim's device_id but attacker's pubkey
        let spoof_raw = build_signed_beacon(&spoof_id, 21118).unwrap();
        let spoof_src: SocketAddr = "192.168.1.99:55555".parse().unwrap();
        let spoof_lan = parse_verified_beacon(&spoof_raw, spoof_src, "000000000").unwrap();

        let mut trusted = HashSet::new();
        trusted.insert(real_pub.clone());
        let merged = merge_discovered_peers(vec![spoof_lan], vec![], vec![relay_peer], &trusted, None);

        // Must remain 2 distinct entries; attacker LAN IP must NOT be injected into real peer!
        assert_eq!(merged.len(), 2);
        let real_entry = merged.iter().find(|p| p.pubkey_b64 == real_pub).unwrap();
        assert_eq!(real_entry.lan_addrs, vec!["100.90.247.34:21118"]);
        assert!(!real_entry.lan_addrs.iter().any(|a| a.contains("192.168.1.99")));

        // Tampering with allow_approval or account_tag on a v2 beacon must fail verification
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

        // LanPeerCache must stay strictly bounded at MAX_LAN_CACHE_ENTRIES (256)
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
        assert_eq!(cache.snapshot().len(), MAX_LAN_CACHE_ENTRIES);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
