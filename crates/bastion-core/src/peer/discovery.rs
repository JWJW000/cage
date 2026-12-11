use super::identity::{
    pubkey_fingerprint, verify_ed25519_sig, PeerIdentityFile,
};
use super::relay::DiscoveredPeer;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub const LAN_DISCOVERY_PORT: u16 = 21117;
pub const LAN_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
const BEACON_TTL_MS: i64 = 20_000;
const BEACON_MAX_SKEW_SECS: i64 = 30;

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
    ts_secs: i64,
    sig_b64: String,
}

fn beacon_sign_payload(b: &SignedLanBeacon) -> String {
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

pub fn build_signed_beacon(identity: &PeerIdentityFile, tcp_port: u16) -> Option<Vec<u8>> {
    let pubkey_b64 = identity.pubkey_b64().ok()?;
    let mut beacon = SignedLanBeacon {
        version: 1,
        device_id: identity.device_id.clone(),
        device_name: identity.device_name.clone(),
        pubkey_b64,
        tcp_port,
        os: current_os_label().into(),
        arch: std::env::consts::ARCH.into(),
        has_password: identity.access_password_hash.is_some(),
        allow_approval: identity.allow_approval,
        ts_secs: Utc::now().timestamp(),
        sig_b64: String::new(),
    };
    let payload = beacon_sign_payload(&beacon);
    beacon.sig_b64 = identity.sign_b64(payload.as_bytes()).ok()?;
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

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let o = ip.octets();
    // Private RFC1918 + CGNAT / Tailscale 100.64.0.0/10
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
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
    let mut found: HashMap<String, DiscoveredPeer> = HashMap::new();
    let mut buf = [0u8; 2048];
    while std::time::Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some(peer) = parse_verified_beacon(&buf[..n], src, my_device_id) {
                    found.insert(peer.device_id.clone(), peer);
                }
            }
            Err(_) => continue,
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
    if b.version != 1 || b.device_id == ignore_device_id || b.tcp_port == 0 {
        return None;
    }
    let now_secs = Utc::now().timestamp();
    if (now_secs - b.ts_secs).abs() > BEACON_MAX_SKEW_SECS {
        return None;
    }
    let payload = beacon_sign_payload(&b);
    verify_ed25519_sig(&b.pubkey_b64, payload.as_bytes(), &b.sig_b64).ok()?;

    let lan_endpoint = format!("{}:{}", src.ip(), b.tcp_port);
    let fp = pubkey_fingerprint(&b.pubkey_b64);
    Some(DiscoveredPeer {
        device_id: b.device_id,
        device_name: b.device_name,
        pubkey_b64: b.pubkey_b64,
        fingerprint: fp,
        os: b.os,
        arch: b.arch,
        lan_addrs: vec![lan_endpoint],
        via_lan: true,
        via_relay: false,
        has_password: b.has_password,
        allow_approval: b.allow_approval,
        is_trusted: false,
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
    inner: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
}

impl LanPeerCache {
    pub fn upsert(&self, peer: DiscoveredPeer) {
        if let Ok(mut guard) = self.inner.write() {
            guard.insert(peer.device_id.clone(), peer);
        }
    }

    pub fn snapshot(&self) -> Vec<DiscoveredPeer> {
        let now = Utc::now().timestamp_millis();
        let Ok(mut guard) = self.inner.write() else {
            return Vec::new();
        };
        guard.retain(|_, p| now - p.last_seen_ms <= BEACON_TTL_MS);
        guard.values().cloned().collect()
    }
}

/// Merges LAN-discovered peers and Relay-discovered peers into a single deduplicated list,
/// marking `is_trusted` against the local trusted peers list.
pub fn merge_discovered_peers(
    lan_peers: Vec<DiscoveredPeer>,
    relay_peers: Vec<DiscoveredPeer>,
    trusted_pubkeys: &HashSet<String>,
) -> Vec<DiscoveredPeer> {
    let mut map: HashMap<String, DiscoveredPeer> = HashMap::new();

    for mut p in relay_peers {
        p.is_trusted = trusted_pubkeys.contains(&p.pubkey_b64);
        map.insert(p.device_id.clone(), p);
    }

    for mut p in lan_peers {
        p.is_trusted = trusted_pubkeys.contains(&p.pubkey_b64);
        if let Some(existing) = map.get_mut(&p.device_id) {
            existing.via_lan = true;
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
            map.insert(p.device_id.clone(), p);
        }
    }

    let mut list: Vec<DiscoveredPeer> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.via_lan
            .cmp(&a.via_lan)
            .then_with(|| a.device_name.to_lowercase().cmp(&b.device_name.to_lowercase()))
    });
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::identity::load_or_create_identity_at;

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

        let mut relay_peer = parsed.clone();
        relay_peer.via_lan = false;
        relay_peer.via_relay = true;
        relay_peer.lan_addrs = vec!["10.0.0.5:21118".into()];

        let mut trusted = HashSet::new();
        trusted.insert(id.pubkey_b64().unwrap());

        let merged = merge_discovered_peers(vec![parsed], vec![relay_peer], &trusted);
        assert_eq!(merged.len(), 1);
        assert!(merged[0].via_lan);
        assert!(merged[0].via_relay);
        assert!(merged[0].is_trusted);
        assert_eq!(merged[0].lan_addrs[0], "192.168.31.117:21118");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
