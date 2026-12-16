# Bastion Architecture

Bastion is a native macOS SSH, SFTP, Remote Desktop, Peer-to-Peer, and Port Forwarding workbench built around a single pure-Rust engine (`bastion-core`) shared by the Tauri 2 desktop app (`bastion-desktop`), the companion CLI (`bastion`, including `bastion relay`), and a native macOS Swift capture agent (`bastion-stream`).

## Layered Architecture

```mermaid
flowchart LR
    UI["React 19 + xterm.js WebGL UI"] -->|"Tauri IPC + Events"| Tauri["Tauri 2 Backend (commands, tray, updater)"]
    UI -->|"OffscreenCanvas + Control"| Worker["Web Worker (WebCodecs Decoder)"]
    Worker <-->|"Authenticated Loopback WS (127.0.0.1)"| WS["desktop/ws_bridge.rs"]
    CLI["bastion CLI & Relay"] --> Core["bastion-core (Pure Rust)"]
    Tauri --> Core
    Core --> SSH["ssh/ (russh 0.66, SFTP, -L/-R/-D Tunnels, Telemetry)"]
    Core --> Desktop["desktop/ (RDP ironrdp, VNC vnc-rs, BastionStream)"]
    Desktop --> WS
    Desktop <-->|"AES-256-GCM Loopback/Tunnel"| Swift["agents/bastion-stream-macos (ScreenCaptureKit + VideoToolbox)"]
    Core --> Peer["peer/ (LAN/Tailscale Discovery, RTT Race, Host, Relay v2)"]
    Core --> PTY["local_pty (portable-pty)"]
    Core --> Store["vault (0600) + macOS Keychain + known_hosts + known_rdp_certs"]
```

## 1. Single-Connection SSH Multiplexing

Every SSH tab holds one authenticated `ConnectedSshSession` (`Arc<Mutex<russh::client::Handle>>`) over which Bastion multiplexes:

1. **Interactive PTY Shell**: `xterm-256color` channel streaming lossless base64 chunks to `xterm.js` via `bastion://term-data` and resize events via `terminal_resize`.
2. **SFTP File Browser & Inline Editor**: Lazily opened cached `SftpSession` over a dedicated `sftp` subsystem channel on the same SSH transport (no second handshake or re-auth), with streaming transfers and safe POSIX-validated search.
3. **Port Forwarding (`-L` / `-R` / `-D`)**: Managed by `TunnelManager` opening `direct-tcpip` channels or accepting `forwarded-tcpip` callbacks on the same session, with per-tunnel active connection and byte counters and clean shutdown.
4. **Zero-Agent Telemetry**: Periodic 5-second timeout `exec` channel running a read-only POSIX probe (`/proc` on Linux, `sysctl`/`vm_stat` on macOS) and measuring RTT.

## 2. Remote Desktop & Streaming Pipeline (RDP, VNC, BastionStream)

`crates/bastion-core/src/desktop/` provides unified session management across three protocols:

- **RDP (`desktop/rdp.rs`)**: Pure-Rust `ironrdp` client supporting NLA/TLS, clipboard sync, disjoint dirty-rect updates, and tunnel-scoped server certificate TOFU pinning (`desktop/certs.rs` -> `known_rdp_certs.json`).
- **VNC (`desktop/vnc.rs`)**: Pure-Rust `vnc-rs` client with non-blocking desktop resize, pointer coalescing, and downgrade protection (refusing `SecurityType::None` when credentials are configured).
- **BastionStream (`desktop/stream.rs` + `agents/bastion-stream-macos/main.swift`)**: Native macOS high-framerate H.264/HEVC capture agent built with `ScreenCaptureKit`, `VideoToolbox`, `CoreGraphics`/`ApplicationServices`, `IOKit` display power guard, and `CryptoKit` AES-256-GCM transport encryption. Compiled into `apps/desktop/src-tauri/binaries/bastion-stream-*` by `apps/desktop/src-tauri/build.rs`. Binds loopback (`BASTION_STREAM_BIND=127.0.0.1`) in SSH-tunneled and Peer host modes so the raw stream port is never exposed to untrusted networks.
- **Authenticated Loopback WebSocket & Web Worker Decode (`desktop/ws_bridge.rs` + `apps/desktop/src/workers/desktopDecoder.worker.ts`)**:
  - On desktop session start, `ws_bridge.rs` binds an ephemeral pure-Rust RFC 6455 WebSocket server on `127.0.0.1:0` protected by a per-session 256-bit random token (constant-time verified) and emits control frame `FRAME_TYPE_WS_URL (0x0A)` over the initial Tauri channel.
  - `RemoteDesktopPane.tsx` connects `desktopDecoder.worker.ts` directly to the loopback WebSocket, decoding H.264/HEVC via WebCodecs `VideoDecoder` and rendering onto an `OffscreenCanvas` with 1-slot `requestAnimationFrame` coalescing (bypassing Tauri IPC serialization overhead on the hot video path).
  - The worker sends real post-decode binary ACK frames back over the WebSocket (`TAG_FRAME_ACK`) so the Swift encoder's ABR controller reacts to true end-to-end decode latency. Demo mode and integration tests fall back seamlessly to the Tauri `Channel` / main-thread path.

## 3. Peer-to-Peer Remote Access & Self-Hosted Relay

`crates/bastion-core/src/peer/` enables direct and relayed remote access between Bastion devices:

- **Discovery (`peer/discovery.rs`)**: Combines signed LAN UDP discovery beacons (`SignedLanBeacon`) and Tailscale peer discovery, keyed by `(device_id, pubkey_b64)` with bounded cache entries to prevent spoofing and memory exhaustion.
- **Route Racing & E2E Encryption (`peer/client.rs`, `peer/protocol.rs`, `peer/identity.rs`)**: Races direct LAN, Tailscale, and Relay routes by RTT and establishes an end-to-end X25519 + Ed25519 authenticated encrypted session.
- **macOS Host Mode (`peer/host.rs`)**: Manages incoming connection approval dialogs, local signing helper setup (passing secrets via `/usr/bin/security -i` stdin rather than process argv), loopback `BastionStream` spawning, and automatic cleanup on disconnect.
- **Self-Hosted Relay (`bastion relay`, `peer/relay.rs`)**:
  - Maintains a persistent Ed25519 relay server identity (`0600` key file with symlink refusal).
  - Performs a **v2 Ed25519-signed `Challenge` handshake** binding `(version, nonce, server_x25519_pub)` and keys HKDF/AEAD to both ephemeral X25519 public keys and the challenge nonce.
  - Clients verify the relay signature and pin `relay_pubkey_b64` per relay address in `peer_identity.json` (`pinned_relays`), hard-rejecting any subsequent key mismatch as a MITM attempt.
  - Supports invite-token registration and optional GitHub Device Flow login bound to immutable `gh:<github_id>` identities; relay accounts store device public keys and attestations, never plaintext trust private keys.

## 4. In-App Updater, Build & Release Pipeline

- **Updater (`apps/desktop/src-tauri/src/updater.rs`)**: Queries GitHub Releases `latest.json` direct-first (`no_proxy`) with automatic system-proxy fallback on transport failures, enforces Tauri Minisign signature verification against the embedded public key, guards installs with a single-flight `AtomicBool`, and tears down all active PTY/SSH/Desktop/Peer sessions before restarting.
- **Release & CI Automation (`.github/workflows/{ci,release}.yml`)**:
  - Root `Cargo.toml` and `apps/desktop/src-tauri/Cargo.toml` both define `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 4`, `strip = true`).
  - Release tags pass a `preflight` job verifying all 6 version manifests match `vX.Y.Z`, rejecting all-zero Homebrew SHA256s, enforcing `TAURI_SIGNING_PRIVATE_KEY`, and running `cargo clippy --locked`, `cargo test --locked`, and `pnpm run build`.
  - CLI archives are built for macOS (`aarch64`/`x86_64`) and Linux (`x86_64`/`aarch64`). macOS desktop builds support Apple Developer ID signing + Hardened Runtime + `xcrun notarytool` + `xcrun stapler`, strictly require `Bastion.app.tar.gz.sig` and `latest.json`, and compute final SHA256 checksums (`homebrew-sha256.txt`) and rendered Homebrew manifests in `publish-release`.
- **E2E Tooling (`e2e/run_e2e.sh`, `e2e/lib/env.py`)**: Resolves `BASTION_BIN` automatically across `target/`, `$CARGO_TARGET_DIR`, and `cargo metadata --no-deps --format-version 1` (`target_directory`), so custom Cargo `build.target-dir` setups work without manual overrides.

## 5. Security & Network Boundaries

- **Strict TOFU + Hard MITM Block**: SSH (`~/.ssh/known_hosts`), RDP (`known_rdp_certs.json`, scoped by tunnel/host/port), and Relay v2 (`peer_identity.json` `pinned_relays`) all enforce explicit trust-on-first-use and hard-reject key/certificate mismatches without silent bypass.
- **Zero Plaintext Passwords on Disk**: `~/.config/bastion/vault.json` and `peer_identity.json` use atomic temp-file writes (`0700` dir, `0600` file, symlink refusal, fail-closed `.corrupt.<ts>` backup on parse failure). Optional secrets are stored exclusively in macOS Keychain via `/usr/bin/security -i` stdin with hex encoding (`-X`) so secrets never appear in `argv`.
- **Local-First & Zero Telemetry vs Opt-In Outbound Traffic**: Bastion collects zero telemetry and requires no cloud account. Outbound internet traffic is initiated exclusively by explicit user actions: connecting to user-chosen SSH/SFTP/RDP/VNC/Peer targets, checking for signed releases via `updater.rs`, or connecting/signing into a user-configured self-hosted `bastion relay` (including optional GitHub Device Flow login).
