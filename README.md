# Bastion

A fast, local-first, zero-subscription native **SSH + SFTP + Remote Desktop + Peer-to-Peer + Port Forwarding Workbench** for macOS, built with pure Rust (`bastion-core` + `bastion-cli`), a native macOS Swift `BastionStream` agent, Tauri 2, React 19, and GPU-accelerated `xterm.js`.

## Highlights

- **GPU Terminal & Local Shell**: Multi-tab `xterm.js` (WebGL with automatic Canvas fallback), `⌘F` scrollback search, side-by-side split panes without dropping terminal state, and instant native local login shells (`portable-pty`).
- **Multiplexed SSH (`russh`)**: Auto-imports `~/.ssh/config` (including recursive `Include` globs), supports `ProxyJump`, `ssh-agent`, private keys, and optional macOS Keychain passwords with strict `~/.ssh/known_hosts` TOFU & MITM protection.
- **Docked SFTP Browser & Inline Remote Editor (`russh-sftp`)**: Browse, upload, download with live progress, mkdir/rename/delete/chmod, and edit remote files directly with `⌘S`.
- **Visual Port Forwarding (`-L` / `-R` / `-D`)**: Start/stop Local, Remote, and Dynamic SOCKS5 tunnels multiplexed over the active SSH connection with live connection/byte counters and 1-click `localhost` launch.
- **Remote Desktop (RDP, VNC & BastionStream)**: Pure-Rust RDP (`ironrdp`) and VNC (`vnc-rs`) clients with tunnel-scoped TLS certificate TOFU pinning, plus native macOS **BastionStream** H.264/HEVC capture (`agents/bastion-stream-macos/main.swift` via `ScreenCaptureKit` + `VideoToolbox` over AES-256-GCM) streamed to a WebCodecs + `OffscreenCanvas` Web Worker over an authenticated loopback WebSocket.
- **Peer-to-Peer Remote Access & Self-Hosted Relay**: Signed LAN UDP beacons, Tailscale peer discovery, parallel RTT route racing, interactive macOS host approval, and a zero-trust self-hosted `bastion relay` server with **v2 Ed25519-signed Challenge + TOFU pinning** and optional invite-code or GitHub Device Flow login.
- **Zero-Agent Telemetry & Command Snippets**: Live CPU, RAM, Disk, Load, Uptime, and RTT micro-bar plus grouped command snippets and `⌘K` Quick Connect.
- **Signed Auto-Updates & Companion CLI (`bastion`)**: Direct-first GitHub Releases auto-updater (`updater.rs`, Minisign-verified) and companion CLI (`hosts`, `add`, `remove`, `ssh`, `exec`, `sftp`, `tunnel`, `keys`, `snippets`, `relay`).

## Network & Privacy Boundaries

Bastion is local-first with zero analytics, zero telemetry, and zero mandatory cloud accounts. Outbound network requests occur strictly for explicit, user-initiated features:

- Remote SSH, SFTP, RDP, VNC, and Peer connections initiated by the user.
- Optional in-app update checks against GitHub Releases `latest.json` (`apps/desktop/src-tauri/src/updater.rs`, direct-first with system-proxy fallback and mandatory Minisign signature verification).
- Optional user-configured self-hosted `bastion relay` servers (authenticated with Relay v2 Ed25519 signatures + TOFU pinning) and optional GitHub Device Flow OAuth login when signing into a relay account.

## Installation

```bash
# Direct-first CLI installer (macOS arm64/x86_64, Linux x86_64/arm64)
sh packaging/install.sh
```

Homebrew manifests live under `packaging/homebrew/bastion.rb` (CLI Formula for macOS & Linux arm64/x86_64) and `packaging/homebrew/Casks/bastion.rb` (macOS Apple Silicon `Bastion.app` Cask). Release SHA256 checksums are generated automatically by `.github/workflows/release.yml` (`homebrew-sha256.txt`).

## Development & Verification

```bash
# Build & test Rust core + CLI
CARGO_INCREMENTAL=0 cargo clippy --locked --workspace --all-targets -- -D warnings
CARGO_INCREMENTAL=0 cargo test --locked --workspace
CARGO_INCREMENTAL=0 cargo build --locked -p bastion-cli

# Typecheck macOS Swift BastionStream agent (macOS)
swiftc -typecheck -parse-as-library -target arm64-apple-macosx13.0 \
  agents/bastion-stream-macos/main.swift \
  -framework ScreenCaptureKit -framework VideoToolbox -framework CoreMedia \
  -framework CoreVideo -framework CoreGraphics -framework AppKit \
  -framework ApplicationServices -framework CryptoKit -framework IOKit

# Build desktop frontend (production build)
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop run build

# Tauri 2 backend lint & tests (macOS; auto-discovers custom Cargo target-dir)
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
CARGO_TARGET_DIR="$(pwd)/apps/desktop/src-tauri/target" BASTION_CLI_BIN="${TARGET_DIR}/debug/bastion" \
  cargo clippy --locked --manifest-path apps/desktop/src-tauri/Cargo.toml --features custom-protocol --all-targets -- -D warnings
CARGO_TARGET_DIR="$(pwd)/apps/desktop/src-tauri/target" BASTION_CLI_BIN="${TARGET_DIR}/debug/bastion" \
  cargo test --locked --manifest-path apps/desktop/src-tauri/Cargo.toml --features custom-protocol

# Opaque-box E2E tests (auto-discovers BASTION_BIN via target/, $CARGO_TARGET_DIR, or cargo metadata)
bash e2e/run_e2e.sh --tier 1 --strict-local --verbose
VITE_DEMO_MODE=1 pnpm --dir apps/desktop run build
bash e2e/run_e2e.sh --tier all --strict-local --verbose
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full system architecture and security model.
