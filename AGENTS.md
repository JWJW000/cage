# `Bastion` Repository Rules (`AGENTS.md`)

**Bastion** is a fast, local-first, zero-subscription native **SSH + SFTP + Remote Desktop + Peer-to-Peer + Port Forwarding Workbench** for macOS, combining a pure-Rust engine (`bastion-core` + `bastion-cli`), a native macOS Swift `BastionStream` capture agent, and a Tauri 2 + React 19 + GPU `xterm.js` desktop app.

## Product Core Capabilities

1. **GPU Terminal & Local Shell**: Multi-tab + split-pane `xterm.js` (WebGL/Canvas) terminals with `⌘F` search, 4 built-in themes (`Graphite`, `Porcelain`, `Tokyo Night`, `Nord`), plus instant native local login shell (`portable-pty`) usable without configuring any remote host.
2. **Multiplexed SSH Transport (`russh`)**: Direct and `ProxyJump` connections, auto-parsed `~/.ssh/config` (including recursive `Include` globs), `ssh-agent` + private key + password auth, strict `~/.ssh/known_hosts` TOFU verification & hard MITM mismatch rejection, and macOS Keychain secret storage (zero plaintext passwords on disk).
3. **Integrated SFTP & Inline Remote Editor (`russh-sftp`)**: Docked file browser multiplexed over the active SSH connection with breadcrumbs, streaming upload/download progress, mkdir/rename/delete/chmod, and a built-in `⌘S` remote config/code editor.
4. **Visual Port Forwarding (`-L` / `-R` / `-D`)**: Local port forward, Remote reverse forward, and Dynamic SOCKS5 proxy multiplexed over the same SSH connection with live connection/byte counters, auto-start per host, and 1-click local browser launch.
5. **Zero-Agent Server Telemetry & Command Snippets**: Lightweight POSIX `/proc`/`sysctl` probe displaying CPU, memory, disk, load, uptime, and RTT in a 26px micro-bar, alongside grouped reusable command snippets and a `⌘K` Quick Connect command palette.
6. **Remote Desktop (RDP, VNC & BastionStream)**: Pure-Rust RDP (`ironrdp`) and VNC (`vnc-rs`) clients with tunnel-scoped TLS certificate TOFU pinning (`known_rdp_certs.json`), plus native macOS **BastionStream** H.264/HEVC streaming (`agents/bastion-stream-macos/main.swift` via `ScreenCaptureKit` + `VideoToolbox` over AES-256-GCM) delivered over a per-session authenticated loopback WebSocket (`desktop/ws_bridge.rs`) to a WebCodecs + `OffscreenCanvas` Web Worker (`apps/desktop/src/workers/desktopDecoder.worker.ts`) with real post-decode E2E ACKs.
7. **Peer-to-Peer Remote Access & Self-Hosted Relay**: Signed LAN UDP beacons, Tailscale peer discovery, parallel RTT route racing (LAN / Tailscale / Relay), interactive macOS host approval (`peer/host.rs`), and a self-hosted `bastion relay` server (`peer/relay.rs`) with **v2 Ed25519-signed Challenge + client-side TOFU relay key pinning** (`pinned_relays`) and optional invite-code or GitHub Device Flow account sign-in (zero server-held plaintext trust private keys).

## Repository Layout

- `Cargo.toml` — Rust workspace root (`crates/bastion-core`, `crates/bastion-cli`; excludes `apps/desktop/src-tauri`) with `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 4`, `strip = true`).
- `crates/bastion-core/src/` — Pure-Rust engine:
  - Core & storage: `lib.rs`, `vault.rs`, `ssh_config.rs`, `keychain.rs`, `known_hosts.rs`, `local_pty.rs`, `test_server.rs`.
  - SSH subsystem: `ssh/{mod,client,sftp,tunnel,telemetry}.rs`.
  - Remote Desktop subsystem (optional `desktop` feature enabled by `bastion-desktop`, excluded from lean `bastion-cli`): `desktop/{mod,stream,rdp,vnc,transport,certs,keymap,ws_bridge}.rs`.
  - Peer-to-Peer & Relay subsystem: `peer/{mod,client,discovery,host,identity,protocol,relay}.rs`.
- `crates/bastion-cli/src/main.rs` — Companion CLI (`hosts`, `add`, `remove`, `ssh`, `exec`, `sftp`, `tunnel`, `keys`, `snippets`, `relay`, hidden `test-server`).
- `agents/bastion-stream-macos/main.swift` — Native macOS `ScreenCaptureKit` + `VideoToolbox` H.264/HEVC streaming agent compiled into `apps/desktop/src-tauri/binaries/bastion-stream-*` by `apps/desktop/src-tauri/build.rs`.
- `apps/desktop/src/` — React 19 + TypeScript + Vite desktop UI (`App.tsx`, `api.ts`, `types.ts`, `demoData.ts`, `styles.css`, `workers/desktopDecoder.worker.ts`, `components/{TerminalPane,SftpBrowser,TunnelsPanel,SnippetsDrawer,HostsDashboard,RemoteDesktopPane,PeerDevicesView,Modals}.tsx`, `components/ui/`).
- `apps/desktop/src-tauri/src/` — Tauri 2 native backend (`main.rs`, `lib.rs`, `commands.rs`, `tray.rs`, `updater.rs`).
- `e2e/` — 2-tier opaque-box E2E suite driven by `e2e/run_e2e.sh` and `e2e/lib/{env,browser}.py` (Tier 1: `test_tier1_ssh_cli.py` real CLI + in-process SSH/SFTP/Tunnel server; Tier 2: `test_tier2_desktop_ui.py` Playwright Chromium UI). Automatically resolves `BASTION_BIN` via `target/`, `$CARGO_TARGET_DIR`, or `cargo metadata --no-deps --format-version 1`.
- `packaging/` — Homebrew Formula (`packaging/homebrew/bastion.rb`, macOS & Linux arm64/x86_64, `conflicts_with cask: "bastion"`), Cask (`packaging/homebrew/Casks/bastion.rb`), and direct-first installer (`packaging/install.sh`).
- `.agents/skills/verify-bastion/SKILL.md` — End-to-end runtime verification skill.
- `docs/ARCHITECTURE.md` — System architecture, streaming pipeline, peer/relay protocol, and security model.

## Non-Negotiable Invariants

1. **Direct-first networking**: Local HTTP/scripts and updater checks must connect directly first without implicitly inheriting proxy env vars (`http_proxy`, `https_proxy`, `all_proxy`).
2. **Local-first & zero telemetry (explicit opt-in network boundaries)**: Zero analytics, zero crash telemetry, zero mandatory cloud accounts, and zero silent background phone-home. Outbound internet requests are strictly limited to explicit user-initiated capabilities:
   - User-initiated SSH, SFTP, RDP, VNC, and Peer connections.
   - Explicit in-app release checks/installs via `apps/desktop/src-tauri/src/updater.rs` against GitHub Releases `latest.json` (direct-first with system-proxy fallback and mandatory Minisign signature verification).
   - Opt-in user-configured `bastion relay` servers (authenticated with Relay v2 Ed25519 signatures + TOFU pinning) and optional GitHub Device Flow OAuth login when signing into a relay account.
3. **Strict security boundaries**: Preserve `0700`/`0600` vault/identity permissions, symlink refusal, fail-closed corrupt-file backups, zero plaintext passwords in JSON (macOS Keychain via `security -i` stdin `-X`), zero server-held plaintext trust private keys on relay servers, strict TOFU + hard MITM mismatch rejection across SSH (`known_hosts`), RDP (`known_rdp_certs.json`), and Relay v2 (`pinned_relays`), and constant-time token authentication on loopback desktop WebSockets.
4. **Restrained UI copy (`apps/desktop/src/`)**: Follow native macOS product restraint. No parenthetical explanations or bilingual annotations in titles, labels, tabs, or buttons; no redundant subtitles under self-evident controls; no implementation jargon or marketing slogans in UI chrome; use `·` for compact metrics/counts.
5. **Isolated verification**: Never mutate the user's real `~/.config/bastion`, `~/.ssh/config`, `~/.ssh/known_hosts`, or Git refs during tests. Always use isolated `HOME` and verify `git HEAD` and tags remain untouched.

## Standard Verification Commands

```bash
# Rust core & CLI (lean CLI + full desktop feature; isolated HOME, direct-first)
CARGO_INCREMENTAL=0 cargo clippy --locked --workspace --all-targets -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
CARGO_INCREMENTAL=0 cargo test --locked --workspace --all-features
CARGO_INCREMENTAL=0 cargo build --locked -p bastion-cli

# macOS Swift BastionStream agent typecheck (macOS)
swiftc -typecheck -parse-as-library -target arm64-apple-macosx13.0 \
  agents/bastion-stream-macos/main.swift \
  -framework ScreenCaptureKit -framework VideoToolbox -framework CoreMedia \
  -framework CoreVideo -framework CoreGraphics -framework AppKit \
  -framework ApplicationServices -framework CryptoKit -framework IOKit

# Desktop frontend (production build)
pnpm --dir apps/desktop run build

# Desktop Tauri backend (macOS; uses cargo metadata to honor custom build.target-dir)
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
CARGO_TARGET_DIR="$(pwd)/apps/desktop/src-tauri/target" BASTION_CLI_BIN="${TARGET_DIR}/debug/bastion" \
  cargo clippy --locked --manifest-path apps/desktop/src-tauri/Cargo.toml --features custom-protocol --all-targets -- -D warnings
CARGO_TARGET_DIR="$(pwd)/apps/desktop/src-tauri/target" BASTION_CLI_BIN="${TARGET_DIR}/debug/bastion" \
  cargo test --locked --manifest-path apps/desktop/src-tauri/Cargo.toml --features custom-protocol

# Opaque-box E2E suite (auto-discovers BASTION_BIN via target/, $CARGO_TARGET_DIR, or cargo metadata)
bash e2e/run_e2e.sh --dry-run --strict-local
bash e2e/run_e2e.sh --tier 1 --strict-local --verbose
VITE_DEMO_MODE=1 pnpm --dir apps/desktop run build
bash e2e/run_e2e.sh --tier all --strict-local --verbose

# Packaging, E2E & CI workflow syntax checks
ruby -c packaging/homebrew/bastion.rb
ruby -c packaging/homebrew/Casks/bastion.rb
sh -n packaging/install.sh
bash -n e2e/run_e2e.sh
python3 -m py_compile e2e/lib/env.py
python3 -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml')); yaml.safe_load(open('.github/workflows/release.yml')); print('YAML OK')"
```
