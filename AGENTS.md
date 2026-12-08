# `Bastion` Repository Rules (`AGENTS.md`)

**Bastion** is a fast, local-first, zero-subscription native **SSH + SFTP + Port Forwarding Workbench** for macOS, combining a pure-Rust multiplexed SSH/SFTP/Tunnel/PTY engine (`bastion-core` + `bastion-cli`) with a native Tauri 2 + React 19 + GPU `xterm.js` desktop app.

## Product Core Capabilities

1. **GPU Terminal & Local Shell**: Multi-tab + split-pane `xterm.js` (WebGL/Canvas) terminals with `⌘F` search, 4 built-in themes (`Graphite`, `Porcelain`, `Tokyo Night`, `Nord`), plus instant native local login shell (`portable-pty`) usable without configuring any remote host.
2. **Multiplexed SSH Transport (`russh`)**: Direct and `ProxyJump` connections, auto-parsed `~/.ssh/config` (including recursive `Include` globs), `ssh-agent` + private key + password auth, strict `~/.ssh/known_hosts` TOFU verification & hard MITM mismatch rejection, and macOS Keychain secret storage (zero plaintext passwords on disk).
3. **Integrated SFTP & Inline Remote Editor (`russh-sftp`)**: Docked file browser multiplexed over the active SSH connection with breadcrumbs, streaming upload/download progress, mkdir/rename/delete/chmod, and a built-in `⌘S` remote config/code editor.
4. **Visual Port Forwarding (`-L` / `-R` / `-D`)**: Local port forward, Remote reverse forward, and Dynamic SOCKS5 proxy multiplexed over the same SSH connection with live connection/byte counters, auto-start per host, and 1-click local browser launch.
5. **Zero-Agent Server Telemetry & Command Snippets**: Lightweight POSIX `/proc`/`sysctl` probe displaying CPU, memory, disk, load, uptime, and RTT in a 26px micro-bar, alongside grouped reusable command snippets and a `⌘K` Quick Connect command palette.

## Repository Layout

- `Cargo.toml` — Rust workspace root (`crates/bastion-core`, `crates/bastion-cli`; excludes `apps/desktop/src-tauri`).
- `crates/bastion-core/src/` — Pure-Rust SSH/SFTP/Tunnel/PTY engine (`lib.rs`, `vault.rs`, `ssh_config.rs`, `keychain.rs`, `known_hosts.rs`, `local_pty.rs`, `test_server.rs`, `ssh/{mod,client,sftp,tunnel,telemetry}.rs`).
- `crates/bastion-cli/src/main.rs` — Companion CLI (`hosts`, `add`, `remove`, `ssh`, `exec`, `sftp`, `tunnel`, `keys`, `snippets`).
- `apps/desktop/src/` — React 19 + TypeScript + Vite desktop UI (`App.tsx`, `api.ts`, `types.ts`, `demoData.ts`, `styles.css`, `components/{TerminalPane,SftpBrowser,TunnelsPanel,SnippetsDrawer,HostsDashboard,Modals}.tsx`).
- `apps/desktop/src-tauri/src/` — Tauri 2 native backend (`main.rs`, `lib.rs`, `commands.rs`, `tray.rs`).
- `e2e/` — Opaque-box E2E suite driven by `e2e/run_e2e.sh` (Tier 1 real CLI + in-process SSH/SFTP server; Tier 2 Playwright Chromium desktop UI verification).
- `packaging/` — Homebrew Formula (`packaging/homebrew/bastion.rb`), Cask (`packaging/homebrew/Casks/bastion.rb`), and direct-first installer (`packaging/install.sh`).
- `docs/ARCHITECTURE.md` — System architecture & security model.

## Non-Negotiable Invariants

1. **Direct-first networking**: Local HTTP/scripts must connect directly without implicitly inheriting proxy env vars (`http_proxy`, `https_proxy`, `all_proxy`).
2. **Local-first & zero telemetry**: No cloud accounts, no subscriptions, no phone-home telemetry, and no silent outbound network calls.
3. **Strict security boundaries**: Preserve `0700`/`0600` vault permissions, symlink refusal, zero plaintext passwords in JSON (macOS Keychain via `security -i` stdin `-X`), strict `known_hosts` TOFU verification, and hard rejection of host key mismatches.
4. **Restrained UI copy (`apps/desktop/src/`)**: Follow native macOS product restraint. No parenthetical explanations or bilingual annotations in titles, labels, tabs, or buttons; no redundant subtitles under self-evident controls; no implementation jargon or marketing slogans in UI chrome; use `·` for compact metrics/counts.
5. **Isolated verification**: Never mutate the user's real `~/.config/bastion`, `~/.ssh/config`, `~/.ssh/known_hosts`, or Git refs during tests. Always use isolated `HOME` and verify `git HEAD` and tags remain untouched.

## Standard Verification Commands

```bash
# Rust core & CLI
CARGO_INCREMENTAL=0 cargo clippy --workspace --all-targets -- -D warnings
CARGO_INCREMENTAL=0 cargo test --workspace
CARGO_INCREMENTAL=0 cargo build -p bastion-cli

# Desktop frontend
pnpm --dir apps/desktop run build

# Desktop Tauri backend (macOS; requires built bastion CLI sidecar)
CARGO_TARGET_DIR="$(pwd)/apps/desktop/src-tauri/target" BASTION_CLI_BIN="$(pwd)/target/debug/bastion" \
  cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --features custom-protocol --all-targets -- -D warnings
CARGO_TARGET_DIR="$(pwd)/apps/desktop/src-tauri/target" BASTION_CLI_BIN="$(pwd)/target/debug/bastion" \
  cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# Opaque-box E2E suite (real SSH/SFTP server + Playwright Chromium UI)
bash e2e/run_e2e.sh --dry-run --strict-local
bash e2e/run_e2e.sh --tier all --strict-local --verbose

# Packaging syntax checks
ruby -c packaging/homebrew/bastion.rb
ruby -c packaging/homebrew/Casks/bastion.rb
sh -n packaging/install.sh
```
