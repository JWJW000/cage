# Bastion

A fast, local-first, zero-subscription native **SSH + SFTP + Port Forwarding Workbench** for macOS, built with Rust (`russh` + `russh-sftp` + `portable-pty`), Tauri 2, React 19, and GPU-accelerated `xterm.js`.

## Highlights

- **GPU Terminal & Split Panes**: Multi-tab `xterm.js` (WebGL with automatic Canvas fallback), `⌘F` scrollback search, side-by-side split panes without dropping terminal state, and instant local login shells (`⌘T`).
- **Real Multiplexed SSH (`russh`)**: Auto-imports `~/.ssh/config` (including recursive `Include` globs), supports `ProxyJump`, `ssh-agent`, private keys, and optional macOS Keychain passwords with strict `~/.ssh/known_hosts` TOFU & MITM protection.
- **Docked SFTP Browser & Inline Remote Editor**: Browse, upload, download with live progress, mkdir/rename/delete, and edit remote configs directly with `⌘S`.
- **Visual Port Forwarding (`-L` / `-R` / `-D`)**: Start/stop Local, Remote, and Dynamic SOCKS5 tunnels multiplexed over the active SSH connection with live traffic counters and 1-click `localhost` launch.
- **Zero-Agent Telemetry & Command Snippets**: Live CPU, RAM, Disk, Load, Uptime, and RTT micro-bar plus grouped command snippets and `⌘K` Quick Connect.
- **Companion CLI (`bastion`)**: `bastion hosts`, `bastion add`, `bastion ssh`, `bastion exec`, `bastion sftp ls|cat|get|put`, `bastion tunnel -L|-R|-D`.

## Development

```bash
# Build & test Rust core + CLI
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p bastion-cli

# Build desktop frontend
pnpm --dir apps/desktop install
pnpm --dir apps/desktop run build

# Run opaque-box E2E tests (real SSH/SFTP server + Playwright Chromium)
bash e2e/run_e2e.sh --tier all --strict-local --verbose
```
