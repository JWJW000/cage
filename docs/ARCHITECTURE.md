# Bastion Architecture

Bastion is a native macOS SSH, SFTP, and Port Forwarding workbench built around a single multiplexed pure-Rust core (`bastion-core`) shared by both the desktop app (`bastion-desktop`) and CLI (`bastion`).

## Layered Architecture

```mermaid
flowchart LR
    UI["React 19 + xterm.js WebGL UI"] -->|"Tauri IPC + Event Stream"| Tauri["Tauri 2 Backend (bastion-desktop)"]
    CLI["bastion CLI"] --> Core["bastion-core (Pure Rust)"]
    Tauri --> Core
    Core --> SSH["russh 0.66 Multiplexed SSH"]
    Core --> SFTP["russh-sftp 4.0 SFTP Client"]
    Core --> Tunnels["Local -L / Remote -R / SOCKS5 -D"]
    Core --> PTY["portable-pty Local Login Shell"]
    Core --> Store["Vault (0600) + macOS Keychain + ~/.ssh"]
```

## Single-Connection Multiplexing

Every SSH tab holds one authenticated `ConnectedSshSession` (`Arc<Mutex<russh::client::Handle>>`) over which Bastion multiplexes:

1. **Interactive PTY Shell**: `xterm-256color` channel streaming lossless base64 chunks to `xterm.js` via `bastion://term-data` and resize events via `terminal_resize`.
2. **SFTP File Browser & Inline Editor**: Lazily opened cached `SftpSession` over a dedicated `sftp` subsystem channel on the same SSH transport (no second handshake or re-auth).
3. **Port Forwarding (`-L` / `-R` / `-D`)**: Managed by `TunnelManager` opening `direct-tcpip` channels or accepting `forwarded-tcpip` callbacks on the same session, with per-tunnel active connection and byte counters.
4. **Zero-Agent Telemetry**: Periodic 5-second timeout `exec` channel running a read-only POSIX probe (`/proc` on Linux, `sysctl`/`vm_stat` on macOS) and measuring RTT.

## Security Model

- **Strict Host Key Verification (TOFU + MITM Block)**: Every connection checks `~/.ssh/known_hosts` via `russh::keys::known_hosts`. Unknown keys return a structured `HOST_KEY_UNKNOWN` SHA-256 prompt; changed keys return a hard `HOST_KEY_MISMATCH` rejection that cannot be silently bypassed.
- **Zero Plaintext Passwords on Disk**: `~/.config/bastion/vault.json` stores only host metadata and `has_saved_password` flags using atomic temp-file writes (`0700` dir, `0600` file, symlink refusal). Optional passwords are stored exclusively in macOS Keychain via `/usr/bin/security -i` stdin with hex encoding (`-X`) so secrets never appear in process `argv`.
- **Local-First & Zero Telemetry**: Zero cloud sync accounts, zero outbound analytics, and direct-first local execution.
