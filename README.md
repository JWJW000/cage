# `cage` — Runtime Guardian & Dev Control Plane for the Vibe-Coding Era

**Zero telemetry. Zero cloud account. Zero kernel extensions.**  
`cage` pairs a **1.9 MB open-source Rust CLI & interactive TUI** (MIT) with a **native Tauri 2 menubar desktop app** so developers can control everything AI coding agents and local dev servers do on their machine.

> **Mole** cleans static disk clutter. **`cage`** guards your live runtime: rogue agent commands, hidden telemetry, leaked credentials, runaway token spend, zombie dev ports, and cross-IDE MCP bloat.

---

## Core Capabilities

| Command | What It Does |
| :--- | :--- |
| **`cage status`** | One-screen executive snapshot: listening dev ports, active AI/MCP processes, 7d/30d token spend, and runtime security grade. |
| **`cage ports`** | Inspect every listening dev server with PORT, PID, framework (`Next.js`, `Vite`, `Python`, `Chrome DevTools`, `MCP`, etc.), RAM, and Git repo. Safely free ports (`--kill <port> --dry-run` first, graceful `SIGTERM → SIGKILL`). |
| **`cage cost`** | 100% offline, zero-API-key token & USD spend analyzer for local **Claude Code** (`~/.claude/projects`) and **Codex CLI** (`~/.codex/sessions`), with streaming-chunk deduplication, cache-read savings, and breakdown by model/project/day. |
| **`cage audit`** | Scans credential permissions (`~/.ssh`, `~/.aws`, `~/.claude.json`, `.env` vs `.gitignore`), audits installed MCP servers across Claude Code / Codex / Cursor / Antigravity, flags AI telemetry connections (PostHog/Sentry/etc.), and checks Docker. |
| **`cage mcp`** | Unified MCP manager across Claude Code, Codex CLI, Cursor, and Antigravity: `list`, lossless `disable` / `enable` (save context tokens with automatic backup), and additive `sync --from claude --to cursor --dry-run`. |
| **`cage guard`** | Zero-kernel-extension active guardrail: `check "<cmd>"`, native Claude Code `PreToolUse` hook (`cage guard hook`), and backup-safe `install --dry-run`. |
| **`cage tui`** | Interactive `ratatui` multi-tab dashboard (`Overview` / `Ports` / `Cost` / `Audit`) with live refresh and confirm-before-kill modal. |

---

## Install & Run

### 1. Open-Source CLI + TUI (MIT)

```bash
# Homebrew (once GitHub Releases are published via .github/workflows/release.yml)
brew install JWJW000/tap/cage

# Or build directly from source
cargo build --release -p cage-cli
./target/release/cage status
./target/release/cage mcp list
./target/release/cage cost --by-project
./target/release/cage tui
```

### 2. Native Tauri 2 Menubar Desktop App (`apps/desktop`)

```bash
cd apps/desktop
pnpm install
pnpm run build

# Build native macOS desktop binary (directly embeds crates/cage-core)
cd src-tauri && cargo build --release
```

---

## Open-Core Repository Layout

```text
├── crates/
│   ├── cage-core/               # MIT Rust core library (ports, cost, audit, mcp, guard)
│   └── cage-cli/                # MIT single-binary CLI & ratatui TUI (~1.9 MB release)
├── apps/
│   └── desktop/                 # Tauri 2 menubar desktop app (React + TS + Creem License API)
├── packaging/
│   ├── homebrew/cage.rb         # Homebrew Formula template
│   └── install.sh               # Curl one-liner installer
├── .github/workflows/
│   ├── ci.yml                   # Cross-OS Rust tests, Clippy & Desktop UI build
│   └── release.yml              # Tagged macOS/Linux release tarballs + SHA256SUMS
└── docs/ARCHITECTURE.md         # Open-Core + $9/$19 Creem monetization blueprint
```
