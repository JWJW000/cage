# `cage` v0.5.0 — Runtime Guardian & Dev Control Plane for Coding Agents

**Zero telemetry. Zero cloud account. Zero kernel extensions. Direct-first networking.**  
`cage` pairs an **open-source Rust CLI & interactive TUI** (MIT) with a **native macOS Tauri 2 + React control plane (`Cage.app`)** so you can monitor, govern, and audit every AI coding agent, MCP server, and local dev process on your machine.

> **v0.5.0 Highlights:** Lightweight menu bar **popover** control center, instant agent attention alerts, safe **orphan** process cleanup, live MCP `tools/list` supply-chain security (Tool **Poisoning**, Tool **Shadowing**, and **SHA256** schema pinning), hook-level secret **DLP**, 16 native offline agent billing parsers + Magpie fallback, live subscription **quotas**, CSV/JSON **export**, and bundled `cage` CLI inside `Cage.app`.

---

## Core Capabilities

### 1. macOS Desktop Control Plane (`Cage.app`)
- **Menu Bar Popover Control Center**: Lightweight `360×480` macOS menu bar **popover** showing live security grade, active dev ports, 5-hour block burn & daily AI spend, attention alerts, and one-click actions.
- **Instant Agent Attention Alerts**: Event-driven notifications for coding agent `approval-wait` (`PermissionRequest`) and `completion` (`Stop` / `AfterAgent` / `stop`) hooks with quick acknowledgement (`cage attention`).
- **Safe Orphan Process Cleanup**: Detects orphaned `ppid == 1` MCP servers, headless browser workers, and stale agent helpers (`cage orphans --dry-run` / `--cleanup`).
- **Bundled CLI & One-Click `PATH` Install**: `Cage.app` bundles `cage` directly at `Cage.app/Contents/MacOS/cage` and provides an in-app Settings action to link it into `/opt/homebrew/bin/cage`, `/usr/local/bin/cage`, or `~/.local/bin/cage`.

### 2. MCP Supply-Chain Security & Hook Secret DLP
- **Live `tools/list` Probing (`cage mcp probe`, `cage mcp scan`)**: Probes stdio and direct-first HTTP MCP servers directly via JSON-RPC `tools/list` (bypassing ambient proxy env vars for local/direct endpoints).
- **Tool Poisoning & Tool Shadowing Detection**: Flags hidden instruction tags, prompt injection, exfiltration instructions, Unicode stealth characters, suspicious Base64 payloads (**poison** detection), and cross-server tool name collisions (**shadow** detection).
- **SHA256 Schema Pinning (`cage mcp pin`, `cage mcp unpin`)**: Pins each MCP server's live tool definitions with a **SHA256** digest in `~/.config/cage/mcp-pins.json` and detects post-pin tampering on subsequent scans.
- **Hook-Level Secret DLP (`cage guard hook`, `cage hook <event>`)**: Deterministic `PreToolUse` / `beforeShellExecution` / `BeforeTool` guardrail across **Claude Code**, **Codex CLI**, **Cursor**, and **Gemini CLI**. Blocks destructive shell commands, protected-file tampering, and secret leaks (**DLP** for Anthropic/OpenAI/GitHub/AWS/Google/Slack/Stripe keys, private keys, JWTs, Bearer tokens, and high-entropy assignments) with masked previews.
- **Sensitive-File & Runtime Audit (`cage audit`)**: Inspects `~/.ssh`, `~/.aws`, agent credentials, `.env` vs `.gitignore` exposure, MCP configs, outbound telemetry sockets, and Docker containers, with deterministic auto-fixes (`--fix --dry-run`).
- **Built-In Code-Graph & Memory MCP Server (`cage mcp serve`, `cage mcp register-cage`)**: Exposes local repository knowledge graph and verified memory over stdio JSON-RPC 2.0.

### 3. Multi-Agent Offline Billing, Live Quotas & Export
- **16 Native Offline Parsers + Magpie Fallback (`cage cost`)**: 100% offline, zero-API-key token & USD spend tracking with streaming-chunk deduplication and cache-read savings across:
  - **Claude Code**, **Codex CLI**, **Pi / Oh-My-Pi**, **Alma**, **DeepSeek Harness**, **Cue**, **ZCode**, **WorkBuddy AI**, **OpenMausBot**, **OpenCode**, **Gemini CLI**, **Cursor**, **Antigravity**, **Cline**, **Roo Code**, **Aider**, plus deduplicated **Magpie** router fallback.
- **Live Subscription Quotas (`cage quota`, `cage cost --quota`)**: Tracks rolling 5-hour / 7-day subscription windows, reset countdowns, and burn-rate ETA across Codex CLI, Claude Code, Cursor, and local budget limits.
- **Custom Model Pricing Overrides (`cage cost pricing list|set|remove`)**: Override per-1M input, output, cache-read, and cache-write USD rates locally.
- **Billing Export (`cage cost --export csv|json --output <path>`)**: Export granular usage and cost reports as CSV or JSON.

### 4. Project Memory, Graphify Knowledge Graph & Rule Sync
- **`cage memory`**: Verifies documented project claims against real source files, supports natural-language Q&A (`--ask [--ai]`), traces multi-hop code impact blast radius (`--impact`), generates Graphify-style `GRAPH_REPORT.md` (`--graph-report --write`), applies deterministic drift fixes with rollback (`--fix`, `--undo`), and syncs canonical `AGENTS.md` rules across `CLAUDE.md`, `GEMINI.md`, Cursor, and Copilot (`--sync-rules`).

---

## CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| **`cage`** | Launches `cage tui` on interactive terminals, or `cage status` when piped. |
| **`cage status [--json]`** | Snapshot of listening dev ports, active AI/MCP processes, spend, and security grade. |
| **`cage ports [--all] [--kill <PORT> --dry-run --force]`** | Inspect listening dev servers (framework, RAM, Git repo) and safely free ports. |
| **`cage cost [--days N] [--all] [--by-project] [--quota] [--export csv\|json] [--output PATH]`** | Offline multi-agent spend breakdown, `pricing list\|set\|remove`, quotas, and export. |
| **`cage quota [--json]`** | Live subscription quota usage, reset countdowns, and burn-rate projections. |
| **`cage audit [--cwd PATH] [--fix --dry-run] [--json]`** | Sensitive-file permissions, `.env` exposure, MCP security, telemetry sockets, and Docker audit. |
| **`cage guard check\|hook\|status\|install\|uninstall\|rules\|events`** | Deterministic command/DLP guardrail and multi-agent hook lifecycle manager. |
| **`cage mcp list\|disable\|enable\|sync\|uninstall\|serve\|register-cage\|probe\|scan\|pin\|unpin`** | Unified MCP config manager, live `tools/list` security scanner, SHA256 pinner, and stdio server. |
| **`cage agents list\|uninstall`** | Discover and safely trash-uninstall local AI agent apps and CLI installations. |
| **`cage skills list\|uninstall`** | Inspect and safely remove local agent skills and global rule files. |
| **`cage memory [PATH] [--ask] [--impact] [--sync-rules] [--graph-report] [--fix] [--undo ID]`** | Verified project memory, knowledge graph report, impact tracing, and canonical rule sync. |
| **`cage llm list\|discover\|import\|test`** | Discover local LLM providers and test direct-first model connectivity. |
| **`cage attention list\|ack\|clear`** | Inspect, acknowledge, or clear agent `approval-wait` and `completion` attention events. |
| **`cage orphans [--cleanup] [--dry-run] [--pid PID]`** | Scan and safely terminate orphaned `ppid == 1` MCP, headless browser, and helper processes. |
| **`cage hook <EVENT>`** | Unified stdin hook dispatcher (`PreToolUse`, `PermissionRequest`, `Notification`, `Stop`, `stop`, `AfterAgent`). |
| **`cage update [--install] [--dry-run] [--json]`** | Check GitHub Releases and verify/install CLI or `Cage.app` updates. |
| **`cage tui`** | Interactive `ratatui` multi-tab terminal dashboard. |

---

## Install & Run

### 1. Homebrew (CLI Formula & macOS Desktop Cask)

```bash
# Install the CLI + TUI via Homebrew Formula
brew install JWJW000/tap/cage

# Install Cage.app (with bundled CLI linked automatically) via Homebrew Cask on Apple Silicon macOS
brew install --cask JWJW000/tap/cage
```

See [packaging/homebrew/cage.rb](packaging/homebrew/cage.rb) and [packaging/homebrew/Casks/cage.rb](packaging/homebrew/Casks/cage.rb).

### 2. macOS DMG (`Cage.app`) & In-App `PATH` Install

1. Download `Cage-v0.5.0-macos-arm64.dmg` from GitHub Releases and drag **`Cage.app`** into `/Applications`.
2. Open **Cage** from the menu bar, navigate to **设置与授权**, and click **安装到 PATH** to link the bundled CLI (`Cage.app/Contents/MacOS/cage`) into `/opt/homebrew/bin/cage`, `/usr/local/bin/cage`, or `~/.local/bin/cage`.

### 3. Shell Installer & Direct Source Build

```bash
# Direct-first installer script (verifies .sha256 when available)
sh packaging/install.sh

# Or build CLI + TUI from source
cargo build --release -p cage-cli
./target/release/cage --version
./target/release/cage status

# Or build native macOS desktop app bundle (automatically stages bundled cage CLI sidecar)
cd apps/desktop
pnpm install
pnpm run build
pnpm tauri build --bundles app
```

---

## Privacy & Network Guarantees

- **Zero Telemetry & Offline-First**: All billing log parsing, secret DLP, credential auditing, orphan scanning, and rule verification run locally on your machine with zero cloud accounts or outbound telemetry.
- **Direct-First Networking**: Release checks, `packaging/install.sh`, and HTTP MCP `tools/list` probes connect directly without implicitly inheriting proxy environment variables (`direct-first`).

---

## Repository Layout

```text
├── crates/
│   ├── cage-core/                       # MIT Rust engine (ports, cost, quota, audit, guard, mcp, mcp_security, orphans, attention, memory)
│   └── cage-cli/                        # MIT single-binary CLI & ratatui TUI
├── apps/
│   └── desktop/                         # Tauri 2 + React macOS menubar popover & control plane (Cage.app)
├── packaging/
│   ├── homebrew/cage.rb                 # Homebrew Formula (v0.5.0)
│   ├── homebrew/Casks/cage.rb           # Homebrew Cask for Cage.app + bundled CLI (v0.5.0)
│   └── install.sh                       # Direct-first shell installer with SHA256 verification
├── .github/workflows/
│   ├── ci.yml                           # Workspace Rust tests/Clippy, Desktop UI build, Tauri Clippy & packaging lint
│   └── release.yml                      # Tagged CLI tarballs + Cage.app DMG/tarball with bundled CLI verification
└── docs/
    └── ARCHITECTURE.md                  # Open-Core architecture & blueprint
```
