# `cage` v0.8.0 — Runtime Guardian & Dev Control Plane for Coding Agents

**Zero telemetry. Zero cloud account. Zero kernel extensions. Direct-first networking.**  
`cage` pairs an **open-source Rust CLI & interactive TUI** (MIT) with a **native macOS Tauri 2 + React control plane (`Cage.app`)** so you can monitor, govern, and audit every AI coding agent, MCP server, Git worktree, sandboxed session, and local dev process on your machine.

> **v0.8.0 Highlights:** Full-spectrum security hardening across **RepoTrust** (Git config comment-continuation & `#!` shebang inspection, MCP runner local/URL & flag guards, `.vscode/tasks.json` & `.claude/settings.json` hook/env audits), **Guard & DLP** (UTF-16/multiline PEM/boundary secret redaction across CLI, MCP, Memory, and Handoff), **Sandbox & Approval** (`core.hooksPath` confinement, `AF_UNIX` agent-socket denials, dual-bucket relay limits, isolated tray notification throttling), **Cursor & Gemini** session replay/handoff, **Worktrees & Policy** (submodule main-worktree protection, `CAGE_SKIP_HOOK` bypass fidelity, non-shadowing repo Block rules), **Desktop & TUI** accessibility/modal polish, plus shadow workspace **checkpoints** (`cage checkpoint`), live tool-call **trace** forensics (`cage trace`), environment self-diagnostics (`cage doctor`), context-bloat **diet** optimizer (`cage diet`), declarative `.cage.toml` repo **policy** engine (`cage policy`), **CI** security gate (`cage ci`), lightweight menu bar **popover** control center, safe **orphan** process cleanup, live MCP `tools/list` supply-chain security (Tool **Poisoning**, Tool **Shadowing**, and **SHA256** schema pinning), Lazy MCP Gateway, 16 native offline agent billing parsers + Magpie fallback, live subscription **quotas**, CSV/JSON/MD/HTML **export**, 7-tab `cage tui`, and bundled `cage` CLI inside `Cage.app`.

---

## Core Capabilities

### 1. macOS Desktop Control Plane (`Cage.app`)
- **7-View Desktop Workspace + `CommandPalette` (`⌘K`)**: Full native control plane spanning `总览`, `项目记忆`, `运行时`, `AI 账单`, `Agent 与 MCP`, `护栏与清理`, and `设置与授权`, plus quick command search via `CommandPalette` (`⌘K`), LLM Hub, Cache Cleaner (`cage clean`), and Weekly Report generator (`cage report`).
- **Menu Bar Popover Control Center**: Lightweight `360×480` macOS menu bar **popover** showing live security grade, active dev ports, 5-hour block burn & daily AI spend, live `实时审批` cards (`放行` / `拒绝`), attention alerts, and one-click actions.
- **Interactive Desktop Approval Bridge & Focus Alerts**: Listens on `~/.config/cage/approval.sock` (`0600` in `0700` dir) with `LOCAL_PEERCRED` peer-UID verification and single-use `request_id` replay protection. Supports `<50ms` offline fail-fast fallback, non-bypassable deterministic `Block` rules, CLI `cage attention approve|deny`, and `notify_filter` (`all | approvals | off`) + `notify_sound`.
- **Multi-Terminal Launch Support**: Dispatches sandboxed runs, isolated worktrees, and resumed sessions to **Ghostty**, **iTerm2**, **Warp**, **WezTerm**, or **Terminal.app** (`--terminal auto|ghostty|iterm2|warp|wezterm|terminal` and Desktop `默认终端`).
- **Instant Agent Attention Alerts & Safe Orphan Cleanup**: Event-driven notifications for `approval-wait` (`PermissionRequest`) and `completion` (`Stop` / `AfterAgent` / `stop`) hooks (`cage attention`), alongside `ppid == 1` **orphan** process detection and safe termination (`cage orphans --cleanup --dry-run`).
- **Bundled CLI & One-Click `PATH` Install**: `Cage.app` bundles `cage` directly at `Cage.app/Contents/MacOS/cage` and provides an in-app Settings action to link it into `/opt/homebrew/bin/cage`, `/usr/local/bin/cage`, or `~/.local/bin/cage`.

### 2. Live Sessions, Parallel Worktrees & Seatbelt Sandbox
- **Live Coding-Agent Command Center, Transcript Replay & Handoff (`cage sessions`)**: Scans live sessions (`working` / `waiting_approval` / `stalled` / `idle`) with context% & cost diagnostics, safely terminates stalled PIDs (`--kill`), searches transcripts across agents (`search`), replays turns & exports redacted MD/HTML (`replay` / `export`), generates DLP-redacted cross-agent handoff briefs (`handoff` wrapped in `<telemetry_context>` delimiters with `0600` output), and resumes sessions in your terminal (`resume` for Claude Code, Codex CLI, OpenCode).
- **Parallel Git Worktrees, Diff Review & Isolated Provisioning (`cage worktrees`)**: Multi-worktree file collision & 1-hop semantic dependency radar (`list` / `doctor`), safe linked-worktree pruning (`prune`), unified diff inspection with secret scan & blast-radius impact (`diff`), pre-commit gate-enforced commits (`commit`), canonical path-safe discard (`discard`), and isolated `.worktrees/<slug>` provisioning (`create` with `.worktreeinclude`/`.env*` safe copy, ephemeral `PORT` allocation, and `audit_repo_trust` preflight).
- **macOS Seatbelt Kernel Sandbox, Env Scrubbing & Launch Presets (`cage run`, `cage presets`)**: Native `sandbox-exec` profiles (`workspace`, `strict`, `offline`, and read-only `review`), dual-layer environment secret scrubbing (`--env-policy scrub|inherit`, `--pass-env`), `--allow-write`, and reusable secret-free launch presets (`cage presets` / `cage run --preset`).

### 3. MCP Supply-Chain Security, Lazy Gateway, Git Gate & Hook DLP
- **Live `tools/list` Probing (`cage mcp probe`, `cage mcp scan`)**: Probes stdio and direct-first HTTP MCP servers directly via JSON-RPC `tools/list` (bypassing ambient proxy env vars for local/direct endpoints).
- **Tool Poisoning & Tool Shadowing Detection**: Flags hidden instruction tags, prompt injection, exfiltration instructions, Unicode stealth characters, suspicious Base64 payloads (**poison** detection), and cross-server tool name collisions (**shadow** detection).
- **SHA256 Schema Pinning (`cage mcp pin`, `cage mcp unpin`)**: Pins each MCP server's live tool definitions with a **SHA256** digest in `~/.config/cage/mcp-pins.json` and detects post-pin tampering on subsequent scans.
- **Lazy MCP Proxy Gateway (`cage mcp gateway`, `cage mcp gateway register`)**: 3-meta-tool stdio MCP proxy reducing upfront schema tokens by 85–95% with runtime SHA256 pin verification and outbound DLP enforcement, plus one-click client registration (CLI & Desktop `一键接入网关`).
- **Hook-Level Secret DLP, Git Pre-Commit Gate & Skills Security (`cage guard`, `cage gate`, `cage audit`, `cage skills`)**: Deterministic `PreToolUse` / `PermissionRequest` / `beforeShellExecution` / `BeforeTool` guardrail across **Claude Code**, **Codex CLI**, **Cursor**, and **Gemini CLI** (**DLP** for Anthropic/OpenAI/GitHub/GitLab/npm/AWS/Google/Slack/Stripe keys, PEM private keys, JWTs, DB URIs, Bearer tokens, and high-entropy assignments). `cage gate` blocks staged secrets and critical repo-trust poisoning on `pre-commit`; `cage audit` adds `--repo-trust`, `--scrub-local-settings`, and `--staged-secrets`; `cage skills scan|sync` audits skills supply chains and symlinks skills across `claude`, `codex`, `cursor`, `antigravity`, `opencode`, and `agents`.
- **Built-In Code-Graph & Memory MCP Server (`cage mcp serve`, `cage mcp register-cage`)**: Exposes local repository knowledge graph and verified memory over stdio JSON-RPC 2.0.

### 4. Multi-Agent Offline Billing, Live Quotas & Export
- **16 Native Offline Parsers + Magpie Fallback (`cage cost`)**: 100% offline, zero-API-key token & USD spend tracking with streaming-chunk deduplication, cache-read savings, and prompt-cache waste forensics (`--cache-audit`) across:
  - **Claude Code**, **Codex CLI**, **Pi / Oh-My-Pi**, **Alma**, **DeepSeek Harness**, **Cue**, **ZCode**, **WorkBuddy AI**, **OpenMausBot**, **OpenCode**, **Gemini CLI**, **Cursor**, **Antigravity**, **Cline**, **Roo Code**, **Aider**, plus deduplicated **Magpie** router fallback.
- **Live Subscription Quotas (`cage quota`, `cage cost --quota`)**: Tracks rolling 5-hour / 7-day subscription windows, reset countdowns, and burn-rate ETA across Codex CLI, Claude Code, Cursor, and local budget limits.
- **Custom Model Pricing Overrides (`cage cost pricing list|set|remove`)**: Override per-1M input, output, cache-read, and cache-write USD rates locally.
- **Billing & Weekly Report Export (`cage cost --export`, `cage report`)**: Export granular usage and cost reports as CSV/JSON (`cage cost --export csv|json --output <path>`) or standalone Markdown/HTML weekly security & spend reports (`cage report`).

### 5. Project Memory, Graphify Knowledge Graph & 6-Tab `cage tui`
- **`cage memory`**: Verifies documented project claims against real source files, supports natural-language Q&A (`--ask [--ai]`), traces multi-hop and diff blast radius (`--impact`, `--diff-impact --base --staged --fail-on --markdown`), harvests & curates session memory candidates (`--harvest`, `--approve`, `--dismiss`), generates Graphify-style `GRAPH_REPORT.md` (`--graph-report --write`), refreshes tracked caches (`--hook`, `--refresh-cache`), applies deterministic drift fixes with rollback (`--fix`, `--undo`), and syncs canonical `AGENTS.md` rules across `CLAUDE.md`, `GEMINI.md`, Cursor, and Copilot (`--sync-rules`).
- **6-Tab `cage tui` Dashboard**: Interactive `ratatui` terminal workspace spanning `Overview`, `Sessions`, `Worktrees` (with `[d]` unified diff preview modal), `Ports`, `Cost` (quotas + cache-waste summary), and `Guard` (redacted Guard events + Audit findings).

---

## CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| **`cage`** | Launches `cage tui` on interactive terminals, or `cage status` when piped. |
| **`cage status [--json]`** | Snapshot of listening dev ports, active AI/MCP processes, spend, and security grade. |
| **`cage ports [--all] [--kill <PORT> --dry-run --force]`** | Inspect listening dev servers (framework, RAM, Git repo) and safely free ports. |
| **`cage sessions [search\|replay\|export\|handoff\|resume] [--kill PID] [--minutes N]`** | Live agent session center, PID termination, transcript search/replay/export, DLP-redacted handoff briefs, and terminal resume. |
| **`cage worktrees [list\|doctor\|prune\|diff\|commit\|discard\|create]`** | Multi-worktree collision/bloat radar, unified diff review, gate-enforced commit, canonical discard, and isolated `.worktrees/<slug>` provisioning. |
| **`cage gate pre-commit\|install\|uninstall\|status`** | Git pre-commit guardrail gate blocking staged secrets, forbidden files, and critical repo-trust poisoning. |
| **`cage checkpoint list\|create\|diff\|restore\|prune`** | Lightweight shadow workspace snapshots with secret-redacted diffing and safe rollback. |
| **`cage trace [stats\|tail\|clear]`** | Live tool-call latency, token, and error tracing across guard hooks and MCP Gateway. |
| **`cage doctor [--json]`** | End-to-end health diagnostics across agent hooks, MCP pins, sandbox, and runtime hygiene. |
| **`cage diet [--json]`** | Audit context/token bloat across agent rule files, MCP schemas, and prompt caches. |
| **`cage policy [show\|init\|trust\|untrust\|check]`** | Inspect, initialize, trust, and enforce declarative `.cage.toml` repository security policies. |
| **`cage ci [--base REF] [--format text\|json\|sarif]`** | Non-interactive CI security & repo-trust gate with SARIF reporting. |
| **`cage run [--profile workspace\|strict\|offline\|review] [--env-policy scrub\|inherit] [--pass-env VAR] [--allow-write DIR] [--preset NAME] [--dry-run] -- <CMD...>`** | Run any coding agent or command inside macOS Seatbelt kernel sandbox with dual-layer env secret scrubbing. |
| **`cage presets list\|add\|remove`** | Manage secret-free quick launch presets (`--agent`, `--profile`, `--env-policy`, `--terminal`, `--pass-env`, `--allow-write`, `--prompt-prefix`). |
| **`cage clean [--all] [--id ID] [--dry-run]`** | Scan and safely clean regenerable AI, IDE, and package-manager caches. |
| **`cage report [--days N] [--format md\|html] [--out PATH]`** | Generate offline shareable Markdown or HTML security and AI cost weekly reports. |
| **`cage cost [--days N] [--all] [--by-project] [--quota] [--cache-audit] [--export csv\|json] [--output PATH]`** | Offline multi-agent spend breakdown, cache waste audit, `pricing list\|set\|remove`, quotas, and export. |
| **`cage quota [--json]`** | Live subscription quota usage, reset countdowns, and burn-rate projections. |
| **`cage audit [--cwd PATH] [--repo-trust] [--scrub-local-settings] [--staged-secrets] [--base REF] [--fail] [--fix --dry-run] [--json]`** | Credential permissions, `.env` exposure, repo-trust audit, `.claude/settings.local.json` scrubbing, staged secrets scan, MCP security, telemetry sockets, and Docker audit. |
| **`cage guard check\|hook\|status\|install\|uninstall\|rules\|events`** | Deterministic command/DLP guardrail and multi-agent hook lifecycle manager. |
| **`cage mcp list\|disable\|enable\|sync\|uninstall\|serve\|register-cage\|probe\|scan\|pin\|unpin\|gateway [--status] [--refresh-catalog]\|gateway register [AGENT]`** | Unified MCP config manager, live `tools/list` security scanner, SHA256 pinner, Lazy MCP Gateway, and built-in stdio server. |
| **`cage agents list\|uninstall`** | Discover and safely trash-uninstall local AI agent apps and CLI installations. |
| **`cage skills list\|scan\|sync\|uninstall`** | Inspect, scan for supply-chain risks, symlink-sync (`claude`, `codex`, `cursor`, `antigravity`, `opencode`, `agents`), and remove local agent skills. |
| **`cage memory [PATH] [--ask [--ai]] [--impact] [--diff-impact] [--base REF] [--staged] [--fail-on LEVEL] [--markdown] [--harvest] [--approve ID] [--dismiss ID] [--sync-rules] [--graph-report --write] [--hook status\|install\|uninstall] [--refresh-cache] [--fix] [--undo ID]`** | Verified project memory, knowledge graph report, diff-impact tracing, session candidate harvest, auto-refresh hook, and canonical rule sync. |
| **`cage llm list\|discover\|import\|test`** | Discover local LLM providers and test direct-first model connectivity. |
| **`cage attention list\|ack\|clear\|approve <REQUEST_ID>\|deny <REQUEST_ID>`** | Inspect/ack/clear agent attention events and resolve live Desktop approval requests. |
| **`cage orphans [--cleanup] [--dry-run] [--pid PID]`** | Scan and safely terminate orphaned `ppid == 1` MCP, headless browser, and helper processes. |
| **`cage hook <EVENT>`** | Unified stdin hook dispatcher (`PreToolUse`, `PermissionRequest`, `Notification`, `Stop`, `stop`, `AfterAgent`). |
| **`cage update [--install] [--dry-run] [--json]`** | Check GitHub Releases and verify/install CLI or `Cage.app` updates. |
| **`cage tui`** | Interactive 6-tab `ratatui` terminal dashboard (`Overview`, `Sessions`, `Worktrees`, `Ports`, `Cost`, `Guard`). |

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

1. Download `Cage-v0.8.0-macos-arm64.dmg` from GitHub Releases and drag **`Cage.app`** into `/Applications`.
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

- **Zero Telemetry & Offline-First**: All billing log parsing, secret DLP, credential auditing, orphan scanning, session handoff generation, and rule verification run locally on your machine with zero cloud accounts or outbound telemetry.
- **Direct-First Networking**: Release checks, `packaging/install.sh`, LLM Hub probes, and HTTP MCP `tools/list` probes connect directly without implicitly inheriting proxy environment variables (`direct-first`).

---

## Repository Layout

```text
├── crates/
│   ├── cage-core/                       # MIT Rust engine (agents, approval, attention, audit, checkpoint, ci, cleaner, config, cost/, diet, doctor, git_gate, guard/, llm/, mcp, mcp_gateway, mcp_security/, mcp_server, memory/, memory_distill, memory_fix/, memory_graph, memory_qa, memory_sync, orphans, policy, ports, quota, report, sandbox, sessions, skills_guard, system, trace, transcripts/, updater, worktrees/)
│   └── cage-cli/                        # MIT single-binary CLI & 7-tab ratatui TUI
├── apps/
│   └── desktop/                         # Tauri 2 + React macOS menubar popover & 7-view control plane (Cage.app)
├── packaging/
│   ├── homebrew/cage.rb                 # Homebrew Formula (v0.8.0)
│   ├── homebrew/Casks/cage.rb           # Homebrew Cask for Cage.app + bundled CLI (v0.8.0)
│   └── install.sh                       # Direct-first shell installer with SHA256 verification
├── .github/workflows/
│   ├── ci.yml                           # Workspace Rust tests/Clippy, Desktop UI build, Tauri Clippy & packaging lint
│   └── release.yml                      # Tagged CLI tarballs + Cage.app DMG/tarball with bundled CLI verification
└── docs/
    ├── ARCHITECTURE.md                  # Open-Core architecture & blueprint
    └── WAVE4_DESIGN.md                  # Wave 4 product research, architecture & security design spec
```
