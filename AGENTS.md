# `cage` Repository Rules (`AGENTS.md`)

`cage` is a local, zero-telemetry Runtime Guardian and Dev Control Plane for AI coding agents, combining a Rust CLI/TUI workspace with a native macOS Tauri 2 + React desktop app.

## Repository Layout

- `Cargo.toml` — Rust workspace root (`crates/cage-core`, `crates/cage-cli`; excludes `apps/desktop/src-tauri`).
- `crates/cage-core/src/` — Pure Rust core engine (no UI dependencies): ports, modular `config/` (`types`/`mod`, `validate`, `io`, `llm_secrets`), modular `agents/` (`registry`, `discover`, `uninstall`), modular `sessions/` (`procs`, `parsers`, `scan`, `handoff`), modular `sandbox/` (`env`, `profile`, `exec`), modular `guard/` (`dlp`, `rules`, `files`, `hook_eval`, `budget`, `install`), modular `cost/` (`aggregate`, `scan`, `parsers_cli`, `parsers_ide`, `pricing`), modular `memory/` (`discover`, `sources`, `assemble`, `verify`, `graph`, `distill`), modular `memory_distill/` (`extract`, `harvest`, `apply`), modular `memory_fix/` (`suggest`, `apply`, `undo`, `llm_promote`), modular `memory_graph/` (`extract`, `cluster`, `impact`, `report`), modular `llm/` (`http`, `chat`, `import`, `importers`), modular `transcripts/` (`search`, `replay`, `context`, `export`), modular `mcp/` (`discover`, `manage`, `register`, `skills`), modular `mcp_gateway/` (`catalog`, `migrate`, `upstream`, `runtime`), modular `mcp_security/` (`hash`, `poison`, `pin`, `probe`, `probe_stdio`, `probe_http`), modular `mcp_server/` (`tools`, `dispatch_read`, `dispatch_ops`, `dispatch_memory`), modular `audit/` (`dotfiles`, `mcp`, `runtime`, `remediate`), modular `worktrees/` (`radar`, `diff`, `create`, `ops`), modular `skills_guard/` (`repo_trust`, `skills`), modular `policy/` (`rules`, `eval`, `render`), modular `git_gate/` (`ignore`, `helpers`, `scan`, `gate`), modular `checkpoint/` (`git`, `ops`), modular `trace/` (`store`, `detect`, `hook`), modular `memory_sync/` (`sync`, `hooks`), modular `diet/` (`ignore`, `analyze`), modular `ci/` (`check`, `render`, `workflow`), modular `quota/` (`probes`, `local`), modular `approval/` (`socket`, `client`), offline billing, memory qa, doctor.
- `crates/cage-cli/src/` — Single-binary CLI (`main.rs`, `cli.rs`, `commands/`), formatters (`format.rs`), and modular `ratatui` interactive TUI (`tui/`: `mod`, `state`, `input`, `modals`, `views`).
- `apps/desktop/src/` — React 19 + TypeScript + Vite desktop UI (`App.tsx`, `MainApp.tsx`, `hooks/` including `hooks/security/` and `hooks/runtime/`, `lib/`, `views/` including modular `views/overview/`, `views/memory/`, `views/runtime/`, `views/mcp/`, `views/guard/`, `views/popover/`, and `views/settings/`, `components/` including `components/llm/`, `demoData.ts`).
- `apps/desktop/src-tauri/src/` — Tauri 2 backend (`lib.rs`, `tray.rs`, `approval_bridge.rs`, `commands/`, `license.rs`) importing `cage-core` directly.
- `e2e/` — Opaque-box 5-tier E2E suite driven by `e2e/run_e2e.sh`.
- `packaging/` — Homebrew Formula (`packaging/homebrew/cage.rb`), Cask (`packaging/homebrew/Casks/cage.rb`), and direct-first installer (`packaging/install.sh`).
- `docs/` — Architecture and design docs (`docs/ARCHITECTURE.md`, `docs/WAVE4_DESIGN.md`).

## Non-Negotiable Invariants

1. **Direct-first networking**: Local HTTP/MCP/LLM probes, release checks, and scripts must connect directly without implicitly inheriting proxy env vars (`http_proxy`, `https_proxy`, `all_proxy`). Only use a proxy when direct access is verified unreachable.
2. **Offline-first & zero telemetry**: Never introduce cloud accounts, phone-home telemetry, or silent outbound network calls.
3. **Strict security boundaries**: Preserve `0600`/`0700` file/socket permissions, `LOCAL_PEERCRED` approval verification, non-bypassable deterministic `Block` rules, and secret DLP redaction. Never commit secrets or `.env` files.
4. **Restrained UI copy (`apps/desktop/src/`)**: Follow native desktop product restraint. No parenthetical explanations or bilingual annotations in titles, labels, tabs, or buttons; no redundant subtitle explanations under self-evident controls; no implementation details or marketing slogans in UI chrome; use `·` for compact metrics/counts.
5. **Isolated verification**: Never mutate the user's real `~/.config/cage`, `~/.claude`, `~/.codex`, or Git refs during tests. Always use a disposable `HOME` and verify `git HEAD` and tags remain untouched.

## Engineering Workflow (`pstack`)

When tackling non-trivial bugs, features, refactors, or performance work (or when `/poteto-mode` is invoked):

1. **Go deep before editing**: State the user-visible goal and smallest clean diff; trace root causes rather than patching symptoms; inspect callers and data shapes before modifying code.
2. **Keep changes minimal and verifiable**: Prefer deleting dead code or simplifying structure over adding wrappers. Split multi-step work into verifiable units.
3. **Prove it works against the real artifact**: Never stop at "it compiles". Use `.agents/skills/verify-cage/SKILL.md` to run real CLI, Desktop, and E2E checks and report concrete command/output evidence.

## Standard Verification Commands

Run the commands matching the modules you touched (full recipes live in `.agents/skills/verify-cage/SKILL.md`):

```bash
# Rust core & CLI
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p cage-cli

# Desktop frontend
pnpm --dir apps/desktop run build

# Desktop Tauri backend (macOS; requires built cage CLI sidecar)
CAGE_CLI_BIN="$(pwd)/target/debug/cage" cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --features custom-protocol --all-targets -- -D warnings
CAGE_CLI_BIN="$(pwd)/target/debug/cage" cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# Opaque-box E2E suite (strictly tests local build, direct-first, isolated HOME)
bash e2e/run_e2e.sh --dry-run --strict-local
bash e2e/run_e2e.sh --tier 1 --strict-local

# Packaging syntax checks
ruby -c packaging/homebrew/cage.rb
ruby -c packaging/homebrew/Casks/cage.rb
sh -n packaging/install.sh
```
