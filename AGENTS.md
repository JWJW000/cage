# `cage` Repository Rules (`AGENTS.md`)

`cage` is a local, zero-telemetry **Multi-Agent Parallel Workbench** for AI coding agents (Claude Code, Codex, Gemini CLI, OpenCode, Cursor), combining a pure-Rust CLI/TUI workspace with a native macOS Tauri 2 + React Master-Detail desktop app.

## Product Core Loop

1. **Dispatch (`dispatch`)**: Spin up an isolated Git worktree, copy `.env*`, allocate a conflict-free `PORT`, capture an initial shadow checkpoint, and launch any coding Agent (optionally inside a macOS Seatbelt kernel sandbox).
2. **Collision Radar & Compare (`wt` / `wt compare`)**: Detect when parallel Agents edit the same file across worktrees and inspect side-by-side branch patches & cross-diffs before merge hell happens.
3. **Cross-Agent Handoff (`sessions handoff --worktree`)**: Generate a DLP-redacted handoff brief from live session transcripts or Git state and seamlessly hand off an in-flight worktree from one Agent to another in one click.
4. **Review & Atomic Land (`wt diff` / `wt land`)**: Inspect color-coded unified diffs, run conflict (`git merge-tree`) & secret-leak preflight checks, snapshot `main` automatically, and squash/merge/ff-only land back to `main` with optional worktree & branch cleanup.
5. **Shadow Checkpoints & Guardrails (`checkpoint` / `run` / `guard` / `hook` / `gate`)**: Zero-pollution shadow Git refs (`refs/cage/checkpoints/*`), Seatbelt sandboxing, live desktop interactive approval via `LOCAL_PEERCRED` Unix socket, and fast pre-commit secret scanning.

## Repository Layout

- `Cargo.toml` — Rust workspace root (`crates/cage-core`, `crates/cage-cli`; excludes `apps/desktop/src-tauri`).
- `crates/cage-core/src/` — 15 focused pure-Rust modules: `worktrees/` (`radar`, `discover`, `create`, `dispatch`, `diff`, `ops`, `land`), `sessions/` (`agents`, `procs`, `parsers`, `scan`, `handoff`), `transcripts/` (`search`, `replay`, `context`, `export`), `checkpoint/` (`git`, `ops`), `sandbox/` (`env`, `profile`, `exec`), `guard/` (`dlp`, `rules`, `files`, `hook_eval`, `install`), `git_gate/` (`scan`, `gate`, `helpers`), `approval/` (`socket`, `client`), `attention/`, `ports/`, `config/`, `system.rs`, `sqlite.rs`, `cache.rs`, `glob.rs`, `updater.rs`.
- `crates/cage-cli/src/` — Focused Workbench CLI (`cli.rs`, `format.rs`, `commands/workbench.rs`, `commands/sessions.rs`) + 3-tab `ratatui` TUI (`tui/mod.rs`).
- `apps/desktop/src/` — Clean Master-Detail React 19 + TypeScript + Vite desktop Workbench (`App.tsx`, `types.ts`, `api.ts`, `demoData.ts`, `views/{WorkbenchApp,ChangesTab,SessionsHandoffTab,CheckpointsTab,MenuBarPopover}.tsx`, `components/{DiffViewer,DispatchModal,LandDrawer,ConflictCompareModal,SettingsDrawer,CommandPalette}.tsx`).
- `apps/desktop/src-tauri/src/` — Focused Tauri 2 backend (`lib.rs`, `tray.rs`, `approval_bridge.rs`, `commands/{workbench,sessions,system}.rs`).
- `e2e/` — Opaque-box 5-tier E2E suite driven by `e2e/run_e2e.sh` (CLI + Playwright Chromium desktop verification).
- `packaging/` — Homebrew Formula (`packaging/homebrew/cage.rb`), Cask (`packaging/homebrew/Casks/cage.rb`), and direct-first installer (`packaging/install.sh`).
- `docs/` — Architecture guide (`docs/ARCHITECTURE.md`).

## Non-Negotiable Invariants

1. **Direct-first networking**: Local HTTP/release checks and scripts must connect directly without implicitly inheriting proxy env vars (`http_proxy`, `https_proxy`, `all_proxy`). Only use a proxy when direct access is verified unreachable.
2. **Offline-first & zero telemetry**: Never introduce cloud accounts, phone-home telemetry, or silent outbound network calls.
3. **Strict security boundaries**: Preserve `0600`/`0700` file/socket permissions, `LOCAL_PEERCRED` approval verification, non-bypassable deterministic `Block` rules, and secret DLP redaction. Never commit secrets or `.env` files.
4. **Restrained UI copy (`apps/desktop/src/`)**: Follow native desktop product restraint. No parenthetical explanations or bilingual annotations in titles, labels, tabs, or buttons; no redundant subtitle explanations under self-evident controls; no implementation details or marketing slogans in UI chrome; use `·` for compact metrics/counts.
5. **Isolated verification**: Never mutate the user's real `~/.config/cage`, `~/.claude`, `~/.codex`, or Git refs during tests. Always use a disposable `HOME` and verify `git HEAD` and tags remain untouched.

## Standard Verification Commands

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
bash e2e/run_e2e.sh --tier all --strict-local

# Packaging syntax checks
ruby -c packaging/homebrew/cage.rb
ruby -c packaging/homebrew/Casks/cage.rb
sh -n packaging/install.sh
```
