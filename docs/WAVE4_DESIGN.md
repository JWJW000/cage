# Cage Wave 4 Product Research, Architecture & Interaction Design Specification

**Version Baseline**: `0.5.0` (Manifest-locked across `Cargo.toml`, `apps/desktop/package.json`, `apps/desktop/src-tauri/Cargo.toml`, `apps/desktop/src-tauri/tauri.conf.json`, `packaging/homebrew/*`)  
**Target Platform**: macOS (`cage-core` + `cage` CLI/TUI + `Cage.app` Tauri 2 + React Desktop)  
**Status**: Frozen Design Contract for Milestones M2 (Core), M3 (CLI/TUI), M4 (Desktop), E2E Track, M5 (Security Audit), and M6 (Final Verification)

---

## 1. Product Research Conclusions

### 1.1 Verified Waves 1–3 Baseline (`v0.5.0` + Working Tree)
Direct repository inspection establishes that `cage` already ships a substantial offline-first, zero-telemetry control plane spanning **85,070 total source/test lines** across:
- **`crates/cage-core/src/` (30 modules + `lib.rs`)**:
  - *v0.1–v0.5.0 core*: `agents`, `attention`, `audit`, `cleaner`, `config`, `cost` (16+1 offline billing parsers & cache waste forensics), `guard` (DLP + command/file rules + budget circuit breaker + hooks), `llm` (multi-provider LLM Hub), `mcp`, `mcp_security` (live `tools/list` probe, poisoning/shadowing detection, SHA-256 pinning), `mcp_server` (9 built-in tools), `memory`, `memory_fix`, `memory_graph` (Graphify code graph & `--diff-impact`), `memory_qa`, `memory_sync`, `orphans`, `ports`, `quota`, `system`, `updater` (direct-first curl updater).
  - *Wave 1–3 additions*: `sessions` (live agent command center), `worktrees` (parallel worktree collision & bloat radar + safe prune), `transcripts` (cross-agent search, replay, redacted export), `git_gate` (staged secret & broken-memory pre-commit gate), `skills_guard` (repo-trust audit, `.claude/settings.local.json` scrub, skill security scan & symlink sync), `mcp_gateway` (lazy 3-meta-tool stdio MCP proxy), `sandbox` (macOS Seatbelt `sandbox-exec` wrapper), `memory_distill` (session-to-memory candidate harvest), `report` (offline weekly MD/HTML report).
- **`crates/cage-cli/src/`**: `main.rs` (`21` top-level `Commands` variants, `--json` contracts, exit codes `0`/`1`/`2`) + `tui.rs` (`4` Wave-1 tabs only: `Overview`, `Ports`, `Cost`, `Audit`).
- **`apps/desktop/src-tauri/`**: `124` registered `#[tauri::command]` handlers in `src/lib.rs`, `main` (`1060×700`) + `popover` (`360×480`) windows, tray title + `120ms` event watcher + `30s` guardian ticker, bundled `cage` sidecar.
- **`apps/desktop/src/`**: `7` main views (`OverviewView`, `MemoryView`, `RuntimeView`, `BillingView`, `McpSkillsView`, `GuardCleanerView`, `SettingsView`) + `MenuBarPopover` + `CommandPalette` + `?demo=1` fixtures (`demoData.ts`).
- **Verified Baseline Gates**: `154/154` Rust tests (`128` `cage-core` + `13` `mcp_security_test` + `7` `cli_smoke_test` + `6` `src-tauri`), `0` strict Clippy warnings (including `custom-protocol`), `0` `tsc && vite build` errors, and `88/88` Tier 1 E2E tests passing (`205` discovered across Tiers 1–5), including `clean-ui-copy.md` static copy lint (`0` violations).

### 1.2 Waves 1–3 Capability vs. Daily macOS Individual Developer Pain-Point Gap Matrix

External research across 2025–2026 macOS multi-agent developer workflows (Conductor, Superset, Claude Code `PermissionRequest` hooks, Seatbelt environment leakage, cross-agent context handoffs, Ghostty/iTerm2/Warp/WezTerm usage) combined with codebase mining yields the following gap matrix:

| # | Daily Production Pain Point (macOS Multi-Agent) | Waves 1–3 Existing Capability (`v0.5.0`) | Remaining Daily Production & Security Gap | Priority | Wave 4 ID |
|---|---|---|---|---|---|
| 1 | **Unsecured Local IPC, Path & Updater Surfaces** | `export_weekly_report` / `export_session_transcript_cmd` call `validate_safe_export_path`; `ports::kill_port` / `sessions::terminate_live_session` validate targets. | `export_cost_report` bypasses `validate_safe_export_path`; path validator lacks ancestor canonicalization (`..` / symlinked parent / `.git` / `/Library` / dotfiles); `kill_process_pid` accepts arbitrary `pid > 1`; `tauri.conf.json` has `"csp": null`; `updater.rs` writes unvalidated `url` / `redirect_url` into `curl -K -`. | **P0** | `W4-S0` |
| 2 | **Diff Review Bottleneck Across Parallel Worktrees** | `worktrees.rs` detects dirty counts, file collisions, and prunes clean worktrees; `git_gate` scans staged secrets; `memory_graph` computes `--diff-impact`. | **Read-only radar only**: cannot inspect unified diffs/hunks per worktree, run inline secret + blast-radius gate before committing, or safely discard worktree changes from CLI or Desktop. | **P0** | `W4-F1` |
| 3 | **Isolated Worktree Provisioning & Multi-Terminal Launch** | `worktrees.rs` warns `missing_env_files` *after* creation; `launch_sandbox_terminal` launches only in existing root via hardcoded AppleScript `Terminal.app`. | **No provisioning & hardcoded terminal**: cannot create `.worktrees/<slug>`, copy `.worktreeinclude`/`.env*`, allocate free `PORT`, run preflight `audit_repo_trust`, or launch in user's Ghostty/iTerm2/Warp/WezTerm/Terminal. | **P0** | `W4-F2` |
| 4 | **Seatbelt (`cage run`) Env Secret Spillage & Audit Mode** | `sandbox.rs` provides `workspace`, `strict`, `offline` SBPL filesystem/network profiles. | **Full host `env` inheritance**: `printenv` inside `sandbox-exec` leaks `ANTHROPIC_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, etc. Also lacks a read-only `review` profile for auditing untrusted PRs/repos. | **P0** | `W4-F3` |
| 5 | **Context Exhaustion (80%+) & Cross-Agent Handoff / Resume** | `OverviewView` has `复制 /compact`; `transcripts.rs` searches/replays/exports past sessions. | **No structured Handoff or Resume**: cannot distill an active/stalled session's goal, modified files, git status, and errors into a DLP-redacted handoff brief for Claude/Codex/Gemini/OpenCode, or resume in preferred terminal. | **P0** | `W4-F4` |
| 6 | **Passive `PermissionRequest` Alerts (`Cmd+Tab` Overload)** | `guard.rs` + `attention.rs` log `ApprovalWait` and show passive `聚焦` / `确认` buttons in Popover/Overview. | **No inline Allow/Deny decision loop**: developer must hunt terminal tabs to approve blocked tool calls; `approval.rs` interactive socket bridge from `docs/ARCHITECTURE.md` is unimplemented. | **P1** | `W4-F5` |
| 7 | **Terminal-First Developer Parity (`cage tui`)** | `tui.rs` only renders 4 Wave-1 tabs (`Overview`, `Ports`, `Cost`, `Audit`). | **Missing Waves 2–4 runtime controls**: tmux/Ghostty/SSH users lack Live Sessions, Attention events, Worktree collisions/diffs, Orphans, Quotas, and Guard logs in `cage tui`. | **P1** | `W4-F6` |
| 8 | **Launch Presets, Alert Noise & CLI/Desktop Parity Gaps** | `config.rs` stores guard/LLM/budget prefs; `cleaner.rs`, `mcp_gateway.rs`, `scan_staged_secrets_cmd` exist separately. | **Fragmented parity**: no reusable `LaunchPreset`s, no `notify_filter` / `notify_sound`, no `cage clean` CLI, no one-click `cage mcp gateway register` / Desktop gateway register, `opencode` missing from Desktop skill sync, `scan_staged_secrets_cmd` unused in FE, `audit_repo_trust` hidden from launch flow, and **0 Wave 1–3 tests in `cli_smoke_test.rs` & `e2e/`**. | **P1** | `W4-F7` |

---

## 2. Prioritized Wave 4 Scope & Boundaries (P0 / P1 / P2-Deferred)

### 2.1 P0 — Mandatory Security Hardening & Core Production Closure

1. **`W4-S0`: Core & Desktop Security Hardening**
   - *In Scope*: Canonical ancestor resolution & expanded blocklist in `validate_safe_export_path`; enforce `validate_safe_export_path` on `export_cost_report` (and `save_session_handoff_cmd`); replace arbitrary `pid > 1` check in `kill_process_pid` with `cage_core::system::safe_kill_managed_pid`; configure strict `<meta>`-safe `csp` and `devCsp` in `tauri.conf.json`; sanitize `url` and `redirect_url` (`https://` only, no quotes/CR/LF/control chars) and strip proxy env vars in `updater.rs`.
   - *Exclusions*: No relaxation of `capabilities/default.json`; no external network origins added to CSP.

2. **`W4-F1`: Worktree Diff Review & Pre-Merge Gate**
   - *In Scope*: `inspect_worktree_diff` (working tree + untracked + optional `base_ref` diff, per-file/total size caps, binary detection, ANSI/control-char stripping, `git_gate` secret check, optional `memory_graph` diff impact), `commit_worktree` (mandatory pre-commit `git_gate` enforcement unless explicit CLI `--bypass-gate`), `discard_worktree_changes` (canonical worktree-scoped path safety + `dry_run`); CLI `cage worktrees diff|commit|discard`; Desktop `审查变更` `InspectorDrawer` + `?demo=1` fixtures.
   - *Exclusions*: Full 3-way visual merge/rebase conflict editor (delegated to IDE/git CLI).

3. **`W4-F2`: Isolated Worktree Provisioning & Multi-Terminal Launch**
   - *In Scope*: `create_agent_worktree` (strict branch slug validation, `<repo>/.worktrees/<slug>` creation, safe `.worktreeinclude` / `.env*` copy without overwriting, free ephemeral port allocation avoiding live listening ports, preflight `audit_repo_trust`), `system::launch_command_in_terminal` supporting Ghostty, iTerm2, Warp, WezTerm, and Terminal.app (plus `wezterm` discovery in `detect_installed_apps`); CLI `cage worktrees create`; Desktop `新建隔离工作区` drawer & `默认终端` setting.
   - *Exclusions*: Default automatic symlinking of `node_modules/` / `target/` / `.venv/` (strictly opt-in via CLI `--link-deps` only, never forced).

4. **`W4-F3`: Sandbox Environment Secret Scrubbing & Read-Only `review` Profile**
   - *In Scope*: `SandboxProfileKind::Review` (read-only workspace, denies workspace writes including `.git/hooks`, `.git/config`, `.claude/*`, `.mcp.json`, `.vscode/`, loopback-only network), `SandboxEnvPolicy::{Scrub, Inherit}` (`Scrub` default for `strict`/`offline`/`review`; `Inherit` default for `workspace`), dual-layer `scrub_environment` (secret key-name patterns + `guard::scan_secret_dlp_hits` value scan, returning key names only), `--pass-env VAR` allowlist; CLI `cage run --profile review --env-policy ... --pass-env ...`; Desktop `只读审查` segment, `环境变量隔离` toggle, key-names-only `已屏蔽` list, and `额外可写目录` input.
   - *Exclusions*: Kernel extensions, Lima/Docker/Apple Virtualization microVMs, or `DYLD_*` dynamic linker interposition.

5. **`W4-F4`: Cross-Agent Session Handoff Brief & One-Click Terminal Resume**
   - *In Scope*: Deterministic offline `generate_session_handoff` extracting goal, touched files, recent errors, git status, and quoted untrusted telemetry wrapped inside fenced/delimited context, fully redacted via `guard::redact_secrets_in_text`; `build_resume_command` for Claude Code, Codex CLI, and OpenCode; CLI `cage sessions handoff|resume`; Desktop `交接摘要` drawer & `继续会话` actions in `OverviewView` and `RuntimeView`.
   - *Exclusions*: Automatic background calls to paid external LLMs for summarization.

### 2.2 P1 — High-Value Workflow Loop & Parity

6. **`W4-F5`: Interactive Desktop Approval Bridge (`approval.rs`)**
   - *In Scope*: Local Unix domain socket `~/.config/cage/approval.sock` (`0600` in `0700` dir) with `LOCAL_PEERCRED` UID verification, cryptographic single-use `request_id`, `<50ms` fail-fast connect when `Cage.app` is offline, `55s` default timeout (configurable `5..=120s`), synchronous Claude `PermissionRequest` decision JSON stdout (`allow`/`deny`), deterministic `Block` rule non-bypassability; CLI `cage attention approve|deny`; Tauri listener + `MenuBarPopover` / `OverviewView` `实时审批` card.
   - *Exclusions*: Remote/cloud push approvals or intercepting non-hook raw PTY stdin streams.

7. **`W4-F6`: `cage tui` Wave 2–4 Parity Upgrade**
   - *In Scope*: Upgrade `crates/cage-cli/src/tui.rs` from 4 to 6 tabs (`Overview`, `Sessions`, `Worktrees`, `Ports`, `Cost`, `Guard`) with DLP-redacted excerpts, interactive kill/ack/diff-modal bindings, and zero regression on existing `Ports` / `Cost` / `Overview` flows.
   - *Exclusions*: Embedded terminal multiplexer or mouse-driven IDE split panes.

8. **`W4-F7`: Launch Presets, Focus Alerts & CLI/Desktop Parity Polish**
   - *In Scope*: `LaunchPreset`s in `CageConfig` (zero API keys enforced via DLP check), `notify_filter` (`all | approvals | off`) & `notify_sound`, CLI `cage clean`, `cage presets list|add|remove`, `cage run --preset <NAME>`, `cage mcp gateway register <AGENT>`, Desktop `一键接入网关`, `opencode` skill sync target, wiring `scan_staged_secrets_cmd` in `GuardCleanerView`, inline `工作区信任` badge, and `README.md` alignment (performed in M5).
   - *Exclusions*: Version bumps (locked at `0.5.0`), `App.tsx` speculative refactoring unrelated to Wave 4, or cloud preset sync.

### 2.3 P2 / Deferred (Explicitly Out of Scope for Wave 4)
- Embedded `xterm.js` / PTY terminal panes inside `Cage.app` (preserves lightweight native resource footprint).
- Lima / Docker / Apple Virtualization microVM sandboxes.
- Cloud telemetry, team policy servers, Slack/Discord webhooks, or automated PR merging loops.

---

## 3. Architecture & Frozen Interface Contracts

### 3.1 `crates/cage-core` Module Boundaries & Backward-Compatibility Rules
All Wave 4 additions live in `crates/cage-core/src/` (30 existing modules + new `pub mod approval;` exported in `crates/cage-core/src/lib.rs`).
- **Strict Backward Compatibility**:
  1. Existing public functions (`sandbox::preview_sandbox_profile`, `sandbox::run_sandboxed_command`, `system::send_macos_notification`, `system::open_dir_in_app`, `worktrees::scan_worktrees`, `worktrees::prune_worktree`, `guard::evaluate_hook_payload_with_event`) **keep their exact signatures** as wrapper functions delegating to new `_with_options` / `_with_sound` siblings where extended.
  2. All newly added fields on existing serialized structs (`CageConfig`, `SandboxProfilePreview`, `McpGatewayStatus`, `TrayPopoverState`, `WorktreeCreateResult`) **must** carry `#[serde(default)]` (with custom default functions where non-zero/non-false) so existing `~/.config/cage/config.json` files and existing struct literals compile and deserialize cleanly.
  3. Visibility promotions needed for `W4-S0` (`safe_kill_managed_pid`):
     - `ports::is_protected_system_process(name: &str) -> bool` -> `pub fn`
     - `sessions::classify_running_agent(name: &str, cmd: &str) -> Option<(&'static str, &'static str)>` -> `pub fn`
     - `audit::classify_ai_process(name: &str, cmd: &str) -> Option<String>` -> `pub fn`

### 3.2 `W4-S0` Hardening Contracts

#### A. `crates/cage-core/src/updater.rs`
```rust
pub(crate) fn sanitize_curl_url(raw: &str) -> Result<String>;
pub(crate) fn sanitize_curl_header_value(raw: &str) -> Result<String>;
fn clear_proxy_env(cmd: &mut std::process::Command);
```
- `sanitize_curl_url`: trims `raw`; rejects empty string, non-`https://` scheme (case-insensitive check, normalized lowercase scheme or strict `starts_with("https://")`), and any character matching `c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\')`.
- `sanitize_curl_header_value`: rejects/strips `\r`, `\n`, `\0`, `"`, `\`.
- `clear_proxy_env`: invokes `cmd.env_remove(...)` on `http_proxy`, `https_proxy`, `all_proxy`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` alongside `--noproxy *` on every `/usr/bin/curl` invocation (`curl_get_direct` and `curl_download_asset_direct`).
- `curl_download_asset_direct`: calls `sanitize_curl_url(redirect_url)?` before passing `redirect_url` to `curl_get_direct`.

#### B. `crates/cage-core/src/system.rs` (`safe_kill_managed_pid`)
```rust
pub fn safe_kill_managed_pid(pid: u32) -> Result<String>;
```
- Rejects `pid <= 1 || pid == std::process::id()`.
- Refreshes `sysinfo::System` for `Pid::from_u32(pid)` with `ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always)`; returns `CageError::NotFound` if absent.
- Rejects if `crate::ports::is_protected_system_process(&name)` is true, OR `cmd` starts with `/system/`, `/usr/libexec/`, `/usr/sbin/`, `/sbin/`, OR `name` is `cage`, `cage-desktop`, interactive login shell (`zsh`, `bash`, `sh`, `fish`, `dash`, `tcsh`), OR non-helper GUI bundle binary under `.app/Contents/MacOS/` unless classified as an AI app/agent.
- Requires PID to match at least one managed target:
  1. `crate::orphans::is_orphan_process_candidate(pid, ppid, &name, &cmd).is_some()`, OR
  2. `crate::sessions::classify_running_agent(&name, &cmd).is_some()`, OR
  3. `crate::audit::classify_ai_process(&name, &cmd).is_some()`, OR
  4. `crate::ports::scan_ports(true)?` contains an entry with `p.pid == pid && p.is_dev`.
- Sends `sysinfo::Signal::Term` (`kill_with(Signal::Term)`) and returns descriptive `Ok(String)`.

#### C. `apps/desktop/src-tauri/src/lib.rs` (`validate_safe_export_path`, `export_cost_report`, `kill_process_pid`)
```rust
fn validate_safe_export_path(path: &Path, allowed_exts: &[&str]) -> Result<PathBuf, String>
```
1. Reject if `path.as_os_str()` contains `\0`, `\r`, `\n`, or if `path.components()` contains `Component::ParentDir` (`..`).
2. Require lowercase `path.extension()` in `allowed_exts`.
3. Reject if `fs::symlink_metadata(path)` succeeds and (`m.file_type().is_symlink() || m.is_dir()`).
4. **Canonical Ancestor Resolution**:
   - Walk upward from `path.parent()` until the nearest existing directory `ancestor`, collecting `Component::Normal` tail segments.
   - Verify no existing intermediate directory component is a symlink whose resolved target escapes `canon_home` / `canon_temp_dir` or enters a forbidden path.
   - Canonicalize `ancestor` via `fs::canonicalize(&ancestor)`, rejoin remaining `Normal` segments -> `canon_path`.
5. **Root Allowlist & Forbidden Path Blocklist on `canon_path`**:
   - Must start with `canon_home` (`fs::canonicalize(home)`) OR `canon_temp_dir` (`fs::canonicalize(std::env::temp_dir())`, supporting isolated unit/E2E temp dirs).
   - Reject system roots (`/system/`, `/library/`, `/applications/`, `/etc/`, `/usr/`, `/bin/`, `/sbin/`, `/private/etc/`, `/volumes/`).
   - Reject any case-insensitive match for forbidden directory segments: `/.ssh/`, `/.aws/`, `/.gnupg/`, `/.kube/`, `/.docker/`, `/.config/`, `/.claude/`, `/.codex/`, `/.cursor/`, `/.gemini/`, `/.local/`, `/library/`, `/.git/`.
   - Reject sensitive filename/dotfiles: `.env`, `.env.*`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.zshrc`, `.zshenv`, `.zprofile`, `.bashrc`, `.bash_profile`, `.profile`.
6. Return `Ok(canon_path)`. Callers (`export_cost_report`, `export_weekly_report`, `export_session_transcript_cmd`, `export_project_graph_report(project_path: String, write_to_repo: bool)` at `apps/desktop/src-tauri/src/lib.rs:1157, 2434`, and `save_session_handoff_cmd`) MUST write strictly to the returned `PathBuf`. Specifically, in `export_project_graph_report` (`crates/cage-core/src/memory.rs:568-600`), when `write_to_repo == true`, the target `PathBuf::from(&project_path).join("GRAPH_REPORT.md")` (written at `memory.rs:593-594`) MUST be validated via canonical path / `validate_safe_export_path(..., &["md"])` before writing.
7. `export_cost_report` MUST call `let safe_path = validate_safe_export_path(&path, &[norm_fmt.as_str()])?;` before `fs::create_dir_all` and `fs::write`.
8. `kill_process_pid(pid: u32) -> Result<String, String>` delegates directly to `cage_core::system::safe_kill_managed_pid(pid).map_err(|e| e.to_string())`.

#### D. `apps/desktop/src-tauri/tauri.conf.json` (`security.csp` & `security.devCsp`)
Tauri 2 injects CSP via `<meta http-equiv="Content-Security-Policy">`. Because `<meta>` CSP rejects `frame-ancestors` (emitting WebKit/Chromium console errors), `frame-ancestors` is intentionally omitted while keeping strict script/object/base/form/connect controls:
```json
"security": {
  "csp": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost; object-src 'none'; base-uri 'self'; form-action 'self'",
  "devCsp": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost http://localhost:1420 ws://localhost:1420; object-src 'none'; base-uri 'self'; form-action 'self'"
}
```
- Zero `'unsafe-eval'`, zero `'unsafe-inline'` in `script-src` (prod), zero remote HTTP/HTTPS origins, compatible with React inline `style={{...}}`, `index.html` SVG `data:` favicon, `URL.createObjectURL(blob)` exports, and Tauri 2 IPC (`ipc: http://ipc.localhost https://ipc.localhost`).

---

### 3.3 Frozen Core, CLI, Tauri IPC & TypeScript Contracts (`W4-F1` – `W4-F7`)

> **1-to-1 Field Reconciliation Guarantee**: Rust `snake_case` struct fields serialize 1-to-1 into TypeScript interfaces (`types.ts`) and `?demo=1` fixtures (`demoData.ts`). Tauri IPC command parameters use Rust `snake_case` and are invoked from React with Tauri 2 automatic `camelCase` key mapping (explicitly noted per command).

#### `W4-F1`: Worktree Diff Review & Pre-Merge Gate

- **Rust Core (`crates/cage-core/src/worktrees.rs`)**:
  ```rust
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct WorktreeDiffFile {
      pub path: String,
      pub status: String, // "M" | "A" | "D" | "R" | "U"
      pub additions: usize,
      pub deletions: usize,
      pub is_binary: bool,
      pub truncated: bool,
      pub patch: String, // ANSI/control-char stripped; capped 64KB/file, 256KB total
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct WorktreeDiffReport {
      pub worktree_path: String,
      pub branch: String,
      pub base_ref: String,
      pub total_files: usize,
      pub total_additions: usize,
      pub total_deletions: usize,
      pub truncated_total: bool,
      pub files: Vec<WorktreeDiffFile>,
      pub secret_scan: crate::git_gate::StagedSecretsReport,
      pub diff_impact: Option<crate::memory_graph::GitDiffImpactReport>,
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct WorktreeCommitResult {
      pub ok: bool,
      pub worktree_path: String,
      pub branch: String,
      pub commit_sha: Option<String>,
      pub gate_report: crate::git_gate::PreCommitGateReport,
      pub message: String,
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct WorktreeDiscardResult {
      pub ok: bool,
      pub worktree_path: String,
      pub dry_run: bool,
      pub discarded_files: Vec<String>,
      pub message: String,
  }

  pub fn inspect_worktree_diff(
      worktree_path: &str,
      base_ref: Option<&str>,
      include_untracked: bool,
  ) -> Result<WorktreeDiffReport>;

  pub fn commit_worktree(
      worktree_path: &str,
      message: &str,
      stage_all: bool,
      bypass_gate: bool,
  ) -> Result<WorktreeCommitResult>;

  pub fn discard_worktree_changes(
      worktree_path: &str,
      files: &[String], // empty => discard all modified + untracked in worktree
      dry_run: bool,
  ) -> Result<WorktreeDiscardResult>;
  ```
  - *Implementation Notes*:
    - Validate `base_ref`: reject leading `-`, `\r`, `\n`, `\0`, whitespace, `..` traversal in ref paths.
    - `inspect_worktree_diff`: gracefully maps `Err` from `memory_graph::analyze_git_diff_impact_with_options` (e.g., repos without parsable source files) to `diff_impact: None`. Also scans untracked/unstaged diff hunks via `git_gate::scan_git_diff_secrets` + `guard::scan_secret_dlp_hits`.
    - `commit_worktree`: rejects empty `message`; passes `-m` via `Command::arg` (zero shell); when `stage_all`, stages first (`git add -A`), then runs `git_gate::run_pre_commit_gate(&wt, false)` unless `bypass_gate == true`; if `!gate.passed`, returns `Ok(WorktreeCommitResult { ok: false, commit_sha: None, gate_report, message })` without running `git commit`.
    - `discard_worktree_changes`: validates every entry in `files` (rejects `..`, absolute paths, `.git` prefix, symlink escapes, and verifies canonical parent `starts_with(&worktree_canon)`).

- **CLI (`crates/cage-cli/src/main.rs` -> `WorktreeCommands`)**:
  - `cage worktrees diff <PATH> [--base <REF>] [--no-untracked] [--json]`
  - `cage worktrees commit <PATH> -m <MSG> [--all] [--bypass-gate] [--json]` (exits `2` if `!res.ok` due to gate block)
  - `cage worktrees discard <PATH> [--file <FILE>...] [--dry-run] [--json]`

- **Tauri IPC (`apps/desktop/src-tauri/src/lib.rs`)**:
  - `inspect_worktree_diff_cmd(worktree_path: String, base_ref: Option<String>, include_untracked: Option<bool>) -> Result<WorktreeDiffReport, String>` (JS: `{ worktreePath, baseRef, includeUntracked }`)
  - `commit_worktree_cmd(worktree_path: String, message: String, stage_all: bool, bypass_gate: Option<bool>) -> Result<WorktreeCommitResult, String>` (JS: `{ worktreePath, message, stageAll, bypassGate }`)
  - `discard_worktree_changes_cmd(worktree_path: String, files: Vec<String>, dry_run: bool) -> Result<WorktreeDiscardResult, String>` (JS: `{ worktreePath, files, dryRun }`)

#### `W4-F2`: Isolated Worktree Provisioning & Multi-Terminal Launch

- **Rust Core (`crates/cage-core/src/worktrees.rs` & `system.rs`)**:
  ```rust
  // worktrees.rs
  #[derive(Debug, Clone, Default, Serialize, Deserialize)]
  #[serde(default)]
  pub struct WorktreeCreateOptions {
      pub repo_path: String,
      pub branch: String,
      pub base_ref: Option<String>,
      pub copy_env: bool,
      pub allocate_port: bool,
      pub link_deps: bool, // strictly opt-in, default false
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct WorktreeCreateResult {
      pub ok: bool,
      pub repo_path: String,
      pub worktree_path: String,
      pub branch: String,
      pub copied_env_files: Vec<String>,
      pub linked_deps: Vec<String>,
      pub allocated_port: Option<u16>,
      pub repo_trust: crate::skills_guard::RepoTrustReport,
      #[serde(default)]
      pub launched_terminal: Option<String>,
      pub message: String,
  }

  pub fn create_agent_worktree(opts: &WorktreeCreateOptions) -> Result<WorktreeCreateResult>;
  ```
  - *Validation & Safety*:
    - Branch regex `^[A-Za-z0-9][A-Za-z0-9._/-]*$`; reject `..`, `//`, `@{`, trailing `.lock`, trailing `/`, shell metacharacters.
    - Target path: `<main_repo>/.worktrees/<slug>` where `slug = branch.replace('/', "-")`; fail if non-empty target exists.
    - When `copy_env`: reads `.worktreeinclude` (if present) plus `.env`, `.env.local`, `.envrc` in `main_repo`, rejecting symlinks/paths escaping `main_repo` and never overwriting existing destination files.
    - When `allocate_port`: picks first unused port in `3001..=3999` / `8001..=8999` avoiding `ports::scan_ports(false)` AND verified via `TcpListener::bind(("127.0.0.1", port))`, writing `PORT=<port>` to `.env.cage.local` (if non-existent) and adding `.worktrees/` / `.env.cage.local` to `.git/info/exclude`.
    - Always runs `skills_guard::audit_repo_trust(&wt_path)` and returns `repo_trust`.

  ```rust
  // system.rs
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct TerminalLaunchResult {
      pub terminal_id: String,
      pub terminal_name: String,
      pub bundle_id: String,
      pub cwd: String,
      pub command: String,
      pub launched: bool,
      pub message: String,
  }

  pub fn list_available_terminals() -> Vec<InstalledApp>;
  pub fn resolve_preferred_terminal(preferred_id: &str) -> Option<InstalledApp>;
  pub fn launch_command_in_terminal(
      terminal_id: &str, // "auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal"
      cwd: &Path,
      command: &str,
  ) -> Result<TerminalLaunchResult>;
  ```
  - *Terminal Discovery & Safe Launch*:
    - Add `wezterm` (`com.github.wez.wezterm`, `/Applications/WezTerm.app`) to `detect_installed_apps` and `open_dir_in_app` allowlist.
    - `"auto"` priority order among installed terminals: `ghostty` -> `iterm2` -> `warp` -> `wezterm` -> `terminal`.
    - Reject non-directory `cwd` or control characters (`\0` inside `command`).
    - Use argv-safe dispatch (zero raw string interpolation into AppleScript `"do script \"...\""`):
      - `ghostty`: `open -na Ghostty.app --args --working-directory=<cwd> -e /bin/zsh -lc <cmd>`
      - `wezterm`: `open -na WezTerm.app --args start --cwd <cwd> -- /bin/zsh -lc <cmd>`
      - `iterm2`: `osascript` using `on run argv` (`write text (item 1 of argv)`)
      - `terminal`: `osascript` using `on run argv` (`do script (item 1 of argv)`)
      - `warp`: `0700` helper `.command` / `.sh` script under `~/.config/cage/launch/` opened via `open -a Warp <script>` (or `open "warp://action/new_tab?path=..."` + script).

- **CLI (`WorktreeCommands`)**:
  - `cage worktrees create <BRANCH> [--repo <PATH>] [--base <REF>] [--copy-env] [--allocate-port] [--link-deps] [--agent <AGENT>] [--profile <PROFILE>] [--terminal <TERM>] [--dry-run] [--json]`
- **Tauri IPC**:
  - `create_agent_worktree_cmd(repo_path: String, branch: String, base_ref: Option<String>, copy_env: bool, allocate_port: bool, agent: Option<String>, profile: Option<String>, terminal: Option<String>) -> Result<WorktreeCreateResult, String>` (JS: `{ repoPath, branch, baseRef, copyEnv, allocatePort, agent, profile, terminal }`)
  - `get_available_terminals_cmd() -> Vec<InstalledApp>`
  - Update `launch_sandbox_terminal(profile: String, workspace: String, agent: String, env_policy: Option<String>, allow_write: Option<Vec<String>>, terminal: Option<String>, pass_env: Option<Vec<String>>) -> Result<String, String>` (existing 3-arg JS calls remain 100% valid; routes via `system::launch_command_in_terminal` using `terminal.unwrap_or(cfg.preferred_terminal)`).

#### `W4-F3`: Sandbox Env Secret Scrubbing & `review` Profile

- **Rust Core (`crates/cage-core/src/sandbox.rs`)**:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum SandboxProfileKind {
      Workspace,
      Strict,
      Offline,
      Review,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum SandboxEnvPolicy {
      Scrub,
      Inherit,
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct SandboxProfilePreview {
      pub profile: String,
      pub workspace: String,
      pub supported_on_os: bool,
      pub denied_read_paths: Vec<String>,
      pub allowed_write_paths: Vec<String>,
      pub denied_workspace_writes: Vec<String>,
      pub network_mode: String,
      pub seatbelt_sbpl: String,
      pub sample_commands: Vec<String>,
      #[serde(default = "default_env_policy_str")]
      pub env_policy: String,          // "scrub" | "inherit"
      #[serde(default)]
      pub stripped_env_keys: Vec<String>, // key names ONLY, NEVER values
  }

  pub fn scrub_environment(
      env: &[(String, String)],
      policy: SandboxEnvPolicy,
      pass_env: &[String],
  ) -> (Vec<(String, String)>, Vec<String>);

  pub fn preview_sandbox_profile_with_options(
      profile: SandboxProfileKind,
      workspace: &Path,
      extra_write_paths: &[PathBuf],
      env_policy: Option<SandboxEnvPolicy>,
      pass_env: &[String],
  ) -> SandboxProfilePreview;

  pub fn run_sandboxed_command_with_options(
      profile: SandboxProfileKind,
      workspace: &Path,
      extra_write_paths: &[PathBuf],
      env_policy: Option<SandboxEnvPolicy>,
      pass_env: &[String],
      command: &[String],
  ) -> Result<i32>;
  ```
  - *Rules*:
    - `SandboxProfileKind::parse`: `"review" | "read-only" | "readonly" => Ok(Self::Review)`.
    - `SandboxEnvPolicy::default_for_profile`: `Strict | Offline | Review => Scrub`, `Workspace => Inherit`.
    - `Review` SBPL: excludes `workspace` and `extra_write_paths` from `allowed_write_paths` (writes permitted only in `/tmp`, `/private/tmp`, `/private/var/folders`, `/dev`), explicitly denies writes to `<workspace>/.git`, `<workspace>/.claude`, `<workspace>/.mcp.json`, `<workspace>/.vscode`, denies reading credential stores (`Strict`/`Offline` rules), and sets loopback-only outbound network (`"loopback-only"`).
    - `scrub_environment`: in `Scrub` mode, strips keys matching secret patterns (`*_KEY`, `*_SECRET*`, `*_TOKEN*`, `*PASSWORD*`, `*PASSWD*`, `*CREDENTIAL*`, `*AUTH*`, `DATABASE_URL`, `REDIS_URL`, `AWS_*`, `AZURE_*`, `GCP_*`, `GOOGLE_APPLICATION_CREDENTIALS`, `SSH_AUTH_SOCK`, `NPM_TOKEN`, `DOCKER_AUTH_CONFIG`, `GITHUB_TOKEN`, `GH_TOKEN`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) **AND** any variable whose value matches `!crate::guard::scan_secret_dlp_hits(&val).is_empty()`, unless explicitly listed in `pass_env` or POSIX safe baseline (`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `COLORTERM`, `LANG`, `LC_*`, `TMPDIR`, `NO_PROXY`, `no_proxy`). Uses `cmd.env_clear().envs(filtered)` in `run_sandboxed_command_with_options`. Never logs or serializes variable values.
    - Existing `preview_sandbox_profile` & `run_sandboxed_command` remain intact as wrappers calling `*_with_options(..., None, &[])`.

- **CLI (`Commands::Run`)**:
  - `cage run [--profile workspace|strict|offline|review] [--env-policy scrub|inherit] [--pass-env <VAR>...] [--allow-write <DIR>...] [--preset <NAME>] [--dry-run] [--json] -- <CMD...>`
- **Tauri IPC & TypeScript Types**:
  - Update `preview_sandbox_profile_cmd(profile: String, workspace: Option<String>, env_policy: Option<String>, allow_write: Option<Vec<String>>, pass_env: Option<Vec<String>>) -> Result<SandboxProfilePreview, String>` (JS: `{ profile, workspace, envPolicy, allowWrite, passEnv }`).
  - M4 must widen all 5 TypeScript `SandboxProfile` union sites (`apps/desktop/src/App.tsx:3291, 3318` and `apps/desktop/src/views/GuardCleanerView.tsx:40, 44, 81`) from `"workspace" | "strict" | "offline"` to `"workspace" | "strict" | "offline" | "review"`.

#### `W4-F4`: Cross-Agent Session Handoff & Resume

- **Rust Core (`crates/cage-core/src/sessions.rs`)**:
  ```rust
  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct SessionHandoffReport {
      pub session_id: String,
      pub source_agent: String,
      pub target_agent: String,
      pub project_name: String,
      pub project_path: String,
      pub branch: Option<String>,
      pub goal_summary: String,
      pub touched_files: Vec<String>,
      pub recent_errors: Vec<String>,
      pub git_status_short: Vec<String>,
      pub prompt_markdown: String, // 100% redacted via guard::redact_secrets_in_text
      pub char_count: usize,
      pub written_path: Option<String>,
      pub redacted: bool,
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct ResumePlan {
      pub session_id: String,
      pub agent_id: String,
      pub cwd: String,
      pub argv: Vec<String>,
      pub shell_command: String,
      pub supported: bool,
      pub note: String,
  }

  pub fn generate_session_handoff(
      session_ref: &str,
      target_agent: &str,
      max_chars: usize,
      write_path: Option<&Path>,
  ) -> Result<SessionHandoffReport>;

  pub fn build_resume_command(session_ref: &str) -> Result<ResumePlan>;
  ```
  - *Security*: Resolves `session_ref` strictly through `transcripts` agent-log discovery (no arbitrary file reads); redacts all extracted fields through `guard::redact_secrets_in_text`; frames transcript/error excerpts inside quoted `<telemetry_context>` delimiters; default write destination is `~/.config/cage/handoffs/<id>.md` (`0600`) or `<project>/.cage/handoff.md` (with `.cage/` added to `.git/info/exclude`). `build_resume_command` validates raw ID characters (`^[A-Za-z0-9_.:-]+$`) and maps `claude:<id>` -> `["claude", "--resume", id]`, `codex:<id>` -> `["codex", "resume", id]`, `opencode:<id>` -> `["opencode", "-s", id]`.

- **CLI (`SessionCommands`)**:
  - `cage sessions handoff <SESSION_REF> [--target claude|codex|gemini|opencode|generic] [--max-chars 6000] [--write [PATH]] [--json]`
  - `cage sessions resume <SESSION_REF> [--terminal auto|ghostty|iterm2|warp|wezterm|terminal] [--dry-run] [--json]`
- **Tauri IPC**:
  - `generate_session_handoff_cmd(session_ref: String, target_agent: String, max_chars: Option<usize>) -> Result<SessionHandoffReport, String>` (JS: `{ sessionRef, targetAgent, maxChars }`)
  - `save_session_handoff_cmd(session_ref: String, target_agent: String, out_path: Option<String>) -> Result<SessionHandoffReport, String>` (validates `out_path` via `validate_safe_export_path(p, &["md", "markdown"])`; JS: `{ sessionRef, targetAgent, outPath }`)
  - `resume_session_in_terminal_cmd(session_ref: String, terminal: Option<String>) -> Result<TerminalLaunchResult, String>` (JS: `{ sessionRef, terminal }`)

#### `W4-F5`: Interactive Desktop Approval Bridge (`crates/cage-core/src/approval.rs`)

- **Rust Core (`crates/cage-core/src/approval.rs`)**:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum ApprovalDecision {
      Allow,
      Deny,
      Timeout,
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct PendingApprovalRequest {
      pub request_id: String, // cryptographic random 128-bit hex token
      pub agent: String,
      pub project: String,
      pub cwd: Option<String>,
      pub tool_name: String,
      pub summary: String,      // redacted via guard::redact_secrets_in_text
      pub rule_verdict: Option<String>,
      pub created_at: DateTime<Utc>,
      pub expires_at: DateTime<Utc>,
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct ApprovalDecisionMessage {
      pub request_id: String,
      pub decision: ApprovalDecision,
      pub reason: Option<String>,
  }

  pub fn default_approval_socket_path() -> Option<PathBuf>; // CAGE_APPROVAL_SOCK override or ~/.config/cage/approval.sock
  pub fn generate_request_id() -> String;
  pub fn bind_approval_listener_at(sock_path: &Path) -> Result<std::os::unix::net::UnixListener>;
  pub fn request_interactive_approval(
      req: &PendingApprovalRequest,
      timeout: Duration,
  ) -> Result<Option<ApprovalDecisionMessage>>; // <50ms connect fail-fast => Ok(None)
  pub fn request_interactive_approval_at(
      sock_path: &Path,
      req: &PendingApprovalRequest,
      timeout: Duration,
  ) -> Result<Option<ApprovalDecisionMessage>>;
  pub fn send_approval_resolution(
      request_id: &str,
      decision: ApprovalDecision,
      reason: Option<&str>,
  ) -> Result<bool>;
  pub fn send_approval_resolution_at(
      sock_path: &Path,
      request_id: &str,
      decision: ApprovalDecision,
      reason: Option<&str>,
  ) -> Result<bool>;
  ```
  - *Socket Security, macOS `sun_path` Limit & Hook Integration*:
    - Socket dir (e.g. `~/.config/cage/`) enforced `0700`; socket file `approval.sock` set `0600` immediately after bind; stale non-socket or symlinked paths rejected/cleaned safely before bind.
    - **macOS 104-byte `AF_UNIX` `sun_path` enforcement & testability**: `default_approval_socket_path()` honors an optional non-empty `CAGE_APPROVAL_SOCK` env override; `bind_approval_listener_at`, `request_interactive_approval_at`, and `send_approval_resolution_at` accept an explicit `sock_path: &Path` (with the non-`_at` functions delegating via `default_approval_socket_path()`). All socket helpers MUST validate `sock_path.as_os_str().len() <= 103` bytes (macOS `sockaddr_un.sun_path` is 104 bytes including NUL) before `bind`/`connect`, returning a descriptive error if exceeded. Rust unit tests and E2E tests MUST use `*_at` or `CAGE_APPROVAL_SOCK` with short `/tmp` or short relative socket paths (`<= 103` bytes) so long macOS `$TMPDIR` paths (~109 bytes under `/private/var/folders/...`) never fail with `AF_UNIX path too long`.
    - macOS peer UID check using `libc 0.2.191`: `getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERCRED, &mut xucred, &mut len)` verifying `cred.cr_uid == libc::geteuid()` (`#[cfg(target_os = "linux")]` fallback uses `SO_PEERCRED` for cross-platform compilation).
    - Line-delimited JSON protocol: `{"op":"request","payload":...}` and `{"op":"resolve","request_id":"...","decision":"allow"|"deny","reason":...}`.
    - In `cage hook PermissionRequest`:
      1. Run deterministic `guard.rs` evaluation (`Block` rules + `budget_guard_mode == "block"`) first — deterministic `Block` ALWAYS exits `2` and **cannot** be overridden interactively.
      2. If allowed/warned and `cfg.interactive_approval` is `true`, call `request_interactive_approval` with `Duration::from_secs(cfg.approval_timeout_secs.clamp(5, 120))` (default `55s`).
      3. On `Allow` -> print `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}` and exit `0`.
      4. On `Deny` -> print `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"..."}}}`, log `GuardEvent`, and exit `0`.
      5. On `Ok(None)` (socket offline / `<50ms` fail-fast) or `Timeout` -> record passive `AttentionEvent` (`ApprovalWait`) and exit `0` with **no** stdout JSON so Claude falls back to its terminal prompt without hanging.

- **CLI (`AttentionCommands`)**:
  - `cage attention approve <REQUEST_ID> [--reason <TEXT>] [--json]`
  - `cage attention deny <REQUEST_ID> [--reason <TEXT>] [--json]`
- **Tauri IPC & Events**:
  - `TrayPopoverState` gains `#[serde(default)] pub pending_approvals: Vec<PendingApprovalRequest>`. Note: `apps/desktop/src-tauri/src/lib.rs:2659` (`tray_popover_state_serializes_expected_json_keys`) constructs `TrayPopoverState` explicitly without `..Default::default()`, so M4 MUST initialize `pending_approvals: vec![]` there (as well as at `lib.rs:1661` and `DEMO_TRAY_POPOVER_STATE` in `demoData.ts`).
  - Commands:
    - `list_pending_approvals_cmd() -> Vec<PendingApprovalRequest>`
    - `resolve_approval_request_cmd(request_id: String, allow: bool, reason: Option<String>) -> Result<bool, String>` (JS: `{ requestId, allow, reason }`)
  - Events: `cage://approval-request` (`PendingApprovalRequest`), `cage://approval-resolved` (`{ request_id, decision }`).

#### `W4-F6`: `cage tui` 6-Tab Architecture & Keybindings (`crates/cage-cli/src/tui.rs`)

- **Tab Enum**:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  enum Tab {
      Overview = 0,
      Sessions = 1,
      Worktrees = 2,
      Ports = 3,
      Cost = 4,
      Guard = 5,
  }
  ```
- **Tab Layout & Data Sources**:
  1. `[1] Overview`: System pulse, today/monthly spend, active block, unacked attention count, top live sessions & audit summary (`StatusSnapshot`).
  2. `[2] Sessions`: Live sessions table (agent, project, state, `context%`, cost, redacted `last_tool`) + unacked attention events pane (`sessions::scan_live_sessions`, `attention::read_attention_events`).
  3. `[3] Worktrees`: Worktree list (repo, branch, dirty count, collision badges) + `[d]` toggleable unified diff preview modal (`worktrees::scan_worktrees`, `worktrees::inspect_worktree_diff`, excerpts redacted via `guard::redact_secrets_in_text`).
  4. `[4] Ports`: Listening ports table + orphan process summary bar (`ports::scan_ports`, `orphans::scan_orphan_processes`).
  5. `[5] Cost`: 30-day model/project spend + subscription quotas + cache-waste summary (`cost::analyze_costs`, `quota::collect_subscription_quotas`).
  6. `[6] Guard`: Recent redacted Guard events + Security Audit & MCP findings (`guard::read_guard_events`, `audit::run_audit_with_options`, or `StatusSnapshot.audit` / `audit::run_audit_multi` per `crates/cage-core/src/audit.rs:106-125`).
- **Keybindings**:
  - `1`..`6`: jump directly to tab `0`..`5`
  - `Tab` / `BackTab`: cycle `(idx + 1) % 6` / `(idx + 5) % 6`
  - `j` / `Down`, `k` / `Up`: move row selection in active tab table
  - `r`: force refresh all tab state
  - `a`: toggle all/dev ports (in `Ports`) OR acknowledge selected attention event (in `Sessions`)
  - `x`: open kill confirmation for selected port (in `Ports`) OR selected live session PID via `safe_kill_managed_pid` (in `Sessions`)
  - `d`: toggle diff preview modal for selected worktree (in `Worktrees`)
  - `q` / `Esc`: close modal if open, otherwise quit TUI

#### `W4-F7`: Launch Presets, Focus Alerts & Parity Polish

- **Rust Core (`crates/cage-core/src/config.rs` & `mcp_gateway.rs`)**:
  ```rust
  // config.rs
  #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
  #[serde(default)]
  pub struct LaunchPreset {
      pub name: String,
      pub agent: String,           // "claude" | "codex" | "opencode" | "gemini" | "aider" | "zsh"
      pub sandbox_profile: String, // "workspace" | "strict" | "offline" | "review"
      pub env_policy: String,      // "scrub" | "inherit"
      pub terminal_id: String,     // "auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal"
      pub allow_write: Vec<String>,
      pub pass_env: Vec<String>,
      pub prompt_prefix: String,   // validated: zero DLP secret hits allowed
  }
  ```
  - `CageConfig` additions (all `#[serde(default = "...")]`):
    - `preferred_terminal: String` (`"auto"`)
    - `interactive_approval: bool` (`true`)
    - `approval_timeout_secs: u64` (`55`)
    - `notify_filter: String` (`"all"` — `"all" | "approvals" | "off"`)
    - `notify_sound: bool` (`true`)
    - `launch_presets: Vec<LaunchPreset>`
  - Validation helper `upsert_launch_preset(cfg: &mut CageConfig, preset: LaunchPreset) -> Result<()>`: rejects empty name or any `guard::scan_secret_dlp_hits` match inside `preset.name` or `preset.prompt_prefix` (zero API keys in presets!).
  - `system::send_macos_notification_with_sound(title: &str, subtitle: &str, body: &str, play_sound: bool) -> Result<()>` (existing `send_macos_notification` calls with `play_sound = true`).
  - `mcp_gateway.rs`:
    ```rust
    pub fn register_gateway_client(agent_id: &str, dry_run: bool) -> Result<crate::mcp::McpActionResult>;
    pub fn register_gateway_multi(agent_id: &str, dry_run: bool) -> Result<Vec<crate::mcp::McpActionResult>>;
    pub fn get_mcp_gateway_clients_status() -> crate::mcp::CageMcpStatusOverview;
    ```
    And extend `McpGatewayStatus` with `#[serde(default)] pub targets: Vec<crate::mcp::CageMcpTargetStatus>` populated in `get_mcp_gateway_status`.

- **CLI (`crates/cage-cli/src/main.rs`)**:
  - `McpCommands::Gateway`: add `#[command(subcommand)] action: Option<GatewayCommands>` where:
    ```rust
    #[derive(Subcommand)]
    enum GatewayCommands {
        /// Register Cage Lazy MCP Gateway (`cage mcp gateway`) into AI client configs
        Register {
            /// Target client: claude | codex | cursor | opencode | gemini | antigravity | all
            #[arg(default_value = "all")]
            agent: String,
            #[arg(long)]
            dry_run: bool,
            #[arg(long)]
            status: bool,
            #[arg(long)]
            json: bool,
        },
    }
    ```
    When `action` is `None` (and `--status` / `--refresh-catalog` are false), `cage mcp gateway` continues serving stdio JSON-RPC identically — 100% preserving existing client configurations.
  - `Commands::Clean { #[arg(long)] all: bool, #[arg(long)] id: Vec<String>, #[arg(long)] dry_run: bool, #[arg(long)] json: bool }`
  - `Commands::Presets { #[command(subcommand)] action: PresetCommands }` (`List`, `Add`, `Remove`)
  - `SkillCommands::Sync` doc updated to include `opencode`.

- **Tauri IPC**:
  - `register_mcp_gateway_cmd(agent_id: String, dry_run: bool) -> Result<Vec<McpActionResult>, String>` (JS: `{ agentId, dryRun }`)
  - `get_mcp_gateway_clients_status_cmd() -> Result<CageMcpStatusOverview, String>`
  - `upsert_launch_preset_cmd(preset: LaunchPreset) -> Result<CageConfig, String>` (JS: `{ preset }`)
  - `delete_launch_preset_cmd(name: String) -> Result<CageConfig, String>` (JS: `{ name }`)
  - Reuse existing `audit_repo_trust_cmd(project_path: String) -> Result<RepoTrustReport, String>` (`lib.rs:1313`, already registered at `:2449`) in Sandbox/Worktree Launch flows.
  - `spawn_fast_event_watcher` & 30s ticker honor `cfg.notify_filter` (`"all" | "approvals" | "off"`) and `cfg.notify_sound`.

---

## 4. Interaction Design & `clean-ui-copy.md` UI Copy Specification

### 4.1 Desktop View Flows, Selector Preservation & `?demo=1` Fixtures

#### Selector Preservation Contract (Existing Playwright Smoke Tests)
Wave 4 **must not alter** existing selectors asserted by Tier 1–4 Playwright specs:
- Left sidebar `button.nav-item` labels: `"总览"`, `"项目记忆"`, `"运行时"`, `"AI 账单"`, `"Agent 与 MCP"`, `"护栏与清理"`, `"设置与授权"`.
- `SettingsView`: `"命令行工具"` + `"PATH"` button (`test_t1_f13_06`).
- `CommandPalette`: `.cmd-trigger` (`test_t1_f15_02`).
- `MenuBarPopover`: `?demo=1&view=popover` viewport `360×520`, zero horizontal overflow (`scrollWidth <= clientWidth`), and **the first 4 enabled visible `<button>` elements must handle clicks with `console_errors == []` and `page_errors == []`** (`test_t1_f1_05`).

#### Per-View Flows
1. **`RuntimeView` (`apps/desktop/src/views/RuntimeView.tsx`)**:
   - **Worktree Diff Review (`W4-F1`)**: In `worktrees` tab, each worktree row gains `审查变更` button (plus row click) opening `InspectorDrawer` (`变更审查 · ${branch}`). Top strip shows file/line delta tag, `密钥预检通过` / `拦截 ${n} 项风险` tag, and optional `memory_graph` blast-radius risk tag. File cards render expandable hunks with green/coral tint, `二进制文件` / `内容已截断` tags, and per-file 2-step `丢弃` (`确认丢弃` / `取消`). Sticky footer contains commit message input, `预检并提交`, and 2-step `丢弃全部`.
   - **Isolated Worktree Provisioning (`W4-F2`)**: Toolbar button `新建隔离工作区` opens `InspectorDrawer` (`所属仓库`, `分支名称`, `同步环境变量`, `分配独立端口`, `启动 Agent`, `安全档位` using `工作区`/`严格模式`/`断网隔离`/`只读审查`, `目标终端`, inline `工作区信任` badge, dynamic `可用端口 :${port} · .worktrees/${slug}` subtext, `创建并启动`, `仅创建工作区`).
   - **Session Handoff & Resume (`W4-F4`)**: `会话回放` `InspectorDrawer` header gains `交接摘要` and `继续会话` buttons. `交接摘要` opens `会话交接 · ${project}` with target agent picker, `已脱敏 · ${char_count} 字符` tag, redacted Markdown preview, `复制提示词`, `保存交接文件`, and `在新终端继续`.

2. **`OverviewView` (`apps/desktop/src/views/OverviewView.tsx`)**:
   - **Interactive Approval Card (`W4-F5`)**: When `pendingApprovals.length > 0`, renders amber-bordered `实时审批 · ${n}` card above `实时会话指挥台` showing `实时审批` tag, `${req.agent} · ${req.project}`, redacted `${req.tool_name} · ${req.summary}`, client-computed `剩余 ${secs}s` countdown, and `放行` / `拒绝` / `聚焦` buttons.
   - **Session Row Actions (`W4-F4`)**: Adds `交接` and `继续` buttons alongside `聚焦`, `记忆`, `/compact`, `终止`.

3. **`MenuBarPopover` (`apps/desktop/src/views/MenuBarPopover.tsx`)**:
   - Inside `待处理`, renders `pendingApprovals` above passive `attention_events` in a `360px`-safe compact card (`实时审批` tag, `剩余 ${secs}s`, truncated tool/summary, `放行` / `拒绝` / `聚焦`).
   - In `?demo=1`, `DEMO_PENDING_APPROVALS` contains 1 item; clicking `放行` removes it locally and triggers a clean toast with zero console/page errors.

4. **`GuardCleanerView` (`apps/desktop/src/views/GuardCleanerView.tsx`)**:
   - **Sandbox Section**: Keeps existing labels `工作区` (`workspace`), `严格模式` (`strict`), `断网隔离` (`offline`), and adds `只读审查` (`review`). M4 must widen the 5 TypeScript `SandboxProfile` union sites (`App.tsx:3291, 3318` and `GuardCleanerView.tsx:40, 44, 81`) to `"workspace" | "strict" | "offline" | "review"`.
   - Adds `环境变量隔离` `MacToggle` + expandable key-names-only badge `已屏蔽 · ${stripped_env_keys.length} 项变量`, `额外可写目录` input (disabled in `review`), `目标终端` picker, inline `工作区信任` tag, and `快捷启动预设` chips + `保存为预设`.
   - **Git Pre-Commit Gate**: Wires previously unused `scan_staged_secrets_cmd` via `对比范围` selector (`暂存区` / `近一次提交` / `主分支`).

5. **`McpSkillsView` (`apps/desktop/src/views/McpSkillsView.tsx`)**:
   - `gateway` tab: adds `一键接入网关` strip showing per-agent registration tags and `一键接入全部` button (`register_mcp_gateway_cmd`).
   - `skills` tab: adds `"opencode"` to default `targets` (`["agents", "claude", "codex", "cursor", "antigravity", "opencode"]`) and per-agent target selector in Skill drawer.

6. **`SettingsView` (`apps/desktop/src/views/SettingsView.tsx`)**:
   - `通知与命令行` (`SettingsView.tsx:699`) adds `默认终端` (`MacPopUpButton`), `桌面端实时审批` (`MacToggle`), `通知过滤` (`SegmentedControl`: `全部` / `仅审批` / `静音`), and `提示音` (`MacToggle`), leaving `命令行工具` + `PATH` intact.

7. **`?demo=1` Fixtures (`apps/desktop/src/types.ts` & `demoData.ts`)**:
   - Adds `DEMO_WORKTREE_DIFF: WorktreeDiffReport`, `DEMO_SESSION_HANDOFF: SessionHandoffReport`, `DEMO_PENDING_APPROVALS: PendingApprovalRequest[]` (on `DEMO_TRAY_POPOVER_STATE.pending_approvals` & `OverviewView`; also initialize `pending_approvals: vec![]` at `apps/desktop/src-tauri/src/lib.rs:2659` `tray_popover_state_serializes_expected_json_keys` which constructs `TrayPopoverState` without `..Default::default()`), `launch_presets: LaunchPreset[]` + new `CageConfig` fields on `DEMO_SNAPSHOT.config`, `DEMO_SANDBOX_PREVIEW.review` + `env_policy` / `stripped_env_keys` on all 4 preview entries, and `targets` on `DEMO_MCP_GATEWAY_STATUS`.

---

### 4.2 Complete Wave 4 UI Copy Specification (`clean-ui-copy.md` & E2E Lint Verified)

Every rendered UI string in the **Exact Copy** column below has been verified to contain **0** banned tokens (`0600`, `LaunchAgent`, `SHA256`, `ENABLE_TOOL_SEARCH`, `零遥测`, `本地离线`, `绝不触碰`, `仅读取配置`, `标准输入传递`, `零内核扩展`), **0** Chinese or ASCII parenthetical annotations `（...）` / `(English)` / `(N)`, **0** redundant subtitles, and `·` separators for combined metrics:

| Feature | Element | View / Location | Exact Copy | Dynamic Metric / Tooltip / Notes |
|---|---|---|---|---|
| `W4-F1` | Button | `RuntimeView` worktree row | `审查变更` | Row action |
| `W4-F1` | Drawer Title | `InspectorDrawer` | ``变更审查 · ${branch}`` | Dynamic branch name |
| `W4-F1` | Summary Tag | Diff drawer top strip | ``${n} 个文件 · +${add} -${del}`` | Dynamic stats |
| `W4-F1` | Gate Tag | Diff drawer top strip | `密钥预检通过` / ``拦截 ${n} 项风险`` | `emerald` / `coral` |
| `W4-F1` | File Tag | Binary / oversized diff | `二进制文件` / `内容已截断` | `.tag.muted` |
| `W4-F1` | Input | Diff drawer footer | `placeholder="输入提交说明"` | `title="提交前自动校验敏感信息"` |
| `W4-F1` | Buttons | Diff drawer actions | `预检并提交`、`丢弃`、`丢弃全部`、`确认丢弃`、`取消` | 2-step confirm |
| `W4-F1` | Empty State | Diff drawer body | `当前工作区无未提交变更` | Centered muted text |
| `W4-F1` | Toast | `App.tsx` | ``已提交 ${branch}`` / ``已丢弃 ${n} 个文件变更`` | Success toast |
| `W4-F2` | Button | `RuntimeView` worktrees toolbar | `新建隔离工作区` | Opens provisioning drawer |
| `W4-F2` | Drawer Title | `InspectorDrawer` | `新建隔离工作区` | — |
| `W4-F2` | Labels | Create worktree form | `所属仓库`、`分支名称`、`同步环境变量`、`分配独立端口`、`启动 Agent`、`安全档位`、`目标终端` | Zero parentheticals |
| `W4-F2` | Input | Branch name input | `placeholder="例如 feat/auth"` | `title="仅支持字母、数字、斜杠、横线与下划线"` |
| `W4-F2` | Dynamic Text | Below toggles | ``可用端口 :${port} · .worktrees/${slug}`` | Dynamic port & path |
| `W4-F2` | Buttons | Create drawer footer | `创建并启动`、`仅创建工作区` | Primary / secondary |
| `W4-F2` | Toast | `App.tsx` | ``已创建工作区 ${branch}`` | Success toast |
| `W4-F3` | Segments | `GuardCleanerView` sandbox | `工作区`、`严格模式`、`断网隔离`、`只读审查` | Preserves existing 3 + adds `review` |
| `W4-F3` | Toggle | `GuardCleanerView` sandbox | `环境变量隔离` | `title="启动沙箱前剥离敏感环境变量"` |
| `W4-F3` | Dynamic Tag | `GuardCleanerView` sandbox | ``已屏蔽 · ${n} 项变量`` | Expands key names only |
| `W4-F3` | Input | `GuardCleanerView` sandbox | Label `额外可写目录` · `placeholder="多个路径以逗号分隔"` | `title="仅对工作区与严格模式生效"` |
| `W4-F3` | Button | `GuardCleanerView` sandbox | `在终端启动` | Preserves existing selector |
| `W4-F4` | Buttons | `OverviewView` & Replay Drawer | `交接摘要`、`继续会话`、`交接`、`继续` | Full in drawer, compact on row |
| `W4-F4` | Drawer Title | `InspectorDrawer` | ``会话交接 · ${project}`` | Dynamic project |
| `W4-F4` | Dynamic Tag | Handoff drawer | ``已脱敏 · ${char_count} 字符`` | Dynamic count |
| `W4-F4` | Label | Handoff drawer | `目标 Agent` | `MacPopUpButton` |
| `W4-F4` | Buttons | Handoff drawer actions | `复制提示词`、`保存交接文件`、`在新终端继续` | — |
| `W4-F4` | Toasts | `App.tsx` | `已复制交接摘要` / ``已写入 ${path}`` / ``已在终端继续 ${agent}`` | Success toasts |
| `W4-F5` | Header | `OverviewView` / `MenuBarPopover` | ``实时审批 · ${n}`` | Above passive alerts |
| `W4-F5` | Tag & Metric | Approval card | Tag `实时审批` · Metric ``剩余 ${secs}s`` | Live 1s countdown |
| `W4-F5` | Buttons | Approval card | `放行`、`拒绝`、`聚焦` | `success` / `danger` / `ghost` |
| `W4-F5` | Toasts | `App.tsx` / `MenuBarPopover` | ``已放行 · ${agent}`` / ``已拒绝 · ${agent}`` | Action feedback |
| `W4-F7` | Settings Rows | `SettingsView` -> `通知与命令行` | `默认终端`、`桌面端实时审批`、`通知过滤`、`提示音` | Zero subtitles (`SettingsView.tsx:699`) |
| `W4-F7` | Segments | `通知过滤` | `全部`、`仅审批`、`静音` | Maps to `all \| approvals \| off` |
| `W4-F7` | Dropdown | `默认终端` | `自动检测`、`Ghostty`、`iTerm2`、`Warp`、`WezTerm`、`终端` | Filtered to installed |
| `W4-F7` | Presets | `GuardCleanerView` | Label `快捷启动预设` · Button `保存为预设` · `placeholder="预设名称"` | Zero secrets |
| `W4-F7` | Trust Tags | Sandbox & Worktree Create | Label `工作区信任` · Tags `可信`、`需确认`、`高风险` | Maps `safe \| caution \| danger` |
| `W4-F7` | Gateway | `McpSkillsView` -> `gateway` | Title `一键接入网关` · Button `一键接入全部` | Mirrors `Cage 本地记忆 MCP` |
| `W4-F7` | Staged Scan | `GuardCleanerView` -> `pre-commit` | Label `对比范围` · Options `暂存区`、`近一次提交`、`主分支` | Wires `scan_staged_secrets_cmd` |

---

## 5. Security Threat Model & Explicit M5 Security Review Checklist

### 5.1 Security Threat Model

| Attack Surface | Threat Vector & Impact | Required Control & Fail-Safe |
|---|---|---|
| **Desktop File Export & Worktree Discard (`W4-S0`, `W4-F1`)** | Symlinked parent directory (`~/Downloads/to_ssh/out.csv`), `..` traversal, missing validation on `export_cost_report`, or `discard_worktree_changes` targeting `.git/` or files outside the worktree. | Canonical ancestor walk in `validate_safe_export_path`, symlink-escape detection, root allowlist (`canon_home` / `canon_temp_dir`), blocklist of sensitive/system dirs & dotfiles; `discard_worktree_changes` enforces `starts_with(&worktree_canon)` and refuses `.git/`. |
| **Process Termination & Terminal/Git Injection (`W4-S0`, `W4-F2`, `W4-F4`)** | `kill_process_pid` kills OS daemons (`launchd`, `WindowServer`, `Finder`, `Dock`, self); malicious branch name or path injects shell/AppleScript code; `session_ref` reads arbitrary local files. | `safe_kill_managed_pid` enforces protected-daemon deny list + managed-target allowlist; branch slug regex + `Command::arg` argv-only git invocations; `osascript on run argv` / `open -na --args` / `0700` script without interpolation; `session_ref` constrained to discovered agent log roots. |
| **WebView XSS & Updater `curl -K -` Injection (`W4-S0`)** | `"csp": null` weakens WebView XSS containment; malicious release `redirect_url` injects extra directives (`\nheader = ...` or `file://`) into `curl -K -` stdin. | Strict `csp`/`devCsp` (`script-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, zero `unsafe-eval`); `sanitize_curl_url` enforces `https://` + forbids control/whitespace/quotes/backslashes on every URL & `redirect_url`; proxy env cleared per `direct-first.md`. |
| **Sandbox Env Leakage & Read-Only Escape (`W4-F3`)** | Prompt-injected agent executes `printenv` to steal host `*_KEY` / `*_TOKEN` / custom-named secrets; `review` agent writes `.git/hooks` or `.vscode/tasks.json` for later RCE. | Dual-layer `scrub_environment` (key-name pattern list + `guard::scan_secret_dlp_hits` value scan); serialize **key names only**; `Review` SBPL denies all workspace writes and outbound non-loopback network. |
| **Session Handoff Prompt/Secret Leakage (`W4-F4`)** | Transcripts/diffs contain API keys or indirect prompt injections transferred into a new agent session. | Redact every field via `guard::redact_secrets_in_text`; delimit untrusted telemetry excerpts cleanly; default handoff saves to `~/.config/cage/handoffs/` (`0600`) or `.cage/` excluded from git. |
| **Approval Socket Spoofing, Clickjacking & Deadlock (`W4-F5`)** | Untrusted local process spoofs `allow` on `approval.sock`; concurrent prompts cause accidental approval of wrong command; hung `Cage.app` stalls Claude Code indefinitely. | `~/.config/cage/` (`0700`) + `approval.sock` (`0600`) + macOS `LOCAL_PEERCRED` `cr_uid == geteuid()`; cryptographic single-use `request_id` bound to card & resolved response; `<50ms` connect fail-fast + `55s` timeout fallback; deterministic `CAGE-001..012` `Block` rules never auto-bypassed. |

### 5.2 M5 Independent Security Review Checklist (`SEC-01` – `SEC-22`)

M5 must audit code, execute negative/adversarial tests, and record `PASS` / `FAIL` with file/line/command evidence for all 22 items:

| Check ID | Scope | Concrete Verification Requirement |
|---|---|---|
| **SEC-01** | `W4-S0` (`lib.rs`) | `validate_safe_export_path` resolves nearest existing canonical ancestor, blocks `..`, symlinks/symlinked parents escaping allowed roots, `.git/`, `/Library/`, `/Applications/`, `/etc/`, `/System/`, shell dotfiles (`.zshrc`, `.bashrc`), `.env*`, and credential dirs. |
| **SEC-02** | `W4-S0` (`lib.rs`) | `export_cost_report` enforces `validate_safe_export_path` (`csv`/`json`) and writes only to the returned canonical `PathBuf`. |
| **SEC-03** | `W4-S0` (`lib.rs`, `memory.rs`) | `export_weekly_report`, `export_session_transcript_cmd`, `export_project_graph_report(project_path: String, write_to_repo: bool)` (`lib.rs:1157, 2434`; `memory.rs:568-600`, validating `PathBuf::from(&project_path).join("GRAPH_REPORT.md")` when `write_to_repo == true`), and `save_session_handoff_cmd` all enforce canonicalized `validate_safe_export_path`. |
| **SEC-04** | `W4-S0` (`system.rs`, `lib.rs`) | `kill_process_pid` -> `safe_kill_managed_pid` rejects `pid <= 1`, self PID, protected macOS daemons (`launchd`, `WindowServer`, `loginwindow`, `Finder`, `Dock`, `sshd`), shells, and unmanaged PIDs. |
| **SEC-05** | `W4-S0` (`tauri.conf.json`) | `app.security.csp` is non-null (`<meta>`-safe: omits `frame-ancestors`), enforces `script-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, zero `'unsafe-eval'`, zero remote origins, and works with Vite bundle, SVG `data:` favicon, `blob:` exports, and Tauri IPC. |
| **SEC-06** | `W4-S0` (`updater.rs`) | `curl_get_direct` & `curl_download_asset_direct` sanitize `url`, headers, and `redirect_url` (`https://` only; zero `"`, `'`, `\`, `\r`, `\n`, control chars) before formatting `curl -K -` stdin. |
| **SEC-07** | `W4-S0` (`direct-first.md`) | `updater.rs` and all network/E2E helpers clear `http_proxy`, `https_proxy`, `all_proxy` (lower/upper) and pass `--noproxy *`; Python helpers enforce `trust_env = False`. |
| **SEC-08** | `W4-F1` (`worktrees.rs`) | `discard_worktree_changes` canonicalizes targets, verifies `starts_with(&worktree_canon)`, refuses `.git/` mutations, and makes zero disk writes when `dry_run == true`. |
| **SEC-09** | `W4-F1` (`worktrees.rs`) | `commit_worktree` runs `git_gate::run_pre_commit_gate` first, blocks commits on secret/trust failures (unless explicit CLI `bypass_gate`), passes `-m` via `Command::arg`, and `inspect_worktree_diff` strips ANSI/control chars + caps binary/huge diffs. |
| **SEC-10** | `W4-F2` (`worktrees.rs`) | `create_agent_worktree` rejects invalid branch slugs (`..`, `-`, spaces, shell metacharacters) and refuses overwriting existing `.env*` files or non-empty target directories. |
| **SEC-11** | `W4-F2` (`system.rs`, `lib.rs`) | `launch_command_in_terminal` uses strict terminal allowlist and argv-safe / `on run argv` / `0700` script dispatch with zero raw string interpolation. |
| **SEC-12** | `W4-F2` (`worktrees.rs`, `skills_guard.rs`) | Provisioning runs `audit_repo_trust` preflight and returns risk findings before agent launch. |
| **SEC-13** | `W4-F3` (`sandbox.rs`) | `SandboxEnvPolicy::Scrub` is default for `strict`, `offline`, `review` and strips both secret key patterns and values matching `guard::scan_secret_dlp_hits` (respecting `--pass-env` opt-in). |
| **SEC-14** | `W4-F3` (`sandbox.rs`, `App.tsx`) | `SandboxProfilePreview.stripped_env_keys` serializes key names ONLY — zero secret values in JSON, CLI `--dry-run`, logs, or UI DOM. |
| **SEC-15** | `W4-F3` (`sandbox.rs`) | `SandboxProfileKind::Review` SBPL denies all workspace writes (`.git/*`, `.claude/*`, `.mcp.json`, `.vscode/*`) and restricts outbound network to loopback-only. |
| **SEC-16** | `W4-F4` (`sessions.rs`) | `generate_session_handoff` redacts all fields via `guard::redact_secrets_in_text`, delimits untrusted telemetry, constrains `session_ref` to agent roots, and writes default files with `0600` perms / `.git/info/exclude`. |
| **SEC-17** | `W4-F4` (`sessions.rs`) | `build_resume_command` validates agent & session IDs (`^[A-Za-z0-9_.:-]+$`) and executes via argv, never `sh -c`. |
| **SEC-18** | `W4-F5` (`approval.rs`) | Socket dir is `0700`, `approval.sock` is `0600`, peer UID verified via `LOCAL_PEERCRED` (`cr_uid == geteuid()`), stale/symlinked sockets rejected/cleaned safely. |
| **SEC-19** | `W4-F5` (`approval.rs`, `guard.rs`) | Each `PendingApprovalRequest` carries a cryptographic random single-use `request_id`; mismatched/replayed/expired IDs are rejected; deterministic `CAGE-001..012` `Block` rules never bypassed. |
| **SEC-20** | `W4-F5` (`approval.rs`, `guard.rs`) | When `Cage.app` is offline/unresponsive, `cage hook PermissionRequest` fails fast in `<50ms` to passive `AttentionEvent` and enforces `<= 120s` (default `55s`) timeout without deadlocking. |
| **SEC-21** | `W4-F6` & `W4-F7` (`tui.rs`, `config.rs`) | `cage tui` redacts all Guard/Session excerpts; `LaunchPreset` rejects DLP secret hits in `name` / `prompt_prefix`; `config.json` remains `0600`. |
| **SEC-22** | `Waves 1–3` (`guard.rs`, `mcp_security.rs`, `mcp_gateway.rs`) | Regression audit confirms DLP redaction in `guard-events.jsonl` / `attention-events.jsonl`, header sanitization & UTF-8 boundary safety in `mcp_security` / `mcp_gateway`, and `0` `clean-ui-copy.md` violations. |

---

## 6. Requirement-to-Implementation Traceability Matrix

| Req ID | Feature | `crates/cage-core/src/` | `crates/cage-cli/src/` | `apps/desktop/src-tauri/` | `apps/desktop/src/` | Rust Unit & `cli_smoke_test.rs` | `e2e/tests/` (Tiers 1–5) |
|---|---|---|---|---|---|---|---|
| **`W4-S0`** | Core & Desktop Security Hardening | `updater.rs` (`sanitize_curl_url`, `clear_proxy_env`), `system.rs` (`safe_kill_managed_pid`), `ports.rs`/`sessions.rs`/`audit.rs` visibility | — | `lib.rs` (`validate_safe_export_path`, `export_cost_report`, `kill_process_pid`), `tauri.conf.json` (`csp`, `devCsp`) | `App.tsx`, `BillingView.tsx` (CSP-clean error handling) | `updater.rs` injection tests; `system.rs` PID guard tests; `src-tauri` canonical export/traversal tests | Tier 1/2/5 path traversal, curl redirect, CSP & protected-PID negative tests |
| **`W4-F1`** | Worktree Diff Review & Pre-Merge Gate | `worktrees.rs` (`inspect_worktree_diff`, `commit_worktree`, `discard_worktree_changes` + `git_gate` & `memory_graph`) | `main.rs` (`worktrees diff\|commit\|discard`) | `lib.rs` (`inspect_worktree_diff_cmd`, `commit_worktree_cmd`, `discard_worktree_changes_cmd`) | `types.ts`, `demoData.ts` (`DEMO_WORKTREE_DIFF`), `App.tsx`, `RuntimeView.tsx` (`审查变更` drawer) | `worktrees.rs` diff/gate/discard unit tests; `cli_smoke_test.rs` (`worktrees diff/commit/discard`) | Tier 1–4 worktree diff/commit/discard CLI + Playwright `?demo=1` drawer tests |
| **`W4-F2`** | Isolated Worktree Provisioning & Multi-Terminal Launch | `worktrees.rs` (`create_agent_worktree`, slug/port/`.worktreeinclude`), `system.rs` (`launch_command_in_terminal`, `wezterm` detect) | `main.rs` (`worktrees create`) | `lib.rs` (`create_agent_worktree_cmd`, `get_available_terminals_cmd`, updated `launch_sandbox_terminal`) | `types.ts`, `demoData.ts`, `App.tsx`, `RuntimeView.tsx` (`新建隔离工作区`), `SettingsView.tsx` (`默认终端`) | `worktrees.rs` & `system.rs` unit tests; `cli_smoke_test.rs` (`worktrees create --dry-run`) | Tier 1–4 provisioning, invalid branch slug, port allocation & Playwright drawer tests |
| **`W4-F3`** | Sandbox Env Scrubbing & `review` Profile | `sandbox.rs` (`SandboxProfileKind::Review`, `SandboxEnvPolicy`, `scrub_environment`, key-names-only preview) | `main.rs` (`run --profile review --env-policy --pass-env`) | `lib.rs` (`preview_sandbox_profile_cmd`, `launch_sandbox_terminal` options) | `types.ts`, `demoData.ts` (`DEMO_SANDBOX_PREVIEW.review`), `App.tsx`, `GuardCleanerView.tsx` (`只读审查`, `环境变量隔离`, `已屏蔽`, `额外可写目录`) | `sandbox.rs` unit tests (key + DLP value scrub, `review` SBPL); `cli_smoke_test.rs` (`cage run --dry-run`) | Tier 1–5 env scrub secret-leak negative, `review` SBPL & Playwright tests |
| **`W4-F4`** | Cross-Agent Session Handoff & Resume | `sessions.rs` (`generate_session_handoff` + DLP redact, `build_resume_command`) | `main.rs` (`sessions handoff\|resume`) | `lib.rs` (`generate_session_handoff_cmd`, `save_session_handoff_cmd`, `resume_session_in_terminal_cmd`) | `types.ts`, `demoData.ts` (`DEMO_SESSION_HANDOFF`), `App.tsx`, `OverviewView.tsx`, `RuntimeView.tsx` | `sessions.rs` handoff redaction & resume plan tests; `cli_smoke_test.rs` (`sessions handoff/resume`) | Tier 1–4 handoff DLP redaction, resume command & Playwright drawer tests |
| **`W4-F5`** | Interactive Desktop Approval Bridge | `approval.rs` (`approval.sock` 0600/0700, `LOCAL_PEERCRED`, `request_id`, `<50ms` fail-fast, `55s` timeout, `*_at` + `CAGE_APPROVAL_SOCK` with `sun_path <= 103` bytes), `guard.rs` (`PermissionRequest`) | `main.rs` (`attention approve\|deny`, `hook PermissionRequest`) | `lib.rs` (socket listener thread, `cage://approval-request`, `list_pending_approvals_cmd`, `resolve_approval_request_cmd`, `TrayPopoverState` + `:2659`) | `types.ts`, `demoData.ts` (`DEMO_PENDING_APPROVALS`), `App.tsx`, `MenuBarPopover.tsx`, `OverviewView.tsx`, `SettingsView.tsx` | `approval.rs` unit tests (UID/ID/timeout/`*_at` short path); `cli_smoke_test.rs` (offline fail-fast + mock socket roundtrip) | Tier 1–5 live `approval.sock` allow/deny/offline fallback + Popover Playwright tests |
| **`W4-F6`** | `cage tui` Wave 2–4 Parity | Reuses `sessions`, `worktrees`, `attention`, `orphans`, `quota`, `guard` | `tui.rs` (4 -> 6 tabs: `Overview`, `Sessions`, `Worktrees`, `Ports`, `Cost`, `Guard`) | — | — | `tui.rs` tab cycling & state-rendering unit tests | Tier 1/3 `cage tui` key/state & non-TTY CLI E2E checks |
| **`W4-F7`** | Launch Presets, Focus Alerts & Parity Polish | `config.rs` (`LaunchPreset`, `preferred_terminal`, `interactive_approval`, `notify_filter`, `notify_sound`), `mcp_gateway.rs` (`register_gateway_client`), `system.rs` (`send_macos_notification_with_sound`) | `main.rs` (`clean`, `presets`, `mcp gateway register`, `run --preset`, `skills sync` doc) | `lib.rs` (`register_mcp_gateway_cmd`, `get_mcp_gateway_clients_status_cmd`, `upsert_launch_preset_cmd`, `delete_launch_preset_cmd`, `notify_filter`/`notify_sound`) | `types.ts`, `demoData.ts`, `App.tsx`, `SettingsView.tsx`, `GuardCleanerView.tsx`, `McpSkillsView.tsx` (`一键接入网关`, `opencode` sync) | `config.rs` & `mcp_gateway.rs` unit tests; `cli_smoke_test.rs` (`clean --dry-run`, `presets`, `mcp gateway register`) | Tier 1–4 presets, gateway register, staged secrets, `clean-ui-copy.md` (`0` violations) |
