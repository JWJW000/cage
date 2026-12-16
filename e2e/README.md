# Bastion Opaque-Box E2E Suite

2-tier opaque-box E2E verification for **Bastion** (compiled `bastion` CLI against a real in-process SSH/SFTP/TCP-forward server + headless Chromium Playwright verification of the Desktop UI).

## Binary Resolution & Isolation

`e2e/run_e2e.sh` and `e2e/lib/env.py` resolve the `bastion` binary in order:

1. Explicit `BASTION_BIN=/path/to/bastion`
2. `<repo>/target/{release,debug}/bastion`
3. `$CARGO_TARGET_DIR/{release,debug}/bastion` (if `CARGO_TARGET_DIR` is set)
4. `<cargo-metadata target_directory>/{release,debug}/bastion` (queried via `cargo metadata --no-deps --format-version 1` so custom Cargo `build.target-dir` configurations work out of the box)
5. `PATH` lookup (disabled when `--strict-local` or `BASTION_STRICT_LOCAL=1` is set)

Every run clears proxy environment variables (`http_proxy`, `https_proxy`, `all_proxy` and uppercase variants), sets `NO_PROXY=*`, isolates all state inside a fresh disposable `HOME`, and fails with exit code `3` if `git HEAD` or tags change during execution.

## Running

```bash
# Dry-run discovery & prerequisite check (auto-discovers BASTION_BIN)
bash e2e/run_e2e.sh --dry-run --strict-local

# Tier 1 only: CLI + real SSH/SFTP/Tunnel server (no Node.js or browser required)
bash e2e/run_e2e.sh --tier 1 --strict-local --verbose

# Build demo-enabled frontend dist for Tier 2 Chromium preview
VITE_DEMO_MODE=1 pnpm --dir apps/desktop run build

# Run all 2 tiers (CLI + Desktop UI) with optional JSON report
bash e2e/run_e2e.sh --tier all --strict-local --verbose --json-report /tmp/bastion-e2e.json

# Opt-in auto-build if bastion-cli has not been compiled yet
bash e2e/run_e2e.sh --tier 1 --build --strict-local
```

## Tiers

- **Tier 1 (`e2e/tests/test_tier1_ssh_cli.py`)**: Exercises the real compiled `bastion` binary against `bastion test-server` in an isolated `HOME`:
  - Vault `add` / `hosts --json` / `remove` lifecycle and strict `0600` file permissions on `~/.config/bastion/vault.json`.
  - Strict `~/.ssh/known_hosts` TOFU refusal on unknown host keys, `--trust` key learning, subsequent strict `bastion exec`, and SFTP `put` / `ls` / `cat` / `get` roundtrip.
  - Multiplexed local port forwarding (`bastion tunnel -L`) verified end-to-end against a real TCP echo server.
  - `bastion keys --json` and `bastion snippets --json` schema validation.
- **Tier 2 (`e2e/tests/test_tier2_desktop_ui.py`)**: Starts `pnpm --dir apps/desktop preview` on a free loopback port and drives real headless Chromium via Playwright against `?demo=1`:
  - Dark & light themes, Hosts dashboard, right-click context menu, Quick Connect progress & cancellation, and restrained UI copy assertions (zero parenthetical annotations in buttons/headings/labels).
  - Host creation modal (`Connection` / `Auth` / `Advanced`), terminal split-panes & search, SFTP browser & inline editor, tunnels, snippets, remote desktop & peer devices flows, update dialog, zero console/page errors, and zero horizontal overflow.
  - Optional screenshot capture via `BASTION_SCREENSHOT_DIR=/tmp/shots`.
