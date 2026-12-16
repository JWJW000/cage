---
name: verify-bastion
description: >-
  Drive and verify the real Bastion CLI, pure-Rust SSH/SFTP/Tunnel/Desktop/Peer engine,
  macOS Swift BastionStream agent, Tauri 2 + React desktop UI, packaging scripts, and
  2-tier opaque-box E2E suite with isolated HOME and direct-first networking. Use after
  changing bastion-core, bastion-cli, agents/bastion-stream-macos, apps/desktop, packaging,
  or e2e tests, or whenever runtime proof is required.
---

# Verify `Bastion`

This skill drives the real Bastion artifacts (compiled `bastion` CLI binary, pure-Rust workspace & Tauri tests, macOS Swift `BastionStream` agent typecheck, `e2e/run_e2e.sh` 2-tier opaque-box suite, and `apps/desktop` UI preview) to collect concrete runtime evidence without touching the user's real `~/.config/bastion`, `~/.ssh`, or Git state.

## Surface

- **CLI & Relay**: `bastion` Rust CLI (`crates/bastion-cli`), resolved from `target/`, `$CARGO_TARGET_DIR`, or `cargo metadata --no-deps --format-version 1` (`target_directory`). Includes `hosts`, `add`, `remove`, `ssh`, `exec`, `sftp`, `tunnel`, `keys`, `snippets`, `relay`, and hidden `test-server`.
- **Core Engine**: `bastion-core` (`crates/bastion-core`) — multiplexed SSH/SFTP/Tunnels/Telemetry, local PTY, Remote Desktop (`rdp`, `vnc`, `stream`, `ws_bridge`), and Peer-to-Peer (`discovery`, `client`, `host`, `identity`, `protocol`, `relay`).
- **macOS Stream Agent**: `agents/bastion-stream-macos/main.swift` — native `ScreenCaptureKit` + `VideoToolbox` H.264/HEVC capture agent compiled by `apps/desktop/src-tauri/build.rs` into `apps/desktop/src-tauri/binaries/bastion-stream-*`.
- **Desktop App**: `Bastion.app` (`apps/desktop` React 19 + TypeScript + Vite + `xterm.js` + WebCodecs/Worker decoder; Tauri 2 Rust backend in `apps/desktop/src-tauri` with `commands.rs`, `tray.rs`, `updater.rs`).
- **Distribution**: Homebrew Formula (`packaging/homebrew/bastion.rb`), Cask (`packaging/homebrew/Casks/bastion.rb`), and direct-first installer (`packaging/install.sh`).

## Launch

Always unset proxy environment variables for local drives (`direct-first`) and isolate state under a disposable `HOME` and evidence folder outside `e2e/.tmp` (so teardown preserves proof).

### 1. Resolve Cargo target directory and build CLI binary

```bash
REPO_ROOT="$(git rev-parse --show-toplevel)"
RUN_ID="$(date +%Y%m%d-%H%M%S)-$$"
PROOF_DIR="/tmp/bastion-proof-${RUN_ID}"
ISOLATED_HOME="/tmp/bastion-home-${RUN_ID}"
mkdir -p "$PROOF_DIR" "$ISOLATED_HOME"

TARGET_DIR="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"

# Build local CLI binary (skip if already up to date with latest edits)
CARGO_INCREMENTAL=0 cargo build --locked -p bastion-cli
export BASTION_BIN="${TARGET_DIR}/debug/bastion"
```

### 2. Desktop frontend preview launch (when verifying UI changes interactively)

Start Vite on an ephemeral local loopback port with proxies cleared and wait for HTTP 200:

```bash
UI_PORT=4179
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' VITE_DEMO_MODE=1 \
  pnpm --dir "${REPO_ROOT}/apps/desktop" run dev -- --host 127.0.0.1 --port "$UI_PORT" --strictPort \
  >"${PROOF_DIR}/vite.log" 2>&1 &
UI_PID=$!

for _ in $(seq 1 30); do
  if curl --noproxy '*' -sf "http://127.0.0.1:${UI_PORT}/?demo=1" >/dev/null; then
    break
  fi
  sleep 0.5
done
```

- Desktop workbench preview: `http://127.0.0.1:${UI_PORT}/?demo=1`
- Theme toggle and dark/light layout checks are exercised automatically in Tier 2 (`e2e/tests/test_tier2_desktop_ui.py`).

## Doctor

Run this read-only preflight before driving any feature (and whenever anything looks off):

```bash
REPO_ROOT="$(git rev-parse --show-toplevel)"
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
"${TARGET_DIR}/debug/bastion" --version
bash "${REPO_ROOT}/e2e/run_e2e.sh" --dry-run --strict-local
git -C "$REPO_ROOT" rev-parse HEAD
git -C "$REPO_ROOT" tag -l
```

Require:
- `bastion --version` matches `[workspace.package].version` in `Cargo.toml`.
- `e2e/run_e2e.sh --dry-run --strict-local` exits `0` without needing manual `BASTION_BIN` overrides (auto-resolving via `target/`, `$CARGO_TARGET_DIR`, or `cargo metadata` — never a stale binary on `PATH`).

## Drive

Run the checks matching the scope of your change:

### A. Rust workspace lint & tests (isolated HOME, direct-first)

```bash
REAL_HOME="$HOME"
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" RUSTUP_HOME="${REAL_HOME}/.rustup" CARGO_HOME="${REAL_HOME}/.cargo" \
  CARGO_INCREMENTAL=0 cargo clippy --locked --workspace --all-targets -- -D warnings

env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" RUSTUP_HOME="${REAL_HOME}/.rustup" CARGO_HOME="${REAL_HOME}/.cargo" \
  CARGO_INCREMENTAL=0 cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" RUSTUP_HOME="${REAL_HOME}/.rustup" CARGO_HOME="${REAL_HOME}/.cargo" \
  CARGO_INCREMENTAL=0 cargo test --locked --workspace --all-features
```

### B. Isolated CLI runtime drive

```bash
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" "$BASTION_BIN" hosts --json \
  | tee "${PROOF_DIR}/hosts.json"

env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" "$BASTION_BIN" keys --json \
  | tee "${PROOF_DIR}/keys.json"

env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" "$BASTION_BIN" relay --help \
  >"${PROOF_DIR}/relay-help.txt"
```

### C. macOS Swift `BastionStream` agent typecheck

```bash
swiftc -typecheck -parse-as-library -target arm64-apple-macosx13.0 \
  "${REPO_ROOT}/agents/bastion-stream-macos/main.swift" \
  -framework ScreenCaptureKit \
  -framework VideoToolbox \
  -framework CoreMedia \
  -framework CoreVideo \
  -framework CoreGraphics \
  -framework AppKit \
  -framework ApplicationServices \
  -framework CryptoKit \
  -framework IOKit
```

### D. Desktop frontend & Tauri 2 backend verification

```bash
# Production frontend build (verifies TypeScript + Vite bundle with demo fixtures excluded)
pnpm --dir "${REPO_ROOT}/apps/desktop" run build

# Tauri 2 Rust clippy + tests (consistent --features custom-protocol, isolated HOME)
REAL_HOME="$HOME"
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" RUSTUP_HOME="${REAL_HOME}/.rustup" CARGO_HOME="${REAL_HOME}/.cargo" \
  CARGO_TARGET_DIR="${REPO_ROOT}/apps/desktop/src-tauri/target" \
  BASTION_CLI_BIN="${TARGET_DIR}/debug/bastion" \
  cargo clippy --locked --manifest-path "${REPO_ROOT}/apps/desktop/src-tauri/Cargo.toml" \
  --features custom-protocol --all-targets -- -D warnings

env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" RUSTUP_HOME="${REAL_HOME}/.rustup" CARGO_HOME="${REAL_HOME}/.cargo" \
  CARGO_TARGET_DIR="${REPO_ROOT}/apps/desktop/src-tauri/target" \
  BASTION_CLI_BIN="${TARGET_DIR}/debug/bastion" \
  cargo test --locked --manifest-path "${REPO_ROOT}/apps/desktop/src-tauri/Cargo.toml" \
  --features custom-protocol
```

### E. 2-Tier opaque-box E2E suite

```bash
# Tier 1 only: real bastion CLI + in-process SSH/SFTP/Tunnel server (no Node/browser needed)
bash "${REPO_ROOT}/e2e/run_e2e.sh" --tier 1 --strict-local --verbose \
  --json-report "${PROOF_DIR}/e2e-tier1.json"

# Tier 2 requires apps/desktop/dist built with demo mode enabled (for ?demo=1 Playwright preview)
VITE_DEMO_MODE=1 pnpm --dir "${REPO_ROOT}/apps/desktop" run build

# Full suite (Tier 1 CLI/SSH + Tier 2 Playwright Chromium UI)
BASTION_SCREENSHOT_DIR="${PROOF_DIR}/screenshots" \
  bash "${REPO_ROOT}/e2e/run_e2e.sh" --tier all --strict-local --verbose \
  --json-report "${PROOF_DIR}/e2e-all.json"
```

### F. Packaging, E2E scripts & workflow lint

```bash
ruby -c "${REPO_ROOT}/packaging/homebrew/bastion.rb"
ruby -c "${REPO_ROOT}/packaging/homebrew/Casks/bastion.rb"
sh -n "${REPO_ROOT}/packaging/install.sh"
bash -n "${REPO_ROOT}/e2e/run_e2e.sh"
python3 -m py_compile "${REPO_ROOT}/e2e/lib/env.py"
python3 -c "import yaml; yaml.safe_load(open('${REPO_ROOT}/.github/workflows/ci.yml')); yaml.safe_load(open('${REPO_ROOT}/.github/workflows/release.yml')); print('YAML OK')"
```

## Evidence

Store proof artifacts in `$PROOF_DIR` (`/tmp/bastion-proof-<RUN_ID>`):

- **Rust & Swift proof**: exact command, exit code, test counts, and 0-warning clippy / `swiftc -typecheck` output.
- **CLI proof**: saved JSON outputs in `$PROOF_DIR` and confirmation that writes occurred only inside `$ISOLATED_HOME` (never real `$HOME`).
- **E2E proof**: `e2e/run_e2e.sh` summary and `--json-report` JSON saved inside `$PROOF_DIR`.
- **Desktop UI proof**: `pnpm run build` exit 0, zero console/page errors, clean UI copy verification, and screenshots under `${PROOF_DIR}/screenshots` when UI changed.
- **Git invariance proof**: confirm `git rev-parse HEAD` and `git tag -l` did not change during the run.

## Cleanup

Tear down only processes and scratch state created by this verification run. Never kill by process name (`pkill vite`, `killall bastion`) and never delete `$PROOF_DIR`:

```bash
if [[ -n "${UI_PID:-}" ]] && kill -0 "$UI_PID" 2>/dev/null; then
  kill "$UI_PID" 2>/dev/null || true
  wait "$UI_PID" 2>/dev/null || true
fi
if [[ -n "${ISOLATED_HOME:-}" && -d "$ISOLATED_HOME" ]]; then
  rm -rf "$ISOLATED_HOME"
fi
ls -la "$PROOF_DIR"
```
