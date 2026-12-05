---
name: verify-cage
description: >-
  Drive and verify the real cage CLI, TUI, Tauri 2 + React desktop UI, packaging scripts,
  and 5-tier opaque-box E2E suite with isolated HOME and direct-first networking. Use after
  changing cage-core, cage-cli, apps/desktop, packaging, or e2e tests, or whenever poteto-mode
  requires runtime proof.
---

# Verify `cage`

This skill drives the real `cage` artifacts (compiled CLI binary, `e2e/run_e2e.sh` opaque-box suite, and `apps/desktop` UI preview) to collect concrete runtime evidence without touching the user's real config or Git state.

Read [features/README.md](./features/README.md) for baseline preconditions, proof rules, and per-feature driving recipes.

## Surface

- **Primary**: `cage` Rust CLI (`crates/cage-cli`, built to `target/debug/cage` or `target/release/cage`) and `ratatui` TUI (`cage tui`).
- **Secondary**: `Cage.app` desktop UI (`apps/desktop`, Vite React frontend with `?demo=1` and `?view=popover&demo=1` browser preview modes; Tauri 2 Rust backend in `apps/desktop/src-tauri`).
- **Distribution**: Homebrew Formula/Cask and shell installer under `packaging/`.

## Launch

Always unset proxy variables for local drives (`direct-first`) and isolate state under a fresh disposable `HOME` and evidence folder outside `e2e/.tmp` (so teardown preserves proof).

### 1. CLI binary launch (build once per code change)

```bash
REPO_ROOT="$(git rev-parse --show-toplevel)"
RUN_ID="$(date +%Y%m%d-%H%M%S)-$$"
PROOF_DIR="/tmp/cage-proof-${RUN_ID}"
ISOLATED_HOME="/tmp/cage-home-${RUN_ID}"
mkdir -p "$PROOF_DIR" "$ISOLATED_HOME"

# Build local binary (skip if already up to date with latest edits)
cargo build -p cage-cli
export CAGE_BIN="${REPO_ROOT}/target/debug/cage"
```

### 2. Desktop frontend preview launch (when verifying UI changes)

Start Vite on an ephemeral local port with proxies cleared and wait for HTTP 200:

```bash
UI_PORT=4179
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  pnpm --dir "${REPO_ROOT}/apps/desktop" run dev -- --host 127.0.0.1 --port "$UI_PORT" --strictPort \
  >"${PROOF_DIR}/vite.log" 2>&1 &
UI_PID=$!

# Ready check (wait until HTTP 200 on main app demo route)
for _ in $(seq 1 30); do
  if curl --noproxy '*' -sf "http://127.0.0.1:${UI_PORT}/?demo=1" >/dev/null; then
    break
  fi
  sleep 0.5
done
```

- Main desktop workspace preview: `http://127.0.0.1:${UI_PORT}/?demo=1`
- Menu bar popover preview: `http://127.0.0.1:${UI_PORT}/?view=popover&demo=1`
- Theme override: append `&theme=light` or `&theme=dark`

## Doctor

Run this read-only preflight before driving any feature (and whenever anything looks off):

```bash
REPO_ROOT="$(git rev-parse --show-toplevel)"
"${REPO_ROOT}/target/debug/cage" --version
bash "${REPO_ROOT}/e2e/run_e2e.sh" --dry-run --strict-local
git -C "$REPO_ROOT" rev-parse HEAD
```

Require:
- `cage --version` prints `cage 0.7.0` (or the current `Cargo.toml` workspace version).
- `e2e/run_e2e.sh --dry-run --strict-local` exits `0` and resolves `CAGE_BIN` inside `target/` (never a stale global binary on `PATH`).

## Drive

Run the checks matching the scope of your change, plus the relevant feature recipe under [features/](./features/README.md):

### A. Rust core & CLI build, unit tests, and lint

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### B. Isolated CLI runtime drive

Always run against `$ISOLATED_HOME` with proxy env vars cleared:

```bash
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  NO_PROXY='*' HOME="$ISOLATED_HOME" "$CAGE_BIN" status --json \
  | tee "${PROOF_DIR}/status.json"
```

### C. Opaque-box E2E suite (5 tiers)

```bash
# Pick targeted tier(s) or full run; save JSON report into PROOF_DIR
bash "${REPO_ROOT}/e2e/run_e2e.sh" --tier 1 --strict-local --json-report "${PROOF_DIR}/e2e-tier1.json"

# Full regression across tiers 1..5 (happy-path, boundaries, pairwise, scenarios, adversarial)
bash "${REPO_ROOT}/e2e/run_e2e.sh" --tier all --strict-local --json-report "${PROOF_DIR}/e2e-all.json"
```

### D. Desktop frontend & Tauri backend verification

```bash
# Typecheck + production bundle
pnpm --dir "${REPO_ROOT}/apps/desktop" run build

# Tauri Rust lint + unit tests (requires CAGE_CLI_BIN pointing at built CLI)
CAGE_CLI_BIN="${REPO_ROOT}/target/debug/cage" \
  cargo clippy --manifest-path "${REPO_ROOT}/apps/desktop/src-tauri/Cargo.toml" \
  --features custom-protocol --all-targets -- -D warnings
CAGE_CLI_BIN="${REPO_ROOT}/target/debug/cage" \
  cargo test --manifest-path "${REPO_ROOT}/apps/desktop/src-tauri/Cargo.toml"
```

For visual UI verification, open `http://127.0.0.1:${UI_PORT}/?demo=1` and `http://127.0.0.1:${UI_PORT}/?view=popover&demo=1` in a browser tool, verify zero console/page errors, test theme toggle, and check `clean-ui-copy` compliance (also covered by `e2e/tests/test_tier1_r4_r5_packaging_ui_copy.py`).

### E. Packaging lint

```bash
ruby -c "${REPO_ROOT}/packaging/homebrew/cage.rb"
ruby -c "${REPO_ROOT}/packaging/homebrew/Casks/cage.rb"
sh -n "${REPO_ROOT}/packaging/install.sh"
```

## Evidence

Store proof artifacts in `$PROOF_DIR` (`/tmp/cage-proof-<RUN_ID>`):

- **CLI proof**: exact command, exit code, stdout/stderr (or saved JSON output in `$PROOF_DIR`), plus verification of any side effects (e.g. files written inside `$ISOLATED_HOME`, never in real `$HOME`).
- **E2E proof**: `e2e/run_e2e.sh` summary output and `--json-report` JSON saved inside `$PROOF_DIR`.
- **Desktop UI proof**: `pnpm run build` exit 0, plus browser console check and screenshots of both `?demo=1` and `?view=popover&demo=1` when UI changed.
- **Safety / dry-run proof**: whenever testing `--dry-run` (e.g., `cage orphans --cleanup --dry-run`, `cage clean --dry-run`, `cage audit --fix --dry-run`), assert no target file or process was actually removed.
- **Git invariance proof**: confirm `git rev-parse HEAD` and `git tag -l` did not change during the run.

## Cleanup

Tear down only processes and scratch state created by this verification run. Never kill by process name (`pkill vite`, `killall cage`) and never delete `$PROOF_DIR`:

```bash
if [[ -n "${UI_PID:-}" ]] && kill -0 "$UI_PID" 2>/dev/null; then
  kill "$UI_PID" 2>/dev/null || true
  wait "$UI_PID" 2>/dev/null || true
fi
if [[ -n "${ISOLATED_HOME:-}" && -d "$ISOLATED_HOME" ]]; then
  rm -rf "$ISOLATED_HOME"
fi
# Confirm proof artifacts survived cleanup
ls -la "$PROOF_DIR"
```
