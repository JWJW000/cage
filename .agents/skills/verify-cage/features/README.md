# `cage` Verification Map

This directory is the maintained source for verifying user-facing behavior of `cage`. Read this index before driving the app, then open the matching feature recipe.

## Baseline preconditions

- Build the local binary with `cargo build -p cage-cli` and export `CAGE_BIN="$(git rev-parse --show-toplevel)/target/debug/cage"`.
- Create a disposable `ISOLATED_HOME="/tmp/cage-home-$RUN_ID"` and a persistent `PROOF_DIR="/tmp/cage-proof-$RUN_ID"`.
- Clear `http_proxy`, `https_proxy`, `all_proxy` (and uppercase variants) and set `NO_PROXY="*"` for all local CLI, E2E, and Vite preview commands.
- Run the Doctor preflight (`"$CAGE_BIN" --version` and `bash e2e/run_e2e.sh --dry-run --strict-local`) and confirm both exit `0`.
- Never drive a user-owned `Cage.app` instance or mutate real `~/.config/cage`.

## Driving conventions

- Start every recipe from `$ISOLATED_HOME` unless a feature explicitly tests reading a synthetic fixture inside `$ISOLATED_HOME`.
- Treat every command as literal and keep flags unchanged.
- Prefer `--json` output (where supported) alongside human-readable CLI output so assertions check concrete fields.
- For Desktop UI drives, start an isolated Vite preview on a dedicated port (`--strictPort`) and inspect `?demo=1` and `?view=popover&demo=1` with accessible text/ARIA handles instead of brittle DOM positions.
- Remove `$ISOLATED_HOME` and stop any run-owned Vite PID on teardown; keep `$PROOF_DIR` intact.

## Proof and skip reporting

- Capture the command, exit code, stdout/stderr, and any observable side effect (files written inside `$ISOLATED_HOME`, JSON report, or UI screenshot + zero console errors).
- Record the feature ID and entry point with every artifact in `$PROOF_DIR`.
- If a check cannot run (for example, no browser session available for a Desktop preview), report the exact skipped entry point and unmet precondition rather than claiming verification through another path.

## Feature entry contract

Each feature file starts with an H1 title and a one-paragraph user-facing summary, followed by four H2 sections in exact order:

1. `Sub-features` — short IDs with one line per observable behavior.
2. `How to get to it (user POV)` — every user entry point (CLI, TUI, Desktop UI, hook).
3. `Driving it with <harness>` — starts with `Preconditions:` and pairs each user action with an exact command and observable result.
4. `Gotchas` — traps that can invalidate or contaminate a verification run.

## Features

- [CLI Status, Doctor, and Guard](./cli-status-and-guard.md) covers `status`, `doctor`, `guard check`, `audit`, and `gate` pre-commit checks.
- [MCP, Skills Security, Diet, and CI Gate](./mcp-and-skills-security.md) covers `mcp list/scan`, `skills list/scan`, `diet`, and `ci` deterministic gating.
- [Offline Cost, Quota, and Project Memory](./cost-and-memory.md) covers `cost`, `quota`, `memory` verification, and `report` export.
- [Desktop UI and Menu Bar Popover](./desktop-ui-and-popover.md) covers `apps/desktop` build, `?demo=1` workspace, `?view=popover&demo=1`, theme switching, and UI copy lint.
