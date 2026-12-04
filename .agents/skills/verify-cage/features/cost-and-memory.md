# Offline Cost, Quota, and Project Memory

Users inspect offline multi-agent token and USD usage, verify project documentation claims against real repository files, trace diff blast radius, and export shareable weekly reports.

## Sub-features

- `CMM-01` Offline multi-agent spend breakdown (`cage cost`) parses local logs with zero API keys and supports CSV/JSON export.
- `CMM-02` Subscription quota status (`cage quota --json`) reports rolling window usage and reset projections.
- `CMM-03` Verified project memory (`cage memory`) checks documented repo claims (`AGENTS.md`, `README.md`, `docs/`) against real files and symbols.
- `CMM-04` Standalone weekly report export (`cage report --format md|html --out <path>`) writes a self-contained offline artifact.

## How to get to it (user POV)

- CLI commands: `cage cost`, `cage quota`, `cage memory`, `cage report`.
- Interactive TUI: `cage tui` (`Cost` tab).
- Desktop UI: `AI 账单` and `项目记忆` views in `Cage.app`.

## Driving it with isolated CLI and E2E harness

Preconditions: `CAGE_BIN`, `ISOLATED_HOME`, and `PROOF_DIR` are initialized with proxy env vars unset.

- **Offline cost & export (`CMM-01`, `CMM-02`)**: Run `CAGE_BIN="$CAGE_BIN" python3 -m unittest e2e/tests/test_tier1_r3_billing_quota_export.py >"$PROOF_DIR/cmm01-billing.txt" 2>&1`. Observable result: offline parsers, pricing overrides, quota reporting, and CSV/JSON exports pass in isolated fixtures.
- **Project memory check (`CMM-03`)**: Run `HOME="$ISOLATED_HOME" "$CAGE_BIN" memory "$(git rev-parse --show-toplevel)" >"$PROOF_DIR/cmm03-memory.txt" 2>&1`. Observable result: exit `0`, verifies repo claims against actual source files without writing into the repo unless `--fix` or `--write` is explicitly passed.
- **Report export (`CMM-04`)**: Run `HOME="$ISOLATED_HOME" "$CAGE_BIN" report --days 7 --format md --out "$PROOF_DIR/cmm04-report.md"` and assert `test -s "$PROOF_DIR/cmm04-report.md"`. Observable result: non-empty Markdown report written to `$PROOF_DIR`.

## Gotchas

- Running `cage memory --sync-rules` or `cage memory --fix` mutates files in the target repository; test mutating flags in a disposable temp copy or inspect `git diff` immediately after.
- `cage cost` against real `$HOME` reads actual local agent transcripts; always use `$ISOLATED_HOME` fixtures when asserting deterministic totals.
