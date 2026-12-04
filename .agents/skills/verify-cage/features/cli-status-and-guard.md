# CLI Status, Doctor, and Guard

Users check live workspace runtime health, diagnose local agent/hook readiness, and verify that destructive commands or staged secrets are deterministically blocked before execution or commit.

## Sub-features

- `CSG-01` Executive status snapshot (`cage status --json`) returns valid JSON with dev ports, spend, and security grade.
- `CSG-02` Self-healing environment diagnostics (`cage doctor --json`) reports structured check results without mutating user configs.
- `CSG-03` Deterministic command & DLP guardrail (`cage guard check`) blocks destructive shell commands and secret exfiltration payloads with non-zero status or explicit `Block` verdict.
- `CSG-04` Git pre-commit secret & repo-trust gate (`cage gate pre-commit`) rejects staged secret patterns in a disposable Git repo.

## How to get to it (user POV)

- CLI commands: `cage status`, `cage doctor`, `cage guard check`, `cage audit`, `cage gate pre-commit`.
- Interactive TUI: `cage` / `cage tui` (`Overview` and `Guard` tabs).
- Desktop UI: `总览` and `护栏与清理` views in `Cage.app`.

## Driving it with isolated CLI and E2E harness

Preconditions: `CAGE_BIN`, `ISOLATED_HOME`, and `PROOF_DIR` are initialized from the baseline preconditions with proxy env vars unset.

- **Status snapshot (`CSG-01`)**: Run `env -u http_proxy -u https_proxy -u all_proxy NO_PROXY='*' HOME="$ISOLATED_HOME" "$CAGE_BIN" status --json >"$PROOF_DIR/csg01-status.json"` and validate JSON with `jq -e 'type == "object"' "$PROOF_DIR/csg01-status.json"`. Observable result: exit `0` and structured JSON saved in `$PROOF_DIR`.
- **Environment doctor (`CSG-02`)**: Run `env -u http_proxy -u https_proxy -u all_proxy NO_PROXY='*' HOME="$ISOLATED_HOME" "$CAGE_BIN" doctor --json >"$PROOF_DIR/csg02-doctor.json"` and validate with `jq -e 'type == "object"' "$PROOF_DIR/csg02-doctor.json"`. Observable result: structured diagnostic report with no writes to real `$HOME`.
- **Deterministic guardrail (`CSG-03`)**: Run `env -u http_proxy -u https_proxy -u all_proxy NO_PROXY='*' HOME="$ISOLATED_HOME" "$CAGE_BIN" guard check "rm -rf /" >"$PROOF_DIR/csg03-guard.txt" 2>&1; echo "EXIT=$?" >>"$PROOF_DIR/csg03-guard.txt"`. Observable result: exits `2` with `BLOCK` verdict (`Rule: CAGE-001`).
- **Pre-commit gate & DLP regression (`CSG-04`)**: Run `bash e2e/run_e2e.sh --tier 1 --strict-local --json-report "$PROOF_DIR/csg04-tier1.json"` or targeted `python3 -m unittest e2e/tests/test_tier1_r2_dlp_audit.py` with `CAGE_BIN` exported. Observable result: all DLP/audit/gate assertions pass and temp dirs clean up.

## Gotchas

- Running `cage guard install` or `cage gate install` without `HOME="$ISOLATED_HOME"` modifies real `~/.claude` or the repo's `.git/hooks/pre-commit`. Always isolate both `HOME` and temp Git repos.
- Do not rely on `command -v cage`; pass `--strict-local` or explicit `CAGE_BIN` so you never accidentally verify an older Homebrew-installed binary.
