# Cage Opaque-Box E2E Suite

5-tier opaque-box E2E verification for the **Multi-Agent Parallel Workbench** (CLI + Seatbelt + Git worktrees + Playwright Chromium Desktop UI).

## Running

```bash
# Dry-run discovery & prerequisite check
CAGE_BIN=/path/to/cage bash e2e/run_e2e.sh --dry-run --strict-local

# Run all 5 tiers
CAGE_BIN=/path/to/cage bash e2e/run_e2e.sh --tier all --strict-local --verbose
```

## Tiers

- **Tier 1 (`test_tier1_workbench_core.py`)**: Core CLI (`status`, `repo pin/unpin`, `dispatch`, `checkpoint`, `guard`, `gate`, `completions`), packaging lint (`ruby -c`, `sh -n`), restrained UI copy check, and Chromium render of Workbench & Popover.
- **Tier 2 (`test_tier2_boundaries.py`)**: Dirty main refusal, invalid land strategy, secret leak blocking commit & land, and `wt discard` safety checkpoint + `.env` preservation.
- **Tier 3 (`test_tier3_pairwise.py`)**: Pairwise matrix across `squash` / `merge` / `ff-only` land strategies and multi-agent (`claude`/`codex`/`gemini`/`opencode`) × sandbox profiles.
- **Tier 4 (`test_tier4_scenarios.py`)**: End-to-end parallel agents collision → compare → squash land → conflict guard + full interactive Chromium Desktop Workbench journey.
- **Tier 5 (`test_tier5_adversarial.py`)**: Seatbelt kernel sandbox isolation, `PreToolUse` destructive command blocking, DLP secret redaction, `0600`/`0700` permissions, and symlink escape rejection.
