# `cage` v0.6.0 Opaque-Box E2E Test Suite

Requirement-driven, isolated, 4-tier E2E test suite verifying `cage` CLI, MCP supply-chain security, hook DLP & sensitive-file auditing, offline billing/quota/pricing/export, menu bar popover & orphan cleanup, packaging, `clean-ui-copy.md`, and `?demo=1` desktop UI.

## Running the Suite

```bash
# Dry-run prerequisite & test discovery check (no tests executed)
bash e2e/run_e2e.sh --dry-run

# Run specific tier(s)
bash e2e/run_e2e.sh --tier 1
bash e2e/run_e2e.sh --tier 2
bash e2e/run_e2e.sh --tier 3
bash e2e/run_e2e.sh --tier 4
bash e2e/run_e2e.sh --tier 1,2 --verbose

# Run all tiers with JSON summary report
bash e2e/run_e2e.sh --tier all --json-report /path/to/report.json
```

## `CAGE_BIN` Resolution Order

1. Explicit `CAGE_BIN=/path/to/cage` environment variable
2. Newest executable between `target/release/cage` and `target/debug/cage`
3. `command -v cage` (disabled when `--strict-local` or `CAGE_STRICT_LOCAL=1` is set)
4. Opt-in `cargo build -p cage-cli` if `--build` is passed; otherwise fails clearly with exit `2`

## Tiers & Coverage

- **Tier 1 (`>= 80` tests, `>= 5` per feature F1–F16)**: Happy-path functional contracts across R1–R5.
- **Tier 2 (`>= 80` tests, `>= 5` per feature F1–F16)**: Boundary conditions, error handling, timeouts, malformed inputs, and edge cases.
- **Tier 3 (`16` tests)**: Cross-feature pairwise combinatorial scenarios.
- **Tier 4 (`8` scenarios)**: Realistic end-to-end developer workstation workflows (`T4-S1`..`T4-S8`).

## Isolation & Direct-First Guarantees

- Every test creates a fresh canonical temporary `HOME` (`os.path.realpath`) and cleans up temp directories and any spawned `ppid == 1` test orphan markers on teardown.
- `run_e2e.sh` clears `http_proxy`, `https_proxy`, `all_proxy` (and uppercase variants), exports `NO_PROXY='*'`, cleans up temp dirs via `trap`, and verifies `git rev-parse HEAD` and `git tag -l` remain unchanged before and after execution.
