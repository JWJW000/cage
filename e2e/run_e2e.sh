#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd -P)"

TIER_ARG="all"
DRY_RUN=0
DO_BUILD=0
JSON_REPORT=""
VERBOSE=0
STRICT_LOCAL="${CAGE_STRICT_LOCAL:-0}"

usage() {
  cat <<'EOF'
Usage: e2e/run_e2e.sh [OPTIONS]

Options:
  --tier <1|2|3|4|5|all> Select tier(s), comma-separated (e.g. 1,2). Default: all
  --dry-run              Validate prerequisites, resolve CAGE_BIN, list tests, do not execute
  --build                Opt-in: run 'cargo build -p cage-cli' once if no binary is found
  --json-report <path>   Write structured JSON summary report to <path>
  --strict-local         Do not fall back to PATH for cage binary (sets CAGE_STRICT_LOCAL=1)
  --verbose              Verbose unittest output
  -h, --help             Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier)
      [[ $# -ge 2 ]] || { echo "Error: --tier requires a value" >&2; exit 2; }
      TIER_ARG="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --build)
      DO_BUILD=1
      shift
      ;;
    --json-report)
      [[ $# -ge 2 ]] || { echo "Error: --json-report requires a path" >&2; exit 2; }
      JSON_REPORT="$2"
      shift 2
      ;;
    --strict-local)
      STRICT_LOCAL=1
      shift
      ;;
    --verbose)
      VERBOSE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY || true
export NO_PROXY="*"
export no_proxy="*"
export CAGE_STRICT_LOCAL="$STRICT_LOCAL"

TMP_BASE="${E2E_TMP_ROOT:-${REPO_ROOT}/e2e/.tmp}"
RUN_TMP_DIR="${TMP_BASE}/run_$$_$(date +%s)"
mkdir -p "$RUN_TMP_DIR"
export E2E_TMP_ROOT="$RUN_TMP_DIR"

cleanup() {
  local rc=$?
  if [[ -n "${RUN_TMP_DIR:-}" && -d "$RUN_TMP_DIR" ]]; then
    rm -rf "$RUN_TMP_DIR"
  fi
  if [[ -d "${REPO_ROOT}/e2e/.tmp" ]]; then
    rmdir "${REPO_ROOT}/e2e/.tmp" 2>/dev/null || true
  fi
  return "$rc"
}
trap cleanup EXIT INT TERM

GIT_HEAD_BEFORE="$(git -C "$REPO_ROOT" rev-parse HEAD)"
GIT_TAGS_BEFORE="$(git -C "$REPO_ROOT" tag -l | sort)"

resolve_cage_bin() {
  if [[ -n "${CAGE_BIN:-}" ]]; then
    if [[ -x "$CAGE_BIN" ]]; then
      echo "$(cd "$(dirname "$CAGE_BIN")" && pwd -P)/$(basename "$CAGE_BIN")"
      return 0
    fi
    echo "Error: explicit CAGE_BIN='$CAGE_BIN' is not executable" >&2
    return 2
  fi

  local rel_bin="${REPO_ROOT}/target/release/cage"
  local dbg_bin="${REPO_ROOT}/target/debug/cage"
  local chosen=""

  if [[ -x "$rel_bin" && -x "$dbg_bin" ]]; then
    if [[ "$rel_bin" -nt "$dbg_bin" ]]; then
      chosen="$rel_bin"
    else
      chosen="$dbg_bin"
    fi
  elif [[ -x "$rel_bin" ]]; then
    chosen="$rel_bin"
  elif [[ -x "$dbg_bin" ]]; then
    chosen="$dbg_bin"
  elif [[ "$STRICT_LOCAL" != "1" ]] && command -v cage >/dev/null 2>&1; then
    chosen="$(command -v cage)"
  fi

  if [[ -n "$chosen" ]]; then
    echo "$chosen"
    return 0
  fi

  return 1
}

RESOLVED_BIN=""
if RESOLVED_BIN="$(resolve_cage_bin)"; then
  :
else
  rc=$?
  if [[ $rc -eq 2 ]]; then
    exit 2
  fi
  if [[ "$DO_BUILD" == "1" ]]; then
    echo "[e2e] Building cage-cli via cargo build -p cage-cli..." >&2
    (cd "$REPO_ROOT" && cargo build -p cage-cli)
    RESOLVED_BIN="$(resolve_cage_bin)" || {
      echo "Error: failed to resolve cage binary even after --build" >&2
      exit 2
    }
  else
    echo "Error: cage binary not found. Build with 'cargo build -p cage-cli', pass --build, or set CAGE_BIN=/path/to/cage." >&2
    exit 2
  fi
fi

export CAGE_BIN="$RESOLVED_BIN"

TIER_TRIMMED="$(echo "$TIER_ARG" | tr -d '[:space:]')"
if [[ -z "$TIER_TRIMMED" ]]; then
  echo "Error: invalid tier '' (expected 1, 2, 3, 4, 5, or all)" >&2
  exit 2
fi
IFS=',' read -ra TIER_PARTS <<< "$TIER_TRIMMED"
if [[ ${#TIER_PARTS[@]} -eq 0 ]]; then
  echo "Error: invalid tier '$TIER_ARG' (expected 1, 2, 3, 4, 5, or all)" >&2
  exit 2
fi
SELECTED_TIERS=()
for t in "${TIER_PARTS[@]+"${TIER_PARTS[@]}"}"; do
  t_trim="$(echo "$t" | tr -d '[:space:]')"
  case "$t_trim" in
    all)
      SELECTED_TIERS=("1" "2" "3" "4" "5")
      break
      ;;
    1|2|3|4|5)
      SELECTED_TIERS+=("$t_trim")
      ;;
    *)
      echo "Error: invalid tier '$t_trim' (expected 1, 2, 3, 4, 5, or all)" >&2
      exit 2
      ;;
  esac
done

UNIQUE_TIERS=()
for t in "${SELECTED_TIERS[@]}"; do
  found=0
  for u in "${UNIQUE_TIERS[@]+"${UNIQUE_TIERS[@]}"}"; do
    if [[ "$u" == "$t" ]]; then
      found=1
      break
    fi
  done
  if [[ "$found" == "0" ]]; then
    UNIQUE_TIERS+=("$t")
  fi
done

TEST_MODULES=()
for t in "${UNIQUE_TIERS[@]}"; do
  case "$t" in
    1)
      TEST_MODULES+=(
        "e2e.tests.test_tier1_r1_popover_attention_orphans"
        "e2e.tests.test_tier1_r2_mcp_security"
        "e2e.tests.test_tier1_r2_dlp_audit"
        "e2e.tests.test_tier1_r3_billing_quota_export"
        "e2e.tests.test_tier1_r4_r5_packaging_ui_copy"
        "e2e.tests.test_tier1_w4_w1_3_parity"
        "e2e.tests.test_tier1_w4_security_worktrees_sandbox"
        "e2e.tests.test_tier1_w4_handoff_approval_tui_presets"
        "e2e.tests.test_tier1_w5_desktop_and_cli"
        "e2e.tests.test_tier1_w7_features"
      )
      ;;
    2)
      TEST_MODULES+=(
        "e2e.tests.test_tier2_r1_r2_boundaries"
        "e2e.tests.test_tier2_r3_r4_r5_boundaries"
        "e2e.tests.test_tier2_w4_w1_3_boundaries"
        "e2e.tests.test_tier2_w4_boundaries_security"
      )
      ;;
    3)
      TEST_MODULES+=(
        "e2e.tests.test_tier3_pairwise"
        "e2e.tests.test_tier3_w4_pairwise"
      )
      ;;
    4)
      TEST_MODULES+=(
        "e2e.tests.test_tier4_scenarios"
        "e2e.tests.test_tier4_w4_scenarios"
      )
      ;;
    5)
      TEST_MODULES+=(
        "e2e.tests.test_tier5_adversarial"
        "e2e.tests.test_tier5_w4_adversarial"
        "e2e.tests.test_tier5_w5_adversarial"
        "e2e.tests.test_tier5_w7_adversarial"
        "e2e.tests.test_tier5_phase16_hardening"
        "e2e.tests.test_tier5_phase17_hardening"
        "e2e.tests.test_tier5_phase18_hardening"
        "e2e.tests.test_tier5_phase19_hardening"
        "e2e.tests.test_tier5_phase20_hardening"
        "e2e.tests.test_tier5_phase21_hardening"
        "e2e.tests.test_tier5_phase22_hardening"
        "e2e.tests.test_tier5_phase23_hardening"
        "e2e.tests.test_tier5_phase24_hardening"
        "e2e.tests.test_tier5_phase25_hardening"
        "e2e.tests.test_tier5_phase26_hardening"
        "e2e.tests.test_tier5_phase27_hardening"
        "e2e.tests.test_tier5_phase28_hardening"
      )
      ;;
  esac
done

if [[ ${#TEST_MODULES[@]} -eq 0 ]]; then
  echo "Error: no test modules selected" >&2
  exit 2
fi

echo "[e2e] REPO_ROOT=$REPO_ROOT"
echo "[e2e] CAGE_BIN=$CAGE_BIN"
echo "[e2e] TIERS=${UNIQUE_TIERS[*]}"
echo "[e2e] E2E_TMP_ROOT=$E2E_TMP_ROOT"

MODULES_CSV="$(IFS=','; echo "${TEST_MODULES[*]}")"

set +e
PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" python3 - "$REPO_ROOT" "$MODULES_CSV" "$DRY_RUN" "$VERBOSE" "$JSON_REPORT" <<'PYEOF'
import importlib
import json
import os
import shutil
import sys
import time
import unittest

repo_root = sys.argv[1]
modules = [m for m in sys.argv[2].split(",") if m]
dry_run = sys.argv[3] == "1"
verbose = sys.argv[4] == "1"
json_report_path = sys.argv[5]

def check_prereqs():
    issues = []
    for cmd in ("python3", "sqlite3", "ruby", "pnpm"):
        if shutil.which(cmd) is None:
            issues.append(f"missing binary: {cmd}")
    try:
        import playwright.sync_api  # noqa: F401
    except Exception as exc:
        issues.append(f"playwright.sync_api unavailable: {exc}")
    dist_index = os.path.join(repo_root, "apps", "desktop", "dist", "index.html")
    if not os.path.isfile(dist_index):
        issues.append(f"desktop dist missing: {dist_index}")
    return issues

loader = unittest.TestLoader()
suite = unittest.TestSuite()
module_counts = {}

def count_tests(s):
    total = 0
    for item in s:
        if isinstance(item, unittest.TestSuite):
            total += count_tests(item)
        else:
            total += 1
    return total

def iter_test_ids(s):
    for item in s:
        if isinstance(item, unittest.TestSuite):
            yield from iter_test_ids(item)
        else:
            yield item.id()

for mod_name in modules:
    mod = importlib.import_module(mod_name)
    mod_suite = loader.loadTestsFromModule(mod)
    module_counts[mod_name] = count_tests(mod_suite)
    suite.addTest(mod_suite)

total_discovered = count_tests(suite)
prereq_issues = check_prereqs()

if dry_run:
    print(f"[e2e] Dry-run discovered {total_discovered} tests across {len(modules)} modules:")
    for mod_name, cnt in module_counts.items():
        print(f"  - {mod_name}: {cnt} tests")
    if verbose:
        for tid in iter_test_ids(suite):
            print(f"      {tid}")
    if prereq_issues:
        print("[e2e] Prerequisite warnings:", prereq_issues, file=sys.stderr)
        sys.exit(2)
    if json_report_path:
        report = {
            "dry_run": True,
            "total_discovered": total_discovered,
            "modules": module_counts,
            "cage_bin": os.environ.get("CAGE_BIN", ""),
        }
        os.makedirs(os.path.dirname(os.path.abspath(json_report_path)), exist_ok=True)
        with open(json_report_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    sys.exit(0)

if prereq_issues:
    print("[e2e] Prerequisite check failed:", prereq_issues, file=sys.stderr)
    sys.exit(2)

class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records = []
        self._started = {}

    def startTest(self, test):
        super().startTest(test)
        self._started[test.id()] = time.monotonic()

    def _elapsed_ms(self, test):
        t0 = self._started.pop(test.id(), None)
        return round((time.monotonic() - t0) * 1000.0, 2) if t0 is not None else 0.0

    def addSuccess(self, test):
        super().addSuccess(test)
        self.records.append({"id": test.id(), "status": "pass", "elapsed_ms": self._elapsed_ms(test)})

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.records.append({"id": test.id(), "status": "fail", "elapsed_ms": self._elapsed_ms(test), "detail": self._exc_info_to_string(err, test)})

    def addError(self, test, err):
        super().addError(test, err)
        self.records.append({"id": test.id(), "status": "error", "elapsed_ms": self._elapsed_ms(test), "detail": self._exc_info_to_string(err, test)})

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.records.append({"id": test.id(), "status": "skip", "elapsed_ms": self._elapsed_ms(test), "detail": reason})

t_start = time.monotonic()
runner = unittest.TextTestRunner(
    verbosity=2 if verbose else 1,
    resultclass=RecordingResult,
)
result = runner.run(suite)
duration_ms = round((time.monotonic() - t_start) * 1000.0, 2)

passed = sum(1 for r in result.records if r["status"] == "pass")
failed = len(result.failures)
errors = len(result.errors)
skipped = len(result.skipped)
ok = result.wasSuccessful() and skipped == 0

print(
    f"[e2e] Summary: total={result.testsRun} passed={passed} failed={failed} errors={errors} skipped={skipped} duration_ms={duration_ms}"
)

if json_report_path:
    report = {
        "dry_run": False,
        "ok": ok,
        "cage_bin": os.environ.get("CAGE_BIN", ""),
        "duration_ms": duration_ms,
        "total": result.testsRun,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "modules": module_counts,
        "results": result.records,
    }
    os.makedirs(os.path.dirname(os.path.abspath(json_report_path)), exist_ok=True)
    with open(json_report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

sys.exit(0 if ok else 1)
PYEOF
PY_RC=$?
set -e

GIT_HEAD_AFTER="$(git -C "$REPO_ROOT" rev-parse HEAD)"
GIT_TAGS_AFTER="$(git -C "$REPO_ROOT" tag -l | sort)"

if [[ "$GIT_HEAD_BEFORE" != "$GIT_HEAD_AFTER" ]]; then
  echo "Error: git HEAD mutated during E2E run ($GIT_HEAD_BEFORE -> $GIT_HEAD_AFTER)" >&2
  exit 3
fi
if [[ "$GIT_TAGS_BEFORE" != "$GIT_TAGS_AFTER" ]]; then
  echo "Error: git tags mutated during E2E run" >&2
  exit 3
fi

exit "$PY_RC"
