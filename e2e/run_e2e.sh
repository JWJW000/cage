#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd -P)"

TIER_ARG="all"
DRY_RUN=0
DO_BUILD=0
JSON_REPORT=""
VERBOSE=0
STRICT_LOCAL="${BASTION_STRICT_LOCAL:-0}"

usage() {
  cat <<'EOF'
Usage: e2e/run_e2e.sh [OPTIONS]

Options:
  --tier <1|2|all>       Select tier(s), comma-separated. Default: all
  --dry-run              Validate prerequisites, resolve BASTION_BIN, list tests, do not execute
  --build                Opt-in: run 'cargo build -p bastion-cli' if no binary is found
  --json-report <path>   Write structured JSON summary report to <path>
  --strict-local         Do not fall back to PATH for bastion binary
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
    --dry-run) DRY_RUN=1; shift ;;
    --build) DO_BUILD=1; shift ;;
    --json-report)
      [[ $# -ge 2 ]] || { echo "Error: --json-report requires a path" >&2; exit 2; }
      JSON_REPORT="$2"
      shift 2
      ;;
    --strict-local) STRICT_LOCAL=1; shift ;;
    --verbose) VERBOSE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY || true
export NO_PROXY="*"
export no_proxy="*"
export BASTION_STRICT_LOCAL="$STRICT_LOCAL"

TMP_BASE="${E2E_TMP_ROOT:-${REPO_ROOT}/e2e/.tmp}"
RUN_TMP_DIR="${TMP_BASE}/run_$$_$(date +%s)"
mkdir -p "$RUN_TMP_DIR"
export E2E_TMP_ROOT="$RUN_TMP_DIR"

cleanup() {
  local rc=$?
  [[ -n "${RUN_TMP_DIR:-}" && -d "$RUN_TMP_DIR" ]] && rm -rf "$RUN_TMP_DIR"
  [[ -d "${REPO_ROOT}/e2e/.tmp" ]] && rmdir "${REPO_ROOT}/e2e/.tmp" 2>/dev/null || true
  return "$rc"
}
trap cleanup EXIT INT TERM

GIT_HEAD_BEFORE="$(git -C "$REPO_ROOT" rev-parse HEAD)"
GIT_TAGS_BEFORE="$(git -C "$REPO_ROOT" tag -l | sort)"

resolve_bastion_bin() {
  if [[ -n "${BASTION_BIN:-}" ]]; then
    if [[ -x "$BASTION_BIN" ]]; then
      echo "$(cd "$(dirname "$BASTION_BIN")" && pwd -P)/$(basename "$BASTION_BIN")"
      return 0
    fi
    echo "Error: explicit BASTION_BIN='$BASTION_BIN' is not executable" >&2
    return 2
  fi

  local candidates=(
    "${REPO_ROOT}/target/release/bastion"
    "${REPO_ROOT}/target/debug/bastion"
  )
  if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    candidates+=(
      "${CARGO_TARGET_DIR}/release/bastion"
      "${CARGO_TARGET_DIR}/debug/bastion"
    )
  fi
  local c
  for c in "${candidates[@]}"; do
    if [[ -x "$c" ]]; then
      echo "$(cd "$(dirname "$c")" && pwd -P)/$(basename "$c")"
      return 0
    fi
  done

  if command -v cargo >/dev/null 2>&1; then
    local meta_target_dir=""
    meta_target_dir="$(cd "$REPO_ROOT" && cargo metadata --no-deps --format-version 1 2>/dev/null | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("target_directory", ""))
except Exception:
    pass
' 2>/dev/null || true)"
    if [[ -n "$meta_target_dir" ]]; then
      for c in "${meta_target_dir}/release/bastion" "${meta_target_dir}/debug/bastion"; do
        if [[ -x "$c" ]]; then
          echo "$(cd "$(dirname "$c")" && pwd -P)/$(basename "$c")"
          return 0
        fi
      done
    fi
  fi

  if [[ "$STRICT_LOCAL" != "1" ]] && command -v bastion >/dev/null 2>&1; then
    command -v bastion
    return 0
  fi
  return 1
}

RESOLVED_BIN=""
if RESOLVED_BIN="$(resolve_bastion_bin)"; then
  :
else
  rc=$?
  [[ $rc -eq 2 ]] && exit 2
  if [[ "$DO_BUILD" == "1" ]]; then
    echo "[e2e] Building bastion-cli via cargo build -p bastion-cli..." >&2
    (cd "$REPO_ROOT" && CARGO_INCREMENTAL=0 cargo build -p bastion-cli)
    RESOLVED_BIN="$(resolve_bastion_bin)" || {
      echo "Error: failed to resolve bastion binary even after --build" >&2
      exit 2
    }
  else
    echo "Error: bastion binary not found. Build with 'cargo build -p bastion-cli', pass --build, or set BASTION_BIN=/path/to/bastion." >&2
    exit 2
  fi
fi

export BASTION_BIN="$RESOLVED_BIN"

TEST_MODULES=()
case "$TIER_ARG" in
  all) TEST_MODULES=("e2e.tests.test_tier1_ssh_cli" "e2e.tests.test_tier2_desktop_ui") ;;
  1) TEST_MODULES=("e2e.tests.test_tier1_ssh_cli") ;;
  2) TEST_MODULES=("e2e.tests.test_tier2_desktop_ui") ;;
  1,2|2,1) TEST_MODULES=("e2e.tests.test_tier1_ssh_cli" "e2e.tests.test_tier2_desktop_ui") ;;
  *) echo "Error: invalid tier '$TIER_ARG' (expected 1, 2, or all)" >&2; exit 2 ;;
esac

echo "[e2e] REPO_ROOT=$REPO_ROOT"
echo "[e2e] BASTION_BIN=$BASTION_BIN"
echo "[e2e] MODULES=${TEST_MODULES[*]}"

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

repo_root, modules_csv, dry_run_s, verbose_s, json_report_path = sys.argv[1:6]
modules = [m for m in modules_csv.split(",") if m]
dry_run = dry_run_s == "1"
verbose = verbose_s == "1"

def check_prereqs():
    issues = []
    if shutil.which("python3") is None:
        issues.append("missing binary: python3")
    if "e2e.tests.test_tier2_desktop_ui" in modules:
        if shutil.which("pnpm") is None:
            issues.append("missing binary: pnpm")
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
    return sum(count_tests(i) if isinstance(i, unittest.TestSuite) else 1 for i in s)

for mod_name in modules:
    mod = importlib.import_module(mod_name)
    mod_suite = loader.loadTestsFromModule(mod)
    module_counts[mod_name] = count_tests(mod_suite)
    suite.addTest(mod_suite)

prereq_issues = check_prereqs()
if dry_run:
    print(f"[e2e] Dry-run discovered {count_tests(suite)} tests across {len(modules)} modules:")
    for k, v in module_counts.items():
        print(f"  - {k}: {v} tests")
    if prereq_issues:
        print("[e2e] Prerequisite issues:", prereq_issues, file=sys.stderr)
        sys.exit(2)
    sys.exit(0)

if prereq_issues:
    print("[e2e] Prerequisite check failed:", prereq_issues, file=sys.stderr)
    sys.exit(2)

t0 = time.monotonic()
runner = unittest.TextTestRunner(verbosity=2 if verbose else 1)
result = runner.run(suite)
duration_ms = round((time.monotonic() - t0) * 1000.0, 2)

ok = result.wasSuccessful() and len(result.skipped) == 0
print(
    f"[e2e] Summary: total={result.testsRun} failures={len(result.failures)} errors={len(result.errors)} skipped={len(result.skipped)} duration_ms={duration_ms}"
)

if json_report_path:
    os.makedirs(os.path.dirname(os.path.abspath(json_report_path)), exist_ok=True)
    with open(json_report_path, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "ok": ok,
                "bastion_bin": os.environ.get("BASTION_BIN", ""),
                "total": result.testsRun,
                "failures": len(result.failures),
                "errors": len(result.errors),
                "duration_ms": duration_ms,
            },
            fh,
            indent=2,
        )

sys.exit(0 if ok else 1)
PYEOF
PY_RC=$?
set -e

GIT_HEAD_AFTER="$(git -C "$REPO_ROOT" rev-parse HEAD)"
GIT_TAGS_AFTER="$(git -C "$REPO_ROOT" tag -l | sort)"
if [[ "$GIT_HEAD_BEFORE" != "$GIT_HEAD_AFTER" || "$GIT_TAGS_BEFORE" != "$GIT_TAGS_AFTER" ]]; then
  echo "Error: git HEAD or tags mutated during E2E run" >&2
  exit 3
fi

exit "$PY_RC"
