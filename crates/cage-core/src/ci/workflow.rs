use super::CiInitResult;
use crate::{CageError, Result};
use chrono::Utc;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static WF_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate and optionally write `.github/workflows/cage-ci.yml` for GitHub Actions PR gating.
pub fn init_ci_workflow(
    repo_path: &str,
    base_branch: &str,
    dry_run: bool,
) -> Result<CiInitResult> {
    let root = fs::canonicalize(repo_path).unwrap_or_else(|_| PathBuf::from(repo_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            root.display()
        )));
    }
    let clean_base = base_branch.trim();
    if clean_base.is_empty()
        || clean_base.starts_with('-')
        || clean_base.starts_with('/')
        || clean_base.ends_with('/')
        || clean_base.starts_with('.')
        || clean_base.ends_with('.')
        || clean_base.contains("..")
        || clean_base.contains("//")
        || !clean_base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'))
    {
        return Err(CageError::SafetyBlocked(format!(
            "非法的基准分支名：`{base_branch}`"
        )));
    }
    let gh_dir = root.join(".github");
    let wf_dir = gh_dir.join("workflows");
    let wf_path = wf_dir.join("cage-ci.yml");
    for check in [&gh_dir, &wf_dir] {
        if let Ok(meta) = fs::symlink_metadata(check) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝向符号链接或非目录路径写入工作流：{}",
                    check.display()
                )));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&wf_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝覆盖符号链接或非常规工作流文件：{}",
                wf_path.display()
            )));
        }
    }

    let pkg_version = env!("CARGO_PKG_VERSION");
    let yaml = format!(
        r#"name: Cage Security & Quality Gate

on:
  pull_request:
    branches: ["{clean_base}"]
  push:
    branches: ["{clean_base}"]

permissions:
  contents: read
  security-events: write

jobs:
  cage-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Install Cage CLI
        run: |
          cargo install --locked --git https://github.com/JWJW000/cage.git --tag "v{pkg_version}" cage-cli

      - name: Run Cage CI Gate (SARIF)
        id: cage_sarif
        continue-on-error: true
        env:
          EVENT_NAME: ${{{{ github.event_name }}}}
          EVENT_BEFORE: ${{{{ github.event.before }}}}
          PR_BASE_REF: ${{{{ github.base_ref }}}}
        run: |
          BASE_REF=""
          if [ "$EVENT_NAME" = "pull_request" ] && [ -n "$PR_BASE_REF" ]; then
            BASE_REF="origin/$PR_BASE_REF"
          elif [ -n "$EVENT_BEFORE" ] && [ "$EVENT_BEFORE" != "0000000000000000000000000000000000000000" ] && git cat-file -e -- "$EVENT_BEFORE^{{commit}}" 2>/dev/null; then
            BASE_REF="$EVENT_BEFORE"
          elif git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
            BASE_REF="HEAD~1"
          fi
          SARIF_OUT="${{RUNNER_TEMP:-/tmp}}/cage-results.sarif"
          echo "BASE_REF=$BASE_REF" >> "$GITHUB_ENV"
          RC=0
          if [ -n "$BASE_REF" ]; then
            cage ci check --base "$BASE_REF" --format sarif --out "$SARIF_OUT" || RC=$?
          else
            cage ci check --format sarif --out "$SARIF_OUT" || RC=$?
          fi
          if [ -f "$SARIF_OUT" ]; then
            echo "SARIF_OUT=$SARIF_OUT" >> "$GITHUB_ENV"
          fi
          exit "$RC"

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && env.SARIF_OUT != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{{{ env.SARIF_OUT }}}}

      - name: Publish PR Gate Summary
        run: |
          if [ -n "$BASE_REF" ]; then
            cage ci check --base "$BASE_REF" --format markdown >> "$GITHUB_STEP_SUMMARY" || true
            cage ci check --base "$BASE_REF" --format github-annotations --fail-on high
          else
            cage ci check --format markdown >> "$GITHUB_STEP_SUMMARY" || true
            cage ci check --format github-annotations --fail-on high
          fi
"#
    );

    if dry_run {
        return Ok(CiInitResult {
            workflow_path: wf_path.display().to_string(),
            dry_run: true,
            created: false,
            message: format!("[预览] 将生成 {}", wf_path.display()),
            yaml,
        });
    }

    crate::system::ensure_non_symlink_parent_dirs(&wf_path)?;
    let seq = WF_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_wf = wf_dir.join(format!(
        ".cage-ci.yml.tmp.{}.{}.{}",
        std::process::id(),
        nanos,
        seq
    ));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp_wf)?;
        if let Err(e) = f.write_all(yaml.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_wf);
            return Err(CageError::Io(e));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&wf_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            let _ = fs::remove_file(&tmp_wf);
            return Err(CageError::SafetyBlocked(format!(
                "拒绝覆盖符号链接或非常规工作流文件：{}",
                wf_path.display()
            )));
        }
    }
    if let Err(e) = fs::rename(&tmp_wf, &wf_path) {
        let _ = fs::remove_file(&tmp_wf);
        return Err(CageError::Io(e));
    }
    Ok(CiInitResult {
        workflow_path: wf_path.display().to_string(),
        dry_run: false,
        created: true,
        message: format!("已生成 GitHub Actions 工作流：{}", wf_path.display()),
        yaml,
    })
}
