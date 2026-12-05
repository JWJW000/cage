use super::CiInitResult;
use crate::{CageError, Result};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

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

    let yaml = format!(
        r#"name: Cage Security & Quality Gate

on:
  pull_request:
    branches: [{clean_base}]
  push:
    branches: [{clean_base}]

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
          cargo install --locked --git https://github.com/JWJW000/cage.git cage-cli

      - name: Run Cage CI Gate (SARIF)
        id: cage_sarif
        continue-on-error: true
        run: |
          if [ "${{{{ github.event_name }}}}" = "pull_request" ]; then
            BASE_REF="origin/{clean_base}"
          elif [ -n "${{{{ github.event.before }}}}" ] && [ "${{{{ github.event.before }}}}" != "0000000000000000000000000000000000000000" ]; then
            BASE_REF="${{{{ github.event.before }}}}"
          else
            BASE_REF="HEAD~1"
          fi
          echo "BASE_REF=$BASE_REF" >> "$GITHUB_ENV"
          cage ci check --base "$BASE_REF" --format sarif --out cage-results.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('cage-results.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: cage-results.sarif

      - name: Publish PR Gate Summary
        run: |
          cage ci check --base "$BASE_REF" --format markdown >> "$GITHUB_STEP_SUMMARY" || true
          cage ci check --base "$BASE_REF" --format github-annotations --fail-on high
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
    let tmp_wf = wf_dir.join(format!(".cage-ci.yml.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_wf);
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
