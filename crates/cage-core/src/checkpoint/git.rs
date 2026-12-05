use super::{CHECKPOINT_SEQ, MAX_SNAPSHOT_FILE_BYTES};
use crate::{CageError, Result};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

struct TempIndexGuard {
    dir: PathBuf,
    index_path: PathBuf,
}

impl TempIndexGuard {
    fn create(prefix: &str) -> Result<Self> {
        let seq = CHECKPOINT_SEQ.fetch_add(1, Ordering::Relaxed);
        let now = Utc::now();
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}_{}",
            std::process::id(),
            now.timestamp_nanos_opt().unwrap_or(0),
            seq
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&dir)?;
        }
        let index_path = dir.join("index");
        Ok(Self { dir, index_path })
    }

    fn path(&self) -> &Path {
        &self.index_path
    }
}

impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub(super) fn safe_git_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir).args([
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ]);
    cmd
}

fn collect_local_git_filter_keys(root: &Path) -> Vec<String> {
    let Ok(out) = safe_git_cmd(root)
        .args([
            "config",
            "--local",
            "--name-only",
            "--get-regexp",
            r"^filter\..*\.(clean|smudge|process)$",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|k| !k.is_empty() && !k.contains('='))
        .map(|k| format!("{k}="))
        .collect()
}

fn safe_git_cmd_with_filters(root: &Path, disabled_filters: &[String]) -> Command {
    let mut cmd = safe_git_cmd(root);
    for kv in disabled_filters {
        cmd.args(["-c", kv]);
    }
    cmd
}

fn safe_git_worktree_cmd(root: &Path) -> Command {
    let filters = collect_local_git_filter_keys(root);
    safe_git_cmd_with_filters(root, &filters)
}

pub(super) fn resolve_git_root(path: &str) -> Result<PathBuf> {
    let raw = PathBuf::from(path.trim());
    if !raw.is_dir() {
        return Err(CageError::NotFound(format!(
            "工作区目录不存在：{}",
            raw.display()
        )));
    }
    let out = safe_git_cmd(&raw)
        .args(["rev-parse", "--show-toplevel"])
        .output()?;
    if !out.status.success() {
        return Err(CageError::Command(format!(
            "目录 `{}` 不是有效的 Git 仓库，无法使用影子快照",
            raw.display()
        )));
    }
    let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
    fs::canonicalize(root).map_err(CageError::Io)
}

pub(super) fn validate_checkpoint_id(id: &str) -> Result<String> {
    let clean = id.trim();
    if clean.is_empty()
        || clean.len() > 80
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || clean.starts_with('.')
        || clean.contains("..")
    {
        return Err(CageError::SafetyBlocked(format!(
            "非法的快照 ID：`{id}`"
        )));
    }
    Ok(clean.to_string())
}

#[cfg(unix)]
pub(super) struct RepoLockGuard {
    _file: fs::File,
}

#[cfg(unix)]
pub(super) fn acquire_repo_lock(root: &Path) -> Result<RepoLockGuard> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    let git_dir = safe_git_cmd(root)
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let p = PathBuf::from(s);
            if p.is_absolute() { p } else { root.join(p) }
        })
        .unwrap_or_else(|| root.join(".git"));
    let lock_path = git_dir.join("cage-checkpoint.lock");
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "安全拦截：快照锁文件不是普通文件 {}",
                lock_path.display()
            )));
        }
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)?;
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(RepoLockGuard { _file: file });
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(CageError::Io(err));
        }
    }
}

pub(super) fn validate_relative_file_path(
    root: &Path,
    raw: &str,
    allow_leaf_symlink: bool,
) -> Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(CageError::SafetyBlocked("文件路径不能为空或包含空字符".into()));
    }
    #[cfg(windows)]
    let normalized = raw.replace('\\', "/");
    #[cfg(not(windows))]
    let normalized = raw.to_string();
    if normalized.trim().is_empty() {
        return Err(CageError::SafetyBlocked("文件路径不能为空".into()));
    }
    let p = Path::new(&normalized);
    if p.is_absolute() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝使用绝对路径恢复：{normalized}"
        )));
    }
    let mut normals: Vec<std::ffi::OsString> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                if seg.to_string_lossy().eq_ignore_ascii_case(".git") {
                    return Err(CageError::SafetyBlocked("拒绝修改 .git 元数据目录".into()));
                }
                normals.push(seg.to_os_string());
            }
            Component::CurDir => {}
            _ => {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝路径穿越：{normalized}"
                )));
            }
        }
    }
    if normals.is_empty() {
        return Err(CageError::SafetyBlocked("文件路径不能为空".into()));
    }
    // Reject any symlink ancestor; reject leaf symlink unless explicitly removing an untracked leaf symlink
    let mut cur = root.to_path_buf();
    for (idx, seg) in normals.iter().enumerate() {
        let is_leaf = idx + 1 == normals.len();
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() && !(is_leaf && allow_leaf_symlink) {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝通过符号链接路径操作：{normalized}"
                )));
            }
        }
    }
    let clean = normals
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    Ok(clean)
}

pub(super) fn git_branch_and_head(root: &Path) -> (String, String) {
    let branch = safe_git_cmd(root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && s != "HEAD")
        .or_else(|| {
            safe_git_cmd(root)
                .args(["symbolic-ref", "--short", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "HEAD".into());
    let head_sha = safe_git_cmd(root)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    (branch, head_sha)
}

pub(super) fn check_oversized_dirty_files(root: &Path) -> Result<()> {
    let out = safe_git_worktree_cmd(root)
        .args(["ls-files", "--others", "--modified", "--exclude-standard", "-z"])
        .output()?;
    if !out.status.success() {
        return Ok(());
    }
    for entry in out.stdout.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(entry);
        let full = root.join(rel.as_ref());
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.is_file() && meta.len() > MAX_SNAPSHOT_FILE_BYTES {
                let mb = meta.len() as f64 / (1024.0 * 1024.0);
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝快照超大文件 `{rel}` · {mb:.1} MB · 请先将其加入 .gitignore 再创建快照"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn count_dirty_files(root: &Path) -> usize {
    safe_git_worktree_cmd(root)
        .args(["status", "--porcelain=v1", "-z"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            let mut count = 0usize;
            let mut it = o.stdout.split(|b| *b == 0).peekable();
            while let Some(rec) = it.next() {
                if rec.is_empty() {
                    continue;
                }
                count += 1;
                // Rename/copy entries consume a second NUL-terminated path
                if rec.len() >= 2 && (rec[0] == b'R' || rec[0] == b'C' || rec[1] == b'R' || rec[1] == b'C') {
                    let _ = it.next();
                }
            }
            count
        })
        .unwrap_or(0)
}

pub(super) fn parse_nul_paths(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

pub(super) fn parse_ls_tree_non_gitlink_paths(bytes: &[u8]) -> HashSet<String> {
    let mut set = HashSet::new();
    for entry in bytes.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        if let Some(tab_pos) = entry.iter().position(|b| *b == b'\t') {
            let header = String::from_utf8_lossy(&entry[..tab_pos]);
            let mode = header.split_whitespace().next().unwrap_or("");
            // Skip 160000 submodule gitlinks so restore never tries to delete or overwrite nested repos
            if mode == "160000" {
                continue;
            }
            let path = String::from_utf8_lossy(&entry[tab_pos + 1..]).into_owned();
            if !path.is_empty() {
                set.insert(path);
            }
        }
    }
    set
}

pub(super) fn parse_diff_tree_raw_non_gitlink_paths(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = bytes.split(|b| *b == 0);
    while let Some(header) = it.next() {
        if header.is_empty() {
            continue;
        }
        let Some(path_bytes) = it.next() else {
            break;
        };
        let header_s = String::from_utf8_lossy(header);
        let mut parts = header_s.trim_start_matches(':').split_whitespace();
        let old_mode = parts.next().unwrap_or("");
        let new_mode = parts.next().unwrap_or("");
        if old_mode == "160000" || new_mode == "160000" {
            continue;
        }
        let path = String::from_utf8_lossy(path_bytes).into_owned();
        if !path.is_empty() {
            out.push(path);
        }
    }
    out
}

pub(super) fn prune_empty_parent_dirs(root: &Path, removed_file: &Path) {
    let mut cur = removed_file.parent();
    while let Some(dir) = cur {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if dir
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(".git"))
        {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

/// Build a Git tree SHA for the current working tree inside an isolated `0700` temp index,
/// filtering out untracked forbidden credentials BEFORE invoking `git add` so plaintext secrets
/// are never hashed or written into `.git/objects/`.
pub(super) fn build_working_tree_sha(root: &Path, prefix: &str, has_head: bool) -> Result<String> {
    let idx_guard = TempIndexGuard::create(prefix)?;
    let idx_path = idx_guard.path();

    let head_files: HashSet<String> = if has_head {
        let _ = safe_git_cmd(root)
            .env("GIT_INDEX_FILE", idx_path)
            .args(["read-tree", "HEAD"])
            .output();
        safe_git_cmd(root)
            .args(["ls-tree", "-r", "--name-only", "-z", "HEAD"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_nul_paths(&o.stdout).into_iter().collect())
            .unwrap_or_default()
    } else {
        HashSet::new()
    };

    let disabled_filters = collect_local_git_filter_keys(root);

    let cand_out = safe_git_cmd_with_filters(root, &disabled_filters)
        .env("GIT_INDEX_FILE", idx_path)
        .args([
            "ls-files",
            "--others",
            "--modified",
            "--deleted",
            "--exclude-standard",
            "-z",
        ])
        .output()?;
    if !cand_out.status.success() {
        return Err(CageError::Command(format!(
            "枚举工作区文件变更失败：{}",
            String::from_utf8_lossy(&cand_out.stderr).trim()
        )));
    }

    let mut seen = HashSet::new();
    let mut to_remove = Vec::new();
    let mut to_add = Vec::new();
    for path in parse_nul_paths(&cand_out.stdout) {
        if !seen.insert(path.clone()) {
            continue;
        }
        let in_head = head_files.contains(&path);
        if !in_head && crate::git_gate::is_forbidden_credential_file(&path).is_some() {
            continue;
        }
        let full = root.join(&path);
        match fs::symlink_metadata(&full) {
            Ok(meta) if meta.file_type().is_dir() => {
                // File in HEAD replaced by a directory on disk: drop file entry from index;
                // files inside the directory appear separately in `--others`.
                if in_head {
                    to_remove.push(path);
                }
            }
            Ok(meta) if meta.file_type().is_file() || meta.file_type().is_symlink() => {
                to_add.push(path);
            }
            Ok(_) => {
                if in_head {
                    to_remove.push(path);
                }
            }
            Err(_) => {
                if in_head {
                    to_remove.push(path);
                }
            }
        }
    }

    if !to_remove.is_empty() {
        let mut child = safe_git_cmd_with_filters(root, &disabled_filters)
            .env("GIT_INDEX_FILE", idx_path)
            .args([
                "--literal-pathspecs",
                "rm",
                "--cached",
                "-q",
                "--ignore-unmatch",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            for p in &to_remove {
                stdin.write_all(p.as_bytes())?;
                stdin.write_all(&[0])?;
            }
        }
        let rm_out = child.wait_with_output()?;
        if !rm_out.status.success() {
            return Err(CageError::Command(format!(
                "更新影子快照删除索引失败：{}",
                String::from_utf8_lossy(&rm_out.stderr).trim()
            )));
        }
    }

    if !to_add.is_empty() {
        let mut child = safe_git_cmd_with_filters(root, &disabled_filters)
            .env("GIT_INDEX_FILE", idx_path)
            .args([
                "--literal-pathspecs",
                "add",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            for p in &to_add {
                stdin.write_all(p.as_bytes())?;
                stdin.write_all(&[0])?;
            }
        }
        let add_out = child.wait_with_output()?;
        if !add_out.status.success() {
            return Err(CageError::Command(format!(
                "构建影子快照索引失败：{}",
                String::from_utf8_lossy(&add_out.stderr).trim()
            )));
        }
    }

    let tree_out = safe_git_cmd_with_filters(root, &disabled_filters)
        .env("GIT_INDEX_FILE", idx_path)
        .args(["write-tree"])
        .output()?;
    if !tree_out.status.success() {
        return Err(CageError::Command(format!(
            "写入影子快照树失败：{}",
            String::from_utf8_lossy(&tree_out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&tree_out.stdout).trim().to_string())
}


pub(super) fn run_git_restore_worktree(root: &Path, commit_sha: &str, paths: &[String]) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut child = safe_git_worktree_cmd(root)
        .args([
            "--literal-pathspecs",
            "restore",
            "--source",
            commit_sha,
            "--worktree",
            "--pathspec-from-file=-",
            "--pathspec-file-nul",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        for f in paths {
            stdin.write_all(f.as_bytes())?;
            stdin.write_all(&[0])?;
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(CageError::Command(format!(
            "从快照恢复文件失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

