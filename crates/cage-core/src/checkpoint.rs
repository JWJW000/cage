use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const REF_PREFIX: &str = "refs/cage/checkpoints/";
const MAX_DIFF_BYTES: usize = 128 * 1024;
const MAX_SNAPSHOT_FILE_BYTES: u64 = 25 * 1024 * 1024;
static CHECKPOINT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointItem {
    pub id: String,
    pub ref_name: String,
    pub commit_sha: String,
    pub tree_sha: String,
    pub label: String,
    pub agent: String,
    pub branch: String,
    pub head_sha: String,
    pub changed_files: usize,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointCreateResult {
    pub created: bool,
    pub deduplicated: bool,
    pub repo_path: String,
    pub checkpoint: CheckpointItem,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointDiffResult {
    pub repo_path: String,
    pub checkpoint_id: String,
    pub label: String,
    pub changed_files: Vec<String>,
    pub additions: usize,
    pub deletions: usize,
    pub truncated: bool,
    pub patch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRestoreResult {
    pub ok: bool,
    pub dry_run: bool,
    pub repo_path: String,
    pub checkpoint_id: String,
    pub safety_checkpoint_id: Option<String>,
    pub restored_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointPruneResult {
    pub ok: bool,
    pub dry_run: bool,
    pub repo_path: String,
    pub kept_count: usize,
    pub removed_ids: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointMeta {
    id: String,
    label: String,
    agent: String,
    branch: String,
    head_sha: String,
    changed_files: usize,
    created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worktree_root: Option<String>,
}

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

fn safe_git_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir).args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ]);
    cmd
}

fn resolve_git_root(path: &str) -> Result<PathBuf> {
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

fn validate_checkpoint_id(id: &str) -> Result<String> {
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
struct RepoLockGuard {
    _file: fs::File,
}

#[cfg(unix)]
fn acquire_repo_lock(root: &Path) -> Result<RepoLockGuard> {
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

fn validate_relative_file_path(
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

fn git_branch_and_head(root: &Path) -> (String, String) {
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

fn check_oversized_dirty_files(root: &Path) -> Result<()> {
    let out = safe_git_cmd(root)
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

fn count_dirty_files(root: &Path) -> usize {
    safe_git_cmd(root)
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

fn parse_nul_paths(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn parse_ls_tree_non_gitlink_paths(bytes: &[u8]) -> HashSet<String> {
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

fn parse_diff_tree_raw_non_gitlink_paths(bytes: &[u8]) -> Vec<String> {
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

fn prune_empty_parent_dirs(root: &Path, removed_file: &Path) {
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
fn build_working_tree_sha(root: &Path, prefix: &str, has_head: bool) -> Result<String> {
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

    let cand_out = safe_git_cmd(root)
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
            Ok(_) => {
                to_add.push(path);
            }
            Err(_) => {
                if in_head {
                    to_remove.push(path);
                }
            }
        }
    }

    if !to_remove.is_empty() {
        let mut child = safe_git_cmd(root)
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
        let mut child = safe_git_cmd(root)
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

    let tree_out = safe_git_cmd(root)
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

/// Capture the entire working tree (tracked + non-ignored untracked files) into a hidden Git ref
/// `refs/cage/checkpoints/<id>` using an isolated temporary `GIT_INDEX_FILE`.
/// Leaves the user's real Git index, stash, and commit history 100% untouched.
pub fn create_checkpoint(
    repo_path: &str,
    label: Option<&str>,
    agent: Option<&str>,
    dedup_if_unchanged: bool,
) -> Result<CheckpointCreateResult> {
    let root = resolve_git_root(repo_path)?;
    #[cfg(unix)]
    let _repo_lock = acquire_repo_lock(&root)?;
    create_checkpoint_locked(&root, label, agent, dedup_if_unchanged)
}

fn create_checkpoint_locked(
    root: &Path,
    label: Option<&str>,
    agent: Option<&str>,
    dedup_if_unchanged: bool,
) -> Result<CheckpointCreateResult> {
    let root_str = root.display().to_string();
    check_oversized_dirty_files(root)?;

    let seq = CHECKPOINT_SEQ.fetch_add(1, Ordering::Relaxed);
    let now = Utc::now();

    let has_head = safe_git_cmd(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let tree_sha = build_working_tree_sha(root, "cage_ckpt_idx", has_head)?;

    if dedup_if_unchanged {
        if let Ok(existing) = list_checkpoints(&root_str) {
            if let Some(latest) = existing.first() {
                if latest.tree_sha == tree_sha {
                    return Ok(CheckpointCreateResult {
                        created: false,
                        deduplicated: true,
                        repo_path: root_str,
                        checkpoint: latest.clone(),
                        message: format!("工作区与最新快照 {} 内容一致，已复用", latest.id),
                    });
                }
            }
        }
    }

    let (branch, head_sha) = git_branch_and_head(root);
    let changed_files = count_dirty_files(root);
    let clean_label = crate::guard::redact_secrets_in_text(
        label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("manual"),
    );
    let clean_agent = agent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("user")
        .to_string();
    let entropy = (now.timestamp_nanos_opt().unwrap_or(0) as u64)
        ^ ((std::process::id() as u64) << 32)
        ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let id = format!(
        "{}-{:08x}",
        now.format("%Y%m%d-%H%M%S"),
        (entropy ^ (entropy >> 32)) as u32
    );
    let ref_name = format!("{REF_PREFIX}{id}");

    let meta = CheckpointMeta {
        id: id.clone(),
        label: clean_label.clone(),
        agent: clean_agent.clone(),
        branch: branch.clone(),
        head_sha: head_sha.clone(),
        changed_files,
        created_at: now,
        worktree_root: Some(root_str.clone()),
    };
    let commit_msg = serde_json::to_string(&meta)?;

    let mut commit_cmd = safe_git_cmd(root);
    commit_cmd
        .env("GIT_AUTHOR_NAME", "Cage Checkpoint")
        .env("GIT_AUTHOR_EMAIL", "checkpoint@cage.local")
        .env("GIT_COMMITTER_NAME", "Cage Checkpoint")
        .env("GIT_COMMITTER_EMAIL", "checkpoint@cage.local")
        .args(["-c", "commit.gpgsign=false", "commit-tree", "--no-gpg-sign"])
        .arg(&tree_sha);
    if has_head {
        commit_cmd.arg("-p").arg("HEAD");
    }
    commit_cmd.arg("-m").arg(&commit_msg);
    let commit_out = commit_cmd.output()?;
    if !commit_out.status.success() {
        return Err(CageError::Command(format!(
            "创建影子快照提交失败：{}",
            String::from_utf8_lossy(&commit_out.stderr).trim()
        )));
    }
    let commit_sha = String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_string();

    let zero_oid = "0".repeat(commit_sha.len().max(40));
    let upd_out = safe_git_cmd(root)
        .args(["update-ref", &ref_name, &commit_sha, &zero_oid])
        .output()?;
    if !upd_out.status.success() {
        return Err(CageError::Command(format!(
            "写入影子快照引用失败：{}",
            String::from_utf8_lossy(&upd_out.stderr).trim()
        )));
    }

    let item = CheckpointItem {
        id: id.clone(),
        ref_name,
        commit_sha,
        tree_sha,
        label: clean_label,
        agent: clean_agent,
        branch,
        head_sha,
        changed_files,
        created_at: now,
    };
    Ok(CheckpointCreateResult {
        created: true,
        deduplicated: false,
        repo_path: root_str,
        message: format!("已创建影子快照 {} · {} 处变更", item.id, item.changed_files),
        checkpoint: item,
    })
}

/// List all hidden Cage shadow checkpoints in `repo_path`, newest first.
pub fn list_checkpoints(repo_path: &str) -> Result<Vec<CheckpointItem>> {
    let root = resolve_git_root(repo_path)?;
    let root_str = root.display().to_string();
    let out = safe_git_cmd(&root)
        .args([
            "for-each-ref",
            "--sort=-creatordate",
            "--format=%(refname)\x1f%(objectname)\x1f%(tree)\x1f%(contents:subject)\x1f%(creatordate:iso-strict)",
            REF_PREFIX,
        ])
        .output()?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\x1f').collect();
        if parts.len() < 5 {
            continue;
        }
        let ref_name = parts[0].trim().to_string();
        let id = ref_name
            .strip_prefix(REF_PREFIX)
            .unwrap_or(&ref_name)
            .to_string();
        let commit_sha = parts[1].trim().to_string();
        let tree_sha = parts[2].trim().to_string();
        let subject = parts[3].trim();
        let fallback_ts = DateTime::parse_from_rfc3339(parts[4].trim())
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());

        if let Ok(meta) = serde_json::from_str::<CheckpointMeta>(subject) {
            if let Some(ref wt) = meta.worktree_root {
                if wt != &root_str {
                    continue;
                }
            }
            items.push(CheckpointItem {
                id: meta.id,
                ref_name,
                commit_sha,
                tree_sha,
                label: meta.label,
                agent: meta.agent,
                branch: meta.branch,
                head_sha: meta.head_sha,
                changed_files: meta.changed_files,
                created_at: meta.created_at,
            });
        } else {
            items.push(CheckpointItem {
                id,
                ref_name,
                commit_sha,
                tree_sha,
                label: subject.to_string(),
                agent: "unknown".into(),
                branch: "HEAD".into(),
                head_sha: String::new(),
                changed_files: 0,
                created_at: fallback_ts,
            });
        }
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    Ok(items)
}

/// Compare a shadow checkpoint against the current working tree (including untracked non-ignored files).
pub fn diff_checkpoint(repo_path: &str, checkpoint_id: &str) -> Result<CheckpointDiffResult> {
    let root = resolve_git_root(repo_path)?;
    diff_checkpoint_in(&root, checkpoint_id)
}

fn diff_checkpoint_in(root: &Path, checkpoint_id: &str) -> Result<CheckpointDiffResult> {
    let root_str = root.display().to_string();
    let clean_id = validate_checkpoint_id(checkpoint_id)?;
    let ckpt = list_checkpoints(&root_str)?
        .into_iter()
        .find(|c| c.id == clean_id)
        .ok_or_else(|| CageError::NotFound(format!("未找到影子快照：`{clean_id}`")))?;

    check_oversized_dirty_files(root)?;

    let has_head = safe_git_cmd(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let cur_tree_sha = build_working_tree_sha(root, "cage_ckpt_diff", has_head)?;

    let name_out = safe_git_cmd(root)
        .args([
            "diff-tree",
            "-r",
            "--raw",
            "--no-renames",
            "-z",
            &ckpt.tree_sha,
            &cur_tree_sha,
        ])
        .output()?;
    if !name_out.status.success() {
        return Err(CageError::Command(format!(
            "比较快照文件差异失败：{}",
            String::from_utf8_lossy(&name_out.stderr).trim()
        )));
    }
    let changed_files = parse_diff_tree_raw_non_gitlink_paths(&name_out.stdout);

    let patch_out = safe_git_cmd(root)
        .args([
            "-c",
            "core.quotePath=false",
            "diff-tree",
            "-p",
            "-r",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--no-color",
            "--unified=3",
            &ckpt.tree_sha,
            &cur_tree_sha,
        ])
        .output()?;
    let raw_patch = crate::guard::redact_secrets_in_text(&String::from_utf8_lossy(&patch_out.stdout));
    let mut additions = 0usize;
    let mut deletions = 0usize;
    for line in raw_patch.lines() {
        if line.starts_with('+') && !line.starts_with("+++") {
            additions += 1;
        } else if line.starts_with('-') && !line.starts_with("---") {
            deletions += 1;
        }
    }

    let truncated = raw_patch.len() > MAX_DIFF_BYTES;
    let patch = if truncated {
        let mut end = MAX_DIFF_BYTES;
        while end > 0 && !raw_patch.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}\n... [diff truncated]", &raw_patch[..end])
    } else {
        raw_patch
    };

    Ok(CheckpointDiffResult {
        repo_path: root_str,
        checkpoint_id: ckpt.id,
        label: ckpt.label,
        changed_files,
        additions,
        deletions,
        truncated,
        patch,
    })
}

fn run_git_restore_worktree(root: &Path, commit_sha: &str, paths: &[String]) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut child = safe_git_cmd(root)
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

/// Restore the entire working tree or specific files from a shadow checkpoint.
/// Always creates an automatic `pre-restore` safety checkpoint before modifying files (when `dry_run == false`)
/// and NEVER deletes `.gitignored` files such as `.env`, `node_modules/`, or `target/`.
pub fn restore_checkpoint(
    repo_path: &str,
    checkpoint_id: &str,
    files: &[String],
    dry_run: bool,
) -> Result<CheckpointRestoreResult> {
    let root = resolve_git_root(repo_path)?;
    let root_str = root.display().to_string();
    let clean_id = validate_checkpoint_id(checkpoint_id)?;
    #[cfg(unix)]
    let _repo_lock = if !dry_run {
        Some(acquire_repo_lock(&root)?)
    } else {
        None
    };

    let ckpt = list_checkpoints(&root_str)?
        .into_iter()
        .find(|c| c.id == clean_id)
        .ok_or_else(|| CageError::NotFound(format!("未找到影子快照：`{clean_id}`")))?;

    // Compute exact non-gitlink files present in checkpoint tree using NUL-delimited ls-tree
    let tree_files_out = safe_git_cmd(&root)
        .args(["ls-tree", "-r", "-z", &ckpt.tree_sha])
        .output()?;
    if !tree_files_out.status.success() {
        return Err(CageError::Command(format!(
            "读取快照文件清单失败：{}",
            String::from_utf8_lossy(&tree_files_out.stderr).trim()
        )));
    }
    let tree_set = parse_ls_tree_non_gitlink_paths(&tree_files_out.stdout);

    let diff = diff_checkpoint_in(&root, &clean_id)?;
    let changed_set: HashSet<&str> = diff.changed_files.iter().map(String::as_str).collect();
    let mut restored_files = Vec::new();
    let mut removed_files = Vec::new();

    if !files.is_empty() {
        for raw in files {
            // Reject symlink ancestors while allowing leaf symlinks (git restore unlinks leaves safely).
            let probe_clean = validate_relative_file_path(&root, raw, true)?;
            if tree_set.contains(&probe_clean) {
                if !restored_files.contains(&probe_clean) {
                    restored_files.push(probe_clean);
                }
            } else if changed_set.contains(probe_clean.as_str()) {
                // Only remove files that were genuinely created AFTER this checkpoint (never `.gitignore`d `.env`!)
                if !removed_files.contains(&probe_clean) {
                    removed_files.push(probe_clean);
                }
            } else {
                let is_ignored = safe_git_cmd(&root)
                    .args(["check-ignore", "-q", "--", &probe_clean])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if is_ignored {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝删除被 .gitignore 忽略的本地文件：`{probe_clean}`"
                    )));
                }
            }
        }
    } else {
        for f in &diff.changed_files {
            let safe = validate_relative_file_path(&root, f, true)?;
            if tree_set.contains(f) {
                restored_files.push(safe);
            } else {
                removed_files.push(safe);
            }
        }
    }

    if dry_run {
        return Ok(CheckpointRestoreResult {
            ok: true,
            dry_run: true,
            repo_path: root_str,
            checkpoint_id: clean_id,
            safety_checkpoint_id: None,
            message: format!(
                "预览 · 将从快照恢复 {} 个文件 · 移除 {} 个快照后新增文件",
                restored_files.len(),
                removed_files.len()
            ),
            restored_files,
            removed_files,
        });
    }

    // Fail-closed: create automatic safety checkpoint BEFORE touching any file on disk (while holding repo lock)
    let safety_ckpt = create_checkpoint_locked(
        &root,
        Some(&format!("pre-restore:{clean_id}")),
        Some("cage"),
        true,
    )
    .map_err(|e| CageError::Command(format!("创建回滚前安全快照失败，已中止回滚：{e}")))?;
    let safety_id = Some(safety_ckpt.checkpoint.id);

    // Phase 1: Restore `.gitignore` files first so post-restore `check-ignore` reflects checkpoint ignore rules.
    let (gitignore_restores, remaining_restores): (Vec<String>, Vec<String>) = restored_files
        .iter()
        .cloned()
        .partition(|p| {
            Path::new(p)
                .file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(".gitignore"))
        });
    run_git_restore_worktree(&root, &ckpt.commit_sha, &gitignore_restores)?;

    // Phase 2: Remove post-checkpoint additions and prune empty dirs BEFORE restoring remaining files.
    // This prevents case-only rename data loss on macOS case-insensitive APFS (e.g. App.tsx -> app.tsx)
    // and resolves file <-> directory replacements cleanly without partial restore failure.
    let mut actually_removed = Vec::new();
    for rel in &removed_files {
        if gitignore_restores
            .iter()
            .any(|g| g.eq_ignore_ascii_case(rel))
        {
            continue;
        }
        let safe_rel = validate_relative_file_path(&root, rel, true)?;
        let ignored_after_restore = safe_git_cmd(&root)
            .args(["check-ignore", "-q", "--", &safe_rel])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ignored_after_restore {
            continue;
        }
        let full = root.join(&safe_rel);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.file_type().is_symlink() || meta.is_file() {
                match fs::remove_file(&full) {
                    Ok(()) => {
                        prune_empty_parent_dirs(&root, &full);
                        actually_removed.push(safe_rel);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(CageError::Command(format!(
                            "移除快照后新增文件 `{safe_rel}` 失败：{e}"
                        )));
                    }
                }
            }
        }
    }
    removed_files = actually_removed;

    // Phase 3: Restore remaining checkpoint files cleanly without clobbering real `.git/index`.
    run_git_restore_worktree(&root, &ckpt.commit_sha, &remaining_restores)?;

    Ok(CheckpointRestoreResult {
        ok: true,
        dry_run: false,
        repo_path: root_str,
        checkpoint_id: clean_id.clone(),
        safety_checkpoint_id: safety_id.clone(),
        message: format!(
            "已回滚至快照 {clean_id} · 恢复 {} 文件 · 清理 {} 新增文件{}",
            restored_files.len(),
            removed_files.len(),
            safety_id
                .as_deref()
                .map(|s| format!(" · 已保留回滚前快照 {s}"))
                .unwrap_or_default()
        ),
        restored_files,
        removed_files,
    })
}

/// Prune old shadow checkpoints, retaining the newest `keep` entries.
pub fn prune_checkpoints(
    repo_path: &str,
    keep: usize,
    dry_run: bool,
) -> Result<CheckpointPruneResult> {
    let root = resolve_git_root(repo_path)?;
    let root_str = root.display().to_string();
    #[cfg(unix)]
    let _repo_lock = acquire_repo_lock(&root)?;

    let all = list_checkpoints(&root_str)?;
    if all.len() <= keep {
        return Ok(CheckpointPruneResult {
            ok: true,
            dry_run,
            repo_path: root_str,
            kept_count: all.len(),
            removed_ids: Vec::new(),
            message: format!("当前共有 {} 个快照，未超过保留上限 {keep}", all.len()),
        });
    }
    let to_remove = &all[keep..];
    let mut removed_ids: Vec<String> = Vec::new();
    if dry_run {
        removed_ids = to_remove.iter().map(|c| c.id.clone()).collect();
    } else {
        for c in to_remove {
            let out = safe_git_cmd(&root)
                .args(["update-ref", "-d", &c.ref_name])
                .output()?;
            if !out.status.success() {
                return Err(CageError::Command(format!(
                    "删除旧快照引用 `{}` 失败：{}",
                    c.id,
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            removed_ids.push(c.id.clone());
        }
    }
    Ok(CheckpointPruneResult {
        ok: true,
        dry_run,
        repo_path: root_str,
        kept_count: keep,
        message: if dry_run {
            format!("[预览] 将清理 {} 个旧快照，保留最新 {keep} 个", removed_ids.len())
        } else {
            format!("已清理 {} 个旧快照，保留最新 {keep} 个", removed_ids.len())
        },
        removed_ids,
    })
}

/// Fast fail-open auto-checkpoint with per-repo cooldown & selective pruning of ONLY `auto:*`
/// checkpoints (never touches manual, `pre-restore:*`, or `pre-discard:*` checkpoints).
pub fn maybe_auto_checkpoint(
    repo_path: &str,
    trigger_tag: &str,
    agent: &str,
    keep_auto: usize,
    cooldown_secs: u64,
) -> Option<CheckpointCreateResult> {
    let root = resolve_git_root(repo_path).ok()?;
    let root_str = root.display().to_string();
    if count_dirty_files(&root) == 0 {
        return None;
    }
    if cooldown_secs > 0 {
        if let Ok(existing) = list_checkpoints(&root_str) {
            if let Some(last_auto) = existing.iter().find(|c| c.label.starts_with("auto:")) {
                let elapsed = (Utc::now() - last_auto.created_at).num_seconds();
                if elapsed >= 0 && (elapsed as u64) < cooldown_secs {
                    return None;
                }
            }
        }
    }
    let label = format!("auto:{}", trigger_tag.trim());
    let created = create_checkpoint(&root_str, Some(&label), Some(agent), true).ok()?;
    if created.created {
        let cap = keep_auto.clamp(5, 200);
        #[cfg(unix)]
        let _repo_lock = acquire_repo_lock(&root).ok()?;
        if let Ok(all) = list_checkpoints(&root_str) {
            let auto_only: Vec<&CheckpointItem> = all
                .iter()
                .filter(|c| c.label.starts_with("auto:"))
                .collect();
            if auto_only.len() > cap {
                for old in &auto_only[cap..] {
                    let _ = safe_git_cmd(&root)
                        .args(["update-ref", "-d", &old.ref_name])
                        .output();
                }
            }
        }
    }
    Some(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_temp_repo(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cage_ckpt_test_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(Command::new("git").current_dir(&dir).args(["init"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&dir).args(["config", "user.name", "Test"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&dir).args(["config", "user.email", "test@local"]).output().unwrap().status.success());
        fs::write(dir.join(".gitignore"), ".env\n").unwrap();
        fs::write(dir.join(".env"), "LOCAL_SECRET=keep-me\n").unwrap();
        fs::write(dir.join("app.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        assert!(Command::new("git").current_dir(&dir).args(["add", ".gitignore", "app.rs"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&dir).args(["commit", "-m", "init"]).output().unwrap().status.success());
        dir
    }

    #[test]
    fn creates_diffs_restores_and_prunes_shadow_checkpoints_without_touching_git_log_or_ignored_env() {
        let repo = init_temp_repo("roundtrip");
        let repo_s = repo.display().to_string();

        // Dirty v2 edit + new untracked good file
        fs::write(repo.join("app.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
        fs::write(repo.join("helper.rs"), "pub fn ok() -> bool { true }\n").unwrap();

        let c1 = create_checkpoint(&repo_s, Some("before-agent-refactor"), Some("Claude Code"), true).unwrap();
        assert!(c1.created);
        assert!(!c1.deduplicated);

        // Deduplicating unchanged working tree reuses latest snapshot
        let c1_dup = create_checkpoint(&repo_s, Some("dup"), Some("Claude Code"), true).unwrap();
        assert!(!c1_dup.created);
        assert!(c1_dup.deduplicated);
        assert_eq!(c1_dup.checkpoint.id, c1.checkpoint.id);

        // Agent makes a bad v3 edit + writes junk.rs
        fs::write(repo.join("app.rs"), "BROKEN SYNTAX {{{\n").unwrap();
        fs::write(repo.join("junk.rs"), "bad file\n").unwrap();

        let diff = diff_checkpoint(&repo_s, &c1.checkpoint.id).unwrap();
        assert!(diff.changed_files.contains(&"app.rs".to_string()));
        assert!(diff.changed_files.contains(&"junk.rs".to_string()));
        assert!(diff.patch.contains("BROKEN SYNTAX"));

        // Restore whole repo back to c1: app.rs -> v2, junk.rs removed, .env untouched!
        let restored = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(restored.ok);
        assert!(restored.safety_checkpoint_id.is_some());
        assert_eq!(
            fs::read_to_string(repo.join("app.rs")).unwrap(),
            "fn main() { println!(\"v2\"); }\n"
        );
        assert!(!repo.join("junk.rs").exists());
        assert!(repo.join("helper.rs").exists());
        assert_eq!(
            fs::read_to_string(repo.join(".env")).unwrap(),
            "LOCAL_SECRET=keep-me\n",
            ".gitignored .env must never be deleted on restore"
        );

        // Verify git log still has ONLY the original 1 commit (zero pollution!)
        let log_out = Command::new("git")
            .current_dir(&repo)
            .args(["rev-list", "--count", "HEAD"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&log_out.stdout).trim(), "1");

        // Reject path traversal and case-insensitive .GIT bypass
        assert!(restore_checkpoint(&repo_s, &c1.checkpoint.id, &["../etc/passwd".into()], false).is_err());
        assert!(restore_checkpoint(&repo_s, &c1.checkpoint.id, &[".GIT/config".into()], false).is_err());

        // Prune keeping only 1 checkpoint
        let pruned = prune_checkpoints(&repo_s, 1, false).unwrap();
        assert!(pruned.ok);
        assert_eq!(list_checkpoints(&repo_s).unwrap().len(), 1);

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn restore_preserves_git_index_and_handles_leaf_symlinks_safely() {
        let repo = init_temp_repo("index_and_symlink");
        let repo_s = repo.display().to_string();

        // User stages a deliberate edit to app.rs in the REAL .git/index
        fs::write(repo.join("app.rs"), "fn main() { println!(\"staged-v2\"); }\n").unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["add", "app.rs"])
            .output()
            .unwrap()
            .status
            .success());

        // Take checkpoint of staged-v2
        let c1 = create_checkpoint(&repo_s, Some("staged"), Some("user"), false).unwrap();

        // Later user stages staged-v3 in real .git/index, while worktree gets corrupted to v4
        fs::write(repo.join("app.rs"), "fn main() { println!(\"staged-v3\"); }\n").unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["add", "app.rs"])
            .output()
            .unwrap()
            .status
            .success());
        fs::write(repo.join("app.rs"), "CORRUPTED_WORKTREE\n").unwrap();

        // Also simulate an agent creating an untracked leaf symlink pointing outside repo
        let outside = std::env::temp_dir().join(format!("cage_ckpt_outside_{}.txt", std::process::id()));
        fs::write(&outside, "KEEP_OUTSIDE_FILE").unwrap();
        #[cfg(unix)]
        {
            fs::create_dir_all(repo.join("sub")).unwrap();
            std::os::unix::fs::symlink(&outside, repo.join("sub/link.txt")).unwrap();
        }

        // Restore worktree back to c1: MUST NOT clobber real .git/index (staged-v3 remains staged!)
        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(res.ok);
        assert_eq!(
            fs::read_to_string(repo.join("app.rs")).unwrap(),
            "fn main() { println!(\"staged-v2\"); }\n"
        );
        let staged_content = Command::new("git")
            .current_dir(&repo)
            .args(["show", ":app.rs"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&staged_content.stdout),
            "fn main() { println!(\"staged-v3\"); }\n",
            "restore_checkpoint must NEVER mutate the user's real .git/index!"
        );
        #[cfg(unix)]
        {
            assert!(fs::symlink_metadata(repo.join("sub/link.txt")).is_err());
            assert_eq!(fs::read_to_string(&outside).unwrap(), "KEEP_OUTSIDE_FILE");
        }

        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn wave7_selective_restore_preserves_gitignored_env_normalizes_double_slash_and_auto_prunes() {
        let repo = init_temp_repo("w7_selective");
        let repo_s = repo.display().to_string();

        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
        let c1 = create_checkpoint(&repo_s, Some("manual-base"), Some("user"), false).unwrap();

        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 99 }\n").unwrap();

        // 1. Selective restore with `.env` MUST refuse to delete `.gitignore`d `.env`!
        let err = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[".env".into()], false);
        assert!(err.is_err(), "selective restore must refuse deleting gitignored .env");
        assert_eq!(
            fs::read_to_string(repo.join(".env")).unwrap(),
            "LOCAL_SECRET=keep-me\n"
        );

        // 2. Selective restore with non-canonical `src//mod.rs` normalizes to `src/mod.rs` and restores cleanly!
        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &["src//mod.rs".into()], false).unwrap();
        assert_eq!(res.restored_files, vec!["src/mod.rs"]);
        assert!(res.removed_files.is_empty());
        assert_eq!(
            fs::read_to_string(repo.join("src/mod.rs")).unwrap(),
            "pub fn v() -> u32 { 1 }\n"
        );

        // 3. Auto-checkpoint respects cooldown and preserves manual checkpoints when pruning auto:*
        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
        let a1 = maybe_auto_checkpoint(&repo_s, "risky", "Claude Code", 5, 60);
        assert!(a1.is_some());
        // Within 60s cooldown -> skipped!
        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 3 }\n").unwrap();
        let a2 = maybe_auto_checkpoint(&repo_s, "risky", "Claude Code", 5, 60);
        assert!(a2.is_none());

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn adversarial_hardening_preserves_renamed_files_backslashes_env_and_worktree_isolation() {
        let repo = init_temp_repo("adv_hardening");
        let repo_s = repo.display().to_string();

        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("important.rs"), "line1\nline2\nline3\nline4\nline5\n").unwrap();
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["add", "important.rs", "src/main.rs"])
            .output()
            .unwrap()
            .status
            .success());
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["commit", "-q", "-m", "add files"])
            .output()
            .unwrap()
            .status
            .success());

        let c1 = create_checkpoint(&repo_s, Some("base"), Some("user"), false).unwrap();

        // 1. Renamed file must restore original and remove renamed path (no double-deletion!)
        fs::rename(repo.join("important.rs"), repo.join("renamed.rs")).unwrap();
        // 2. Backslash filename on Unix must NOT map to `src/main.rs`
        #[cfg(unix)]
        fs::write(repo.join("src\\main.rs"), "untracked backslash\n").unwrap();
        // 3. Deleting `.gitignore` must NOT archive `.env` into safety checkpoint or delete `.env`
        fs::remove_file(repo.join(".gitignore")).unwrap();
        // 4. `diff.external` must NOT execute during diff/restore
        let marker = repo.join("ext_diff_ran");
        let _ = Command::new("git")
            .current_dir(&repo)
            .args([
                "config",
                "--local",
                "diff.external",
                &format!("sh -c 'echo RAN > \"{}\"; exit 0' --", marker.display()),
            ])
            .output();

        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(res.ok);
        assert!(repo.join("important.rs").is_file(), "original renamed file must be restored");
        assert!(!repo.join("renamed.rs").exists(), "renamed destination must be removed");
        assert!(repo.join("src/main.rs").is_file(), "tracked src/main.rs must survive backslash file");
        assert_eq!(
            fs::read_to_string(repo.join(".env")).unwrap(),
            "LOCAL_SECRET=keep-me\n",
            ".env must survive .gitignore rollback"
        );
        assert!(!marker.exists(), "diff.external must never execute");
        if let Some(ref safety_id) = res.safety_checkpoint_id {
            let show = Command::new("git")
                .current_dir(&repo)
                .args(["show", &format!("refs/cage/checkpoints/{safety_id}:.env")])
                .output()
                .unwrap();
            assert!(
                !show.status.success(),
                "safety checkpoint must not archive untracked .env"
            );
        }

        // 5. Replaced-by-symlink tracked file can still be restored cleanly
        #[cfg(unix)]
        {
            fs::remove_file(repo.join("important.rs")).unwrap();
            std::os::unix::fs::symlink("/tmp/nonexistent-target", repo.join("important.rs"))
                .unwrap();
            let res_sym = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
            assert!(res_sym.ok);
            assert!(!fs::symlink_metadata(repo.join("important.rs"))
                .unwrap()
                .file_type()
                .is_symlink());
        }

        // 6. Linked worktree checkpoints are isolated from main worktree
        let wt = repo.parent().unwrap().join(format!("{}_wt", repo.file_name().unwrap().to_string_lossy()));
        let _ = fs::remove_dir_all(&wt);
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["worktree", "add", "-q", "-b", "feat-ckpt", &wt.display().to_string()])
            .output()
            .unwrap()
            .status
            .success());
        fs::write(wt.join("feat.txt"), "wt-only\n").unwrap();
        let wt_ck = create_checkpoint(&wt.display().to_string(), Some("wt-label"), Some("user"), false).unwrap();
        let main_list = list_checkpoints(&repo_s).unwrap();
        assert!(
            !main_list.iter().any(|c| c.id == wt_ck.checkpoint.id),
            "main worktree must not list sibling worktree checkpoints"
        );

        let _ = Command::new("git")
            .current_dir(&repo)
            .args(["worktree", "remove", "--force", &wt.display().to_string()])
            .output();
        let _ = fs::remove_dir_all(&wt);
        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn phase9_hardening_case_rename_file_dir_swap_gpgsign_and_zero_env_blob_leak() {
        let repo = init_temp_repo("p9_hardening");
        let repo_s = repo.display().to_string();

        // 1. commit.gpgsign=true + malicious gpg.program must NOT break or execute during create_checkpoint
        let gpg_marker = repo.join("gpg_ran");
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["config", "--local", "commit.gpgsign", "true"])
            .output()
            .unwrap()
            .status
            .success());
        assert!(Command::new("git")
            .current_dir(&repo)
            .args([
                "config",
                "--local",
                "gpg.program",
                &format!("sh -c 'echo GPG > \"{}\"; exit 1'", gpg_marker.display()),
            ])
            .output()
            .unwrap()
            .status
            .success());

        // Create untracked App.tsx and file `swap_target`
        fs::write(repo.join("App.tsx"), "export const App = 1;\n").unwrap();
        fs::write(repo.join("swap_target"), "original file\n").unwrap();
        let c1 = create_checkpoint(&repo_s, Some("p9-base"), Some("user"), false).unwrap();
        assert!(!gpg_marker.exists(), "gpg.program must never execute");

        // 2. Case-only rename (App.tsx -> app.tsx) must NOT lose App.tsx on macOS case-insensitive APFS
        fs::rename(repo.join("App.tsx"), repo.join("app.tsx")).unwrap();
        // 3. File replaced by directory with nested file must restore cleanly
        fs::remove_file(repo.join("swap_target")).unwrap();
        fs::create_dir_all(repo.join("swap_target")).unwrap();
        fs::write(repo.join("swap_target/nested.txt"), "nested\n").unwrap();
        // 4. Delete .gitignore and place unique secret in untracked .env: MUST NOT create a git blob in .git/objects!
        fs::remove_file(repo.join(".gitignore")).unwrap();
        let unique_env_marker = "UNIQUE_ENV_BLOB_MUST_NOT_ENTER_GIT_OBJECTS_9A2";
        fs::write(repo.join(".env"), format!("{unique_env_marker}\n")).unwrap();

        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(res.ok);
        assert_eq!(
            fs::read_to_string(repo.join("App.tsx")).unwrap(),
            "export const App = 1;\n",
            "case-only renamed file must survive restore on case-insensitive filesystems"
        );
        assert_eq!(
            fs::read_to_string(repo.join("swap_target")).unwrap(),
            "original file\n",
            "file replaced by directory must restore cleanly"
        );
        assert!(
            fs::read_to_string(repo.join(".env"))
                .unwrap()
                .contains(unique_env_marker),
            ".env must survive on disk"
        );

        // Verify .env content was NEVER hashed into .git/objects/
        let hash_out = Command::new("git")
            .current_dir(&repo)
            .args(["hash-object", ".env"])
            .output()
            .unwrap();
        let env_blob_sha = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();
        let cat_out = Command::new("git")
            .current_dir(&repo)
            .args(["cat-file", "-e", &env_blob_sha])
            .output()
            .unwrap();
        assert!(
            !cat_out.status.success(),
            "untracked .env blob {env_blob_sha} must NEVER be written into .git/objects/"
        );

        // 5. Symlinked lockfile must fail closed
        #[cfg(unix)]
        {
            let lock_path = repo.join(".git/cage-checkpoint.lock");
            let _ = fs::remove_file(&lock_path);
            std::os::unix::fs::symlink("/tmp/nonexistent-lock", &lock_path).unwrap();
            assert!(
                create_checkpoint(&repo_s, Some("blocked"), Some("user"), false).is_err(),
                "symlinked cage-checkpoint.lock must fail closed"
            );
            let _ = fs::remove_file(&lock_path);
        }

        let _ = fs::remove_dir_all(&repo);
    }
}
