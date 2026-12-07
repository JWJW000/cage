use super::{MemoryGitHookResult, MemoryGitHookStatus};
use crate::memory_fix::read_confined_text_capped;
use crate::{CageError, Result};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static HOOK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const MAX_HOOK_FILE_BYTES: usize = 256 * 1024;
pub(super) const HOOK_START_MARKER: &str = "# CAGE-MEMORY-HOOK-START";
const HOOK_END_MARKER: &str = "# CAGE-MEMORY-HOOK-END";
pub(super) const PRE_COMMIT_START_MARKER: &str = "# CAGE-PRE-COMMIT-HOOK-START";
pub(super) const PRE_COMMIT_END_MARKER: &str = "# CAGE-PRE-COMMIT-HOOK-END";

/// Verify a linked-worktree `.git` file's bidirectional backlink:
/// `<gitdir>/gitdir` must be a non-symlink regular file resolving back to `<root_canon>/.git`.
fn verify_gitdir_backlink(root_canon: &Path, gitdir_canon: &Path) -> bool {
    let expected_dot_git = root_canon.join(".git");
    let backlink_file = gitdir_canon.join("gitdir");
    if let Ok(Some(back_txt)) = read_confined_text_capped(&backlink_file, 4096) {
        let raw = back_txt.trim();
        if !raw.is_empty() {
            let p = PathBuf::from(raw);
            let abs = if p.is_absolute() { p } else { gitdir_canon.join(p) };
            if let Ok(resolved) = fs::canonicalize(&abs) {
                if resolved == expected_dot_git {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn resolve_git_dir_pub(root: &Path) -> Option<PathBuf> {
    let root_canon = fs::canonicalize(root).ok()?;
    let dot_git = root_canon.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if meta.is_dir() {
        return Some(dot_git);
    }
    if meta.is_file() {
        let content = read_confined_text_capped(&dot_git, 4096).ok().flatten()?;
        let rel = content.trim().strip_prefix("gitdir:")?.trim();
        let p = PathBuf::from(rel);
        let candidate = if p.is_absolute() { p } else { root_canon.join(p) };
        let cm = fs::symlink_metadata(&candidate).ok()?;
        if !cm.file_type().is_symlink() && cm.is_dir() && candidate.join("HEAD").is_file() {
            let cand_canon = fs::canonicalize(&candidate).ok()?;
            if verify_gitdir_backlink(&root_canon, &cand_canon) {
                return Some(cand_canon);
            }
        }
    }
    None
}

fn ensure_no_symlink_components_under(base_canon: &Path, candidate: &Path) -> Result<()> {
    let rel = candidate.strip_prefix(base_canon).map_err(|_| {
        CageError::SafetyBlocked(format!(
            "安全护栏：钩子路径 {} 超出仓库边界",
            candidate.display()
        ))
    })?;
    let mut cur = base_canon.to_path_buf();
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(CageError::SafetyBlocked(format!(
                        "安全护栏：拒绝在符号链接钩子路径 {} 上读写",
                        candidate.display()
                    )));
                }
            }
        } else {
            return Err(CageError::SafetyBlocked("非法的 Git 钩子路径组件".into()));
        }
    }
    Ok(())
}

/// Resolve and confine the effective Git hooks directory for `root`:
/// - Requires `<root>/.git` directly in `root` (no parent walk into an enclosing repo)
/// - Rejects symlinked `.git`, forged `.git/commondir`, forged `gitdir:` without bidirectional backlink,
///   symlinked `hooks` directories, and external `core.hooksPath`
/// - Allows valid repository-local hooks (`<repo>/.git/hooks`, `<repo>/.husky`, etc.) and verified linked-worktree `<git-common-dir>/hooks`.
fn resolve_confined_git_hooks_dir(root: &Path) -> Result<Option<PathBuf>> {
    let root_canon = fs::canonicalize(root)?;
    let dot_git = root_canon.join(".git");
    let dot_git_meta = match fs::symlink_metadata(&dot_git) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CageError::Io(e)),
    };
    if dot_git_meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "安全护栏：拒绝操作符号链接 .git 目录".into(),
        ));
    }

    let is_dot_git_dir = dot_git_meta.is_dir();
    let linked_gitdir_canon = if !is_dot_git_dir {
        if !dot_git_meta.is_file() {
            return Ok(None);
        }
        let content = read_confined_text_capped(&dot_git, 4096)?.unwrap_or_default();
        let Some(rel) = content.trim().strip_prefix("gitdir:").map(str::trim) else {
            return Err(CageError::SafetyBlocked(
                "安全护栏：.git 文件缺少合法 gitdir 指向，已拒绝操作".into(),
            ));
        };
        let p = PathBuf::from(rel);
        let candidate = if p.is_absolute() { p } else { root_canon.join(p) };
        let cm = fs::symlink_metadata(&candidate).map_err(|_| {
            CageError::SafetyBlocked("安全护栏：.git 指向的 gitdir 不存在，已拒绝操作".into())
        })?;
        if cm.file_type().is_symlink() || !cm.is_dir() {
            return Err(CageError::SafetyBlocked(
                "安全护栏：.git 指向了符号链接或非目录目标，已拒绝操作".into(),
            ));
        }
        let gitdir_canon = fs::canonicalize(&candidate)?;
        if !verify_gitdir_backlink(&root_canon, &gitdir_canon) {
            return Err(CageError::SafetyBlocked(
                "安全护栏：.git 指向外部仓库且缺少双向工作树回链，已拒绝越界修改钩子".into(),
            ));
        }
        Some(gitdir_canon)
    } else {
        None
    };

    let fallback_local_git_hooks = || -> Result<Option<PathBuf>> {
        if is_dot_git_dir {
            let hooks = dot_git.join("hooks");
            ensure_no_symlink_components_under(&root_canon, &hooks)?;
            return Ok(Some(hooks));
        }
        Ok(None)
    };
    let common_out = crate::system::safe_git_cmd(&root_canon)
        .args(["rev-parse", "--git-common-dir"])
        .output();
    let Ok(common_out) = common_out else {
        return fallback_local_git_hooks();
    };
    if !common_out.status.success() {
        return fallback_local_git_hooks();
    }
    let raw_common = String::from_utf8_lossy(&common_out.stdout).trim().to_string();
    if raw_common.is_empty() {
        return Ok(None);
    }
    let common_pb = PathBuf::from(&raw_common);
    let common_abs = if common_pb.is_absolute() {
        common_pb
    } else {
        root_canon.join(common_pb)
    };
    let common_canon = fs::canonicalize(&common_abs)?;

    if is_dot_git_dir && common_canon != dot_git {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：.git 目录的 git-common-dir ({}) 与当前仓库不匹配（疑似伪造 commondir），已拒绝操作",
            common_canon.display()
        )));
    }
    if let Some(ref gitdir_canon) = linked_gitdir_canon {
        let valid_submodule = common_canon == *gitdir_canon;
        let valid_worktree = gitdir_canon.parent() == Some(common_canon.join("worktrees").as_path())
            && common_canon.join("HEAD").is_file()
            && ensure_no_symlink_components_under(&common_canon, gitdir_canon).is_ok();
        if !valid_submodule && !valid_worktree {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：工作树 .git 指向的 git-common-dir ({}) 与合法工作树布局不匹配（疑似伪造 commondir），已拒绝操作",
                common_canon.display()
            )));
        }
    }

    // Do not override `core.hooksPath` here: `rev-parse --git-path hooks` must observe the
    // repository's real configured hooksPath so external paths are detected and rejected.
    let hooks_out = std::process::Command::new("git")
        .current_dir(&root_canon)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .args([
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--git-path",
            "hooks",
        ])
        .output()?;
    if !hooks_out.status.success() {
        return Ok(None);
    }
    let raw_hooks = String::from_utf8_lossy(&hooks_out.stdout).trim().to_string();
    if raw_hooks.is_empty() {
        return Ok(None);
    }
    let hooks_pb = PathBuf::from(&raw_hooks);
    let hooks_abs = if hooks_pb.is_absolute() {
        hooks_pb
    } else {
        root_canon.join(hooks_pb)
    };

    if let Ok(meta) = fs::symlink_metadata(&hooks_abs) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：Git hooks 目录 {} 是符号链接，已拒绝操作",
                hooks_abs.display()
            )));
        }
    }
    let hooks_resolved = crate::system::canonicalize_deepest_existing(&hooks_abs)
        .unwrap_or_else(|| hooks_abs.clone());
    if hooks_resolved.starts_with(&root_canon) {
        ensure_no_symlink_components_under(&root_canon, &hooks_resolved)?;
        return Ok(Some(hooks_resolved));
    }
    if hooks_resolved.starts_with(&common_canon) {
        ensure_no_symlink_components_under(&common_canon, &hooks_resolved)?;
        return Ok(Some(hooks_resolved));
    }
    Err(CageError::SafetyBlocked(format!(
        "安全护栏：Git hooks 目录 {} 超出仓库及 git-common-dir 边界（拒绝修改外部 core.hooksPath）",
        hooks_resolved.display()
    )))
}

fn resolve_git_hooks_dir(root: &Path) -> Option<PathBuf> {
    resolve_confined_git_hooks_dir(root).ok().flatten()
}

fn read_hook_file_nofollow(hook_path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(hook_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：拒绝读写符号链接 Git 钩子 {}",
                    hook_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "安全护栏：拒绝读写非普通文件 Git 钩子 {}",
                    hook_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CageError::Io(e)),
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(hook_path)?;
    if !file.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：拒绝读写非普通文件 Git 钩子 {}",
            hook_path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take((MAX_HOOK_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_HOOK_FILE_BYTES {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：Git 钩子体积超出上限 ({} KiB)：{}",
            MAX_HOOK_FILE_BYTES / 1024,
            hook_path.display()
        )));
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        CageError::SafetyBlocked(format!(
            "安全护栏：现有 Git 钩子包含非 UTF-8 内容，拒绝修改以防损坏：{}",
            hook_path.display()
        ))
    })
}

/// Ensure an existing hook file uses a POSIX shell shebang (or has no shebang) before splicing
/// shell snippets into it, so Python `pre-commit`, Node, or Ruby hooks are never corrupted.
fn ensure_posix_shell_hook(existing: &str, hook_path: &Path) -> Result<()> {
    let cleaned_bom = existing.trim_start_matches('\u{FEFF}');
    let Some(first_line) = cleaned_bom.lines().next() else {
        return Ok(());
    };
    let Some(shebang_body) = first_line.strip_prefix("#!") else {
        return Ok(());
    };
    let mut parts = shebang_body.split_whitespace();
    let Some(interp) = parts.next() else {
        return Ok(());
    };
    let interp_base = Path::new(interp)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(interp);
    let effective_shell = if interp_base == "env" {
        let mut next_tok = parts.next();
        while let Some(tok) = next_tok {
            if tok.starts_with('-') {
                next_tok = parts.next();
            } else {
                break;
            }
        }
        next_tok
            .and_then(|t| Path::new(t).file_name().and_then(|s| s.to_str()))
            .unwrap_or("")
    } else {
        interp_base
    };
    if matches!(
        effective_shell,
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "mksh"
    ) {
        return Ok(());
    }
    Err(CageError::SafetyBlocked(format!(
        "安全护栏：现有 Git 钩子 {} 使用非 POSIX Shell 解释器（{}），已拒绝注入以避免破坏原钩子",
        hook_path.display(),
        first_line.trim()
    )))
}

/// Atomically write an executable Git hook with `0o755` applied to the temp file BEFORE rename
/// (no post-rename non-executable window and no symlink-following `chmod`).
fn atomic_write_executable_hook(path: &Path, content: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "安全护栏：拒绝覆写符号链接或非普通文件 Git 钩子 {}",
                path.display()
            )));
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let orig_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hook");
    let pid = std::process::id();
    let seq = HOOK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{orig_name}.{pid}.{seq}.cage.tmp"));
    let write_res: std::io::Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o755);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(err));
    }
    Ok(())
}

fn has_closed_marker_block(raw: &str, start_marker: &str, end_marker: &str) -> bool {
    let mut saw_start = false;
    for line in raw.lines() {
        let t = line.trim();
        if !saw_start {
            if t == start_marker {
                saw_start = true;
            }
        } else if t == end_marker {
            return true;
        }
    }
    false
}

pub(super) fn strip_marker_block(raw: &str, start_marker: &str, end_marker: &str) -> String {
    if !has_closed_marker_block(raw, start_marker, end_marker) {
        return raw.to_string();
    }
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in raw.lines() {
        let t = line.trim();
        if !inside && t == start_marker {
            inside = true;
            continue;
        }
        if inside && t == end_marker {
            inside = false;
            continue;
        }
        if !inside {
            out.push(line);
        }
    }
    out.join("\n")
}

fn has_unclosed_marker(raw: &str, start_marker: &str, end_marker: &str) -> bool {
    let mut inside = false;
    for line in raw.lines() {
        let t = line.trim();
        if !inside && t == start_marker {
            inside = true;
        } else if inside && t == end_marker {
            inside = false;
        }
    }
    inside
}

fn prepend_block_after_shebang(cleaned: &str, block: &str) -> String {
    let cleaned = cleaned.trim_start_matches('\u{FEFF}');
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return format!("#!/bin/sh\n\n{block}\n");
    }
    let mut lines = cleaned.lines();
    if let Some(first) = lines.next() {
        if first.starts_with("#!") {
            let rest: Vec<&str> = lines.collect();
            let rest_str = rest.join("\n").trim().to_string();
            return if rest_str.is_empty() {
                format!("{first}\n\n{block}\n")
            } else {
                format!("{first}\n\n{block}\n\n{rest_str}\n")
            };
        }
    }
    format!("#!/bin/sh\n\n{block}\n\n{}\n", cleaned.trim_end())
}

fn strip_cage_hook_block(raw: &str) -> String {
    strip_marker_block(raw, HOOK_START_MARKER, HOOK_END_MARKER)
}

fn shell_quote_single(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn get_memory_git_hook_status(project_path: &str) -> Result<MemoryGitHookStatus> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());
    let graph_report_tracked = root.join("GRAPH_REPORT.md").is_file();

    let Some(hooks_dir) = resolve_git_hooks_dir(&root) else {
        return Ok(MemoryGitHookStatus {
            project_path: project_path.into(),
            is_git_repo: false,
            hook_path: String::new(),
            installed: false,
            has_other_hooks: false,
            cli_bin,
            graph_report_tracked,
        });
    };

    let hook_path = hooks_dir.join("post-commit");
    let content = read_hook_file_nofollow(&hook_path)
        .ok()
        .flatten()
        .unwrap_or_default();
    let installed = has_closed_marker_block(&content, HOOK_START_MARKER, HOOK_END_MARKER);
    let stripped = strip_cage_hook_block(&content);
    let has_other_hooks = stripped.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });

    Ok(MemoryGitHookStatus {
        project_path: project_path.into(),
        is_git_repo: true,
        hook_path: hook_path.display().to_string(),
        installed,
        has_other_hooks,
        cli_bin,
        graph_report_tracked,
    })
}

pub fn install_memory_git_hook(
    project_path: &str,
    dry_run: bool,
) -> Result<MemoryGitHookResult> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let hooks_dir = resolve_confined_git_hooks_dir(&root)?.ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库，无法安装 post-commit 钩子".into())
    })?;
    let hook_path = hooks_dir.join("post-commit");
    let existing = read_hook_file_nofollow(&hook_path)?.unwrap_or_default();
    ensure_posix_shell_hook(&existing, &hook_path)?;
    if has_unclosed_marker(&existing, HOOK_START_MARKER, HOOK_END_MARKER) {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：现有 post-commit 钩子包含未闭合的 Cage 标记，拒绝修改以防误删用户脚本：{}",
            hook_path.display()
        )));
    }
    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());

    if dry_run {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: true,
            dry_run: true,
            hook_path: hook_path.display().to_string(),
            message: format!(
                "演练预览：将在 {} 写入非破坏性 post-commit 记忆刷新钩子",
                hook_path.display()
            ),
        });
    }

    crate::system::ensure_non_symlink_parent_dirs(&hook_path)?;
    let cleaned = strip_cage_hook_block(&existing);

    let q_bin = shell_quote_single(&cli_bin);
    let block = format!(
        "{HOOK_START_MARKER}\n_CAGE_REPO_ROOT=\"$(git rev-parse --show-toplevel 2>/dev/null || pwd)\"\nif [ -x {q_bin} ]; then\n  {q_bin} memory \"$_CAGE_REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &\nelif command -v cage >/dev/null 2>&1; then\n  cage memory \"$_CAGE_REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &\nfi\nunset _CAGE_REPO_ROOT\n{HOOK_END_MARKER}"
    );
    let next = prepend_block_after_shebang(&cleaned, &block);
    atomic_write_executable_hook(&hook_path, &next)?;

    Ok(MemoryGitHookResult {
        ok: true,
        installed: true,
        dry_run: false,
        hook_path: hook_path.display().to_string(),
        message: "已安装 Git post-commit 自动刷新钩子".into(),
    })
}

pub fn uninstall_memory_git_hook(project_path: &str) -> Result<MemoryGitHookResult> {
    let root = PathBuf::from(project_path);
    let hooks_dir = resolve_confined_git_hooks_dir(&root)?.ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库".into())
    })?;
    let hook_path = hooks_dir.join("post-commit");
    let Some(existing) = read_hook_file_nofollow(&hook_path)? else {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "未检测到已安装的 post-commit 钩子".into(),
        });
    };

    if has_unclosed_marker(&existing, HOOK_START_MARKER, HOOK_END_MARKER) {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：现有 post-commit 钩子包含未闭合的 Cage 标记，拒绝卸载以防误删用户脚本：{}",
            hook_path.display()
        )));
    }
    if !has_closed_marker_block(&existing, HOOK_START_MARKER, HOOK_END_MARKER) {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run: false,
            hook_path: hook_path.display().to_string(),
            message: "当前 post-commit 钩子不包含完整 Cage 托管区块，未做改动".into(),
        });
    }

    let cleaned = strip_cage_hook_block(&existing);
    let has_remaining_code = cleaned.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    if !has_remaining_code {
        fs::remove_file(&hook_path)?;
    } else {
        atomic_write_executable_hook(&hook_path, &format!("{}\n", cleaned.trim_end()))?;
    }

    Ok(MemoryGitHookResult {
        ok: true,
        installed: false,
        dry_run: false,
        hook_path: hook_path.display().to_string(),
        message: "已移除 Cage post-commit 钩子（保留了仓库原有自定义钩子）".into(),
    })
}

/// Inspect status of Cage's non-destructive `pre-commit` secret/trust guardrail gate hook.
pub fn get_pre_commit_git_hook_status(project_path: &str) -> Result<MemoryGitHookStatus> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());
    let Some(hooks_dir) = resolve_git_hooks_dir(&root) else {
        return Ok(MemoryGitHookStatus {
            project_path: project_path.into(),
            is_git_repo: false,
            hook_path: String::new(),
            installed: false,
            has_other_hooks: false,
            cli_bin,
            graph_report_tracked: false,
        });
    };
    let hook_path = hooks_dir.join("pre-commit");
    let content = read_hook_file_nofollow(&hook_path)
        .ok()
        .flatten()
        .unwrap_or_default();
    let installed =
        has_closed_marker_block(&content, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);
    let stripped = strip_marker_block(&content, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);
    let has_other_hooks = stripped.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    Ok(MemoryGitHookStatus {
        project_path: project_path.into(),
        is_git_repo: true,
        hook_path: hook_path.display().to_string(),
        installed,
        has_other_hooks,
        cli_bin,
        graph_report_tracked: false,
    })
}

/// Install a non-destructive `pre-commit` guardrail gate (staged secrets + PEM + forbidden files + repo-trust).
/// Preserves existing user hooks and respects `CAGE_SKIP_HOOK=1`.
pub fn install_pre_commit_git_hook(
    project_path: &str,
    fail_on_broken_memory: bool,
    dry_run: bool,
) -> Result<MemoryGitHookResult> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let hooks_dir = resolve_confined_git_hooks_dir(&root)?.ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库，无法安装 pre-commit 门禁".into())
    })?;
    let hook_path = hooks_dir.join("pre-commit");
    let existing = read_hook_file_nofollow(&hook_path)?.unwrap_or_default();
    ensure_posix_shell_hook(&existing, &hook_path)?;
    if has_unclosed_marker(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER) {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：现有 pre-commit 钩子包含未闭合的 Cage 标记，拒绝修改以防误删用户脚本：{}",
            hook_path.display()
        )));
    }
    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());

    if dry_run {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: true,
            dry_run: true,
            hook_path: hook_path.display().to_string(),
            message: format!(
                "演练预览：将在 {} 写入非破坏性 pre-commit 密钥与门禁钩子",
                hook_path.display()
            ),
        });
    }

    crate::system::ensure_non_symlink_parent_dirs(&hook_path)?;
    let cleaned = strip_marker_block(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);

    let q_bin = shell_quote_single(&cli_bin);
    let mem_flag = if fail_on_broken_memory {
        " --fail-on-broken-memory"
    } else {
        ""
    };
    let block = format!(
        "{PRE_COMMIT_START_MARKER}\nif [ \"${{CAGE_SKIP_HOOK:-0}}\" != \"1\" ]; then\n  _CAGE_REPO_ROOT=\"$(git rev-parse --show-toplevel 2>/dev/null || pwd)\"\n  if [ -x {q_bin} ]; then\n    {q_bin} gate pre-commit --path \"$_CAGE_REPO_ROOT\"{mem_flag} || exit $?\n  elif command -v cage >/dev/null 2>&1; then\n    cage gate pre-commit --path \"$_CAGE_REPO_ROOT\"{mem_flag} || exit $?\n  fi\n  unset _CAGE_REPO_ROOT\nfi\n{PRE_COMMIT_END_MARKER}"
    );
    let next = prepend_block_after_shebang(&cleaned, &block);
    atomic_write_executable_hook(&hook_path, &next)?;

    Ok(MemoryGitHookResult {
        ok: true,
        installed: true,
        dry_run: false,
        hook_path: hook_path.display().to_string(),
        message: "已安装 Git pre-commit 密钥与安全门禁钩子".into(),
    })
}

pub fn uninstall_pre_commit_git_hook(project_path: &str) -> Result<MemoryGitHookResult> {
    uninstall_pre_commit_git_hook_with_dry_run(project_path, false)
}

pub fn uninstall_pre_commit_git_hook_with_dry_run(
    project_path: &str,
    dry_run: bool,
) -> Result<MemoryGitHookResult> {
    let root = PathBuf::from(project_path);
    let hooks_dir = resolve_confined_git_hooks_dir(&root)?.ok_or_else(|| {
        CageError::SafetyBlocked("当前项目不是 Git 仓库".into())
    })?;
    let hook_path = hooks_dir.join("pre-commit");
    let Some(existing) = read_hook_file_nofollow(&hook_path)? else {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run,
            hook_path: hook_path.display().to_string(),
            message: "未检测到已安装的 pre-commit 门禁钩子".into(),
        });
    };
    if has_unclosed_marker(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER) {
        return Err(CageError::SafetyBlocked(format!(
            "安全护栏：现有 pre-commit 钩子包含未闭合的 Cage 标记，拒绝卸载以防误删用户脚本：{}",
            hook_path.display()
        )));
    }
    if !has_closed_marker_block(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER) {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: false,
            dry_run,
            hook_path: hook_path.display().to_string(),
            message: "当前 pre-commit 钩子不包含完整 Cage 托管区块，未做改动".into(),
        });
    }
    let cleaned = strip_marker_block(&existing, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER);
    let has_remaining_code = cleaned.lines().any(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    if dry_run {
        return Ok(MemoryGitHookResult {
            ok: true,
            installed: true,
            dry_run: true,
            hook_path: hook_path.display().to_string(),
            message: if has_remaining_code {
                "演练预览：将仅移除 Cage 托管区块并保留原有 pre-commit 钩子".into()
            } else {
                "演练预览：将移除 Cage pre-commit 门禁钩子文件".into()
            },
        });
    }
    if !has_remaining_code {
        fs::remove_file(&hook_path)?;
    } else {
        atomic_write_executable_hook(&hook_path, &format!("{}\n", cleaned.trim_end()))?;
    }
    Ok(MemoryGitHookResult {
        ok: true,
        installed: false,
        dry_run: false,
        hook_path: hook_path.display().to_string(),
        message: "已移除 Cage pre-commit 门禁钩子".into(),
    })
}
