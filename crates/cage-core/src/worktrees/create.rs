use super::*;
use super::diff::{ensure_valid_git_worktree, validate_git_ref};
use super::ops::{path_enters_git_metadata, validate_worktree_relative_path};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WorktreeCreateOptions {
    pub repo_path: String,
    pub branch: String,
    pub base_ref: Option<String>,
    pub copy_env: bool,
    pub allocate_port: bool,
    pub link_deps: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeCreateResult {
    pub ok: bool,
    pub repo_path: String,
    pub worktree_path: String,
    pub branch: String,
    pub copied_env_files: Vec<String>,
    pub linked_deps: Vec<String>,
    pub allocated_port: Option<u16>,
    pub repo_trust: crate::skills_guard::RepoTrustReport,
    #[serde(default)]
    pub launched_terminal: Option<String>,
    pub message: String,
}

static BRANCH_SLUG_RE: OnceLock<Regex> = OnceLock::new();

pub(super) fn validate_branch_slug(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return Err(CageError::SafetyBlocked(
            "分支名称不能为空且长度不能超过 120 字符".into(),
        ));
    }
    let re = BRANCH_SLUG_RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$").expect("valid branch slug regex")
    });
    if !re.is_match(trimmed)
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
        || trimmed.ends_with(".lock")
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
    {
        return Err(CageError::SafetyBlocked(format!(
            "非法的分支名称：`{trimmed}`"
        )));
    }
    Ok(trimmed.to_string())
}

fn ensure_git_info_exclude(common_dir: &Path, entries: &[&str]) -> Result<()> {
    let info_dir = common_dir.join("info");
    if let Ok(m) = fs::symlink_metadata(&info_dir) {
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝写入符号链接形态的 Git info 目录：{}",
                info_dir.display()
            )));
        }
    } else {
        fs::create_dir(&info_dir)?;
    }
    let _lock = crate::system::AdvisoryFileLock::acquire_exclusive(&info_dir.join(".exclude.lock"))?;
    let exclude_path = info_dir.join("exclude");
    let mut existing = match fs::symlink_metadata(&exclude_path) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝写入符号链接形态的 Git exclude 文件：{}",
                    exclude_path.display()
                )));
            }
            crate::system::read_file_capped_nofollow(&exclude_path, 256 * 1024).ok_or_else(|| {
                CageError::SafetyBlocked(format!(
                    "Git exclude 文件过大或不可读：{}",
                    exclude_path.display()
                ))
            })?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(CageError::Io(e)),
    };
    let existing_lines: HashSet<String> = existing
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let mut changed = false;
    for entry in entries {
        if !existing_lines.contains(*entry) {
            if !existing.is_empty() && !existing.ends_with('\n') {
                existing.push('\n');
            }
            existing.push_str(entry);
            existing.push('\n');
            changed = true;
        }
    }
    if changed {
        use std::io::Write;
        static EXCLUDE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = EXCLUDE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_path = info_dir.join(format!(".exclude.cage.{}.{seq}.tmp", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
        }
        let write_res = (|| -> std::io::Result<()> {
            let mut f = opts.open(&tmp_path)?;
            f.write_all(existing.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(CageError::Io(e));
        }
        if let Ok(m) = fs::symlink_metadata(&exclude_path) {
            if m.file_type().is_symlink() || !m.is_file() {
                let _ = fs::remove_file(&tmp_path);
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝写入符号链接形态的 Git exclude 文件：{}",
                    exclude_path.display()
                )));
            }
        }
        if let Err(e) = fs::rename(&tmp_path, &exclude_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CageError::Io(e));
        }
    }
    Ok(())
}

fn collect_worktreeinclude_candidates(main_repo: &Path) -> Vec<String> {
    let mut out = vec![
        ".env".to_string(),
        ".env.local".to_string(),
        ".envrc".to_string(),
    ];
    let inc_path = main_repo.join(".worktreeinclude");
    let Some(raw) = crate::system::read_file_capped_nofollow(&inc_path, 64 * 1024) else {
        return out;
    };
    for line in raw.lines() {
        let pat = line.trim().trim_start_matches("./");
        if pat.is_empty()
            || pat.starts_with('#')
            || pat.starts_with('/')
            || pat.starts_with('-')
            || pat.contains("..")
            || pat.chars().any(|c| c.is_control())
        {
            continue;
        }
        if !pat.contains('*') {
            if !out.contains(&pat.to_string()) {
                out.push(pat.to_string());
            }
            continue;
        }
        let pat_path = Path::new(pat);
        let (dir_rel, file_pat) = match (pat_path.parent(), pat_path.file_name()) {
            (Some(p), Some(f)) => (p, f.to_string_lossy().to_string()),
            _ => continue,
        };
        let search_dir = if dir_rel.as_os_str().is_empty() {
            main_repo.to_path_buf()
        } else {
            main_repo.join(dir_rel)
        };
        let Ok(rd) = fs::read_dir(&search_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            let matches = crate::glob::glob_match_flat(
                &file_pat,
                &fname,
                crate::glob::GlobOptions::EXACT_STAR_ONLY,
            );
            if matches {
                let rel = if dir_rel.as_os_str().is_empty() {
                    fname
                } else {
                    format!("{}/{}", dir_rel.display(), fname)
                };
                if !out.contains(&rel) {
                    out.push(rel);
                }
            }
        }
    }
    out
}

fn read_env_cage_port(dir: &Path) -> Option<u16> {
    let p = dir.join(".env.cage.local");
    let raw = crate::system::read_file_capped_nofollow(&p, 4096)?;
    for line in raw.lines() {
        if let Some(rest) = line.trim().strip_prefix("PORT=") {
            if let Ok(port) = rest.trim().parse::<u16>() {
                return Some(port);
            }
        }
    }
    None
}

fn collect_reserved_worktree_ports(
    main_repo_canon: &Path,
    porcelain: &[ParsedPorcelainWorktree],
) -> HashSet<u16> {
    let mut used: HashSet<u16> = scan_ports(false)
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.port)
        .collect();
    if let Some(p) = read_env_cage_port(main_repo_canon) {
        used.insert(p);
    }
    for wt in porcelain {
        if let Some(p) = read_env_cage_port(&wt.path) {
            used.insert(p);
        }
    }
    let wt_root = main_repo_canon.join(".worktrees");
    if let Ok(rd) = fs::read_dir(&wt_root) {
        for ent in rd.flatten().take(256) {
            if let Some(p) = read_env_cage_port(&ent.path()) {
                used.insert(p);
            }
        }
    }
    used
}

fn allocate_free_ephemeral_port_for_repo(
    main_repo_canon: &Path,
    porcelain: &[ParsedPorcelainWorktree],
) -> Option<u16> {
    let used = collect_reserved_worktree_ports(main_repo_canon, porcelain);
    for port in (3001..=3999).chain(8001..=8999) {
        if used.contains(&port) {
            continue;
        }
        let Ok(v4) = TcpListener::bind(("127.0.0.1", port)) else {
            continue;
        };
        let v6_busy = matches!(
            TcpListener::bind(("::1", port)),
            Err(ref e) if e.kind() == std::io::ErrorKind::AddrInUse
        );
        drop(v4);
        if v6_busy {
            continue;
        }
        return Some(port);
    }
    None
}

struct PortAllocLockGuard {
    _inproc: std::sync::MutexGuard<'static, ()>,
    #[cfg(unix)]
    _file: Option<fs::File>,
}

fn acquire_port_alloc_lock(common_dir: &Path) -> PortAllocLockGuard {
    static INPROC_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    let inproc = INPROC_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let lock_path = common_dir.join("cage-port.lock");
        let is_safe = fs::symlink_metadata(&lock_path)
            .map(|m| !m.file_type().is_symlink() && m.is_file())
            .unwrap_or(true);
        if is_safe {
            fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)
                .ok()
                .inspect(|lf| {
                    let _ = unsafe { libc::flock(lf.as_raw_fd(), libc::LOCK_EX) };
                })
        } else {
            None
        }
    };
    #[cfg(not(unix))]
    let _ = common_dir;
    PortAllocLockGuard {
        _inproc: inproc,
        #[cfg(unix)]
        _file: file,
    }
}

const MAX_COPY_ENV_BYTES: u64 = 4 * 1024 * 1024;
const LINKABLE_DEPS: [&str; 3] = ["node_modules", ".venv", "target"];

struct WorktreePreflight {
    branch: String,
    base_ref: Option<String>,
    common_dir: PathBuf,
    porcelain: Vec<ParsedPorcelainWorktree>,
    main_repo_canon: PathBuf,
    wt_root: PathBuf,
    wt_path: PathBuf,
    branch_exists: bool,
}

fn preflight_worktree_create(opts: &WorktreeCreateOptions) -> Result<WorktreePreflight> {
    let repo_canon = ensure_valid_git_worktree(&opts.repo_path)?;
    let branch = validate_branch_slug(&opts.branch)?;
    let base_ref = match opts.base_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => Some(validate_git_ref(r)?),
        None => None,
    };

    let common_dir = git_common_dir(&repo_canon)
        .ok_or_else(|| CageError::NotFound("无法解析 Git common dir".into()))?;
    let porcelain = list_porcelain_worktrees(&repo_canon);
    let main_repo = porcelain
        .first()
        .map(|w| w.path.clone())
        .unwrap_or_else(|| repo_canon.clone());
    let main_repo_canon = fs::canonicalize(&main_repo).unwrap_or(main_repo);

    let slug = branch.replace('/', "-");
    if slug.is_empty() || slug.contains("..") {
        return Err(CageError::SafetyBlocked("非法的 worktree 目录名".into()));
    }

    let wt_root = main_repo_canon.join(".worktrees");
    if let Ok(meta) = fs::symlink_metadata(&wt_root) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CageError::SafetyBlocked(format!(
                "`.worktrees` 必须是普通目录（禁止符号链接）：{}",
                wt_root.display()
            )));
        }
    }
    let wt_path = wt_root.join(&slug);
    if let Ok(meta) = fs::symlink_metadata(&wt_path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CageError::SafetyBlocked(format!(
                "目标工作区路径已存在且非空目录：{}",
                wt_path.display()
            )));
        }
        let non_empty = fs::read_dir(&wt_path)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(true);
        if non_empty {
            return Err(CageError::SafetyBlocked(format!(
                "目标工作区目录非空，拒绝覆盖：{}",
                wt_path.display()
            )));
        }
    }

    let branch_exists = git_safe_cmd(&main_repo_canon)
        .args([
            "show-ref",
            "--verify",
            "--quiet",
            &format!("refs/heads/{branch}"),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    Ok(WorktreePreflight {
        branch,
        base_ref,
        common_dir,
        porcelain,
        main_repo_canon,
        wt_root,
        wt_path,
        branch_exists,
    })
}

fn collect_copy_env_sources(main_repo_canon: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for rel in collect_worktreeinclude_candidates(main_repo_canon) {
        let Ok(clean_rel) = validate_worktree_relative_path(main_repo_canon, &rel) else {
            continue;
        };
        let src = main_repo_canon.join(&clean_rel);
        let Ok(src_meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if src_meta.file_type().is_symlink()
            || !src_meta.is_file()
            || src_meta.len() > MAX_COPY_ENV_BYTES
        {
            continue;
        }
        let Ok(src_canon) = fs::canonicalize(&src) else {
            continue;
        };
        if src_canon.starts_with(main_repo_canon) {
            out.push((clean_rel, src_canon));
        }
    }
    out
}

fn collect_linkable_dep_sources(main_repo_canon: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut out = Vec::new();
    for dep in LINKABLE_DEPS {
        let src = main_repo_canon.join(dep);
        let Ok(src_meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
            continue;
        }
        let Ok(src_canon) = fs::canonicalize(&src) else {
            continue;
        };
        if src_canon.starts_with(main_repo_canon)
            && !path_enters_git_metadata(main_repo_canon, &src_canon)
        {
            out.push((dep, src_canon));
        }
    }
    out
}

pub fn create_agent_worktree(opts: &WorktreeCreateOptions) -> Result<WorktreeCreateResult> {
    let pre = preflight_worktree_create(opts)?;

    fs::create_dir_all(&pre.wt_root)?;

    let wt_path_str = pre.wt_path.display().to_string();
    let add_out = if pre.branch_exists {
        git_safe_worktree_cmd(&pre.main_repo_canon)?
            .args(["worktree", "add", "--", &wt_path_str, &pre.branch])
            .output()?
    } else if let Some(ref b_ref) = pre.base_ref {
        git_safe_worktree_cmd(&pre.main_repo_canon)?
            .args([
                "worktree",
                "add",
                "-b",
                &pre.branch,
                "--",
                &wt_path_str,
                b_ref,
            ])
            .output()?
    } else {
        git_safe_worktree_cmd(&pre.main_repo_canon)?
            .args(["worktree", "add", "-b", &pre.branch, "--", &wt_path_str])
            .output()?
    };

    if !add_out.status.success() {
        return Err(CageError::Command(format!(
            "创建隔离工作区失败：{}",
            String::from_utf8_lossy(&add_out.stderr).trim()
        )));
    }

    let post_create = || -> Result<WorktreeCreateResult> {
        let wt_canon = fs::canonicalize(&pre.wt_path)?;
        if !wt_canon.starts_with(&pre.main_repo_canon) {
            return Err(CageError::SafetyBlocked(format!(
                "隔离工作区路径越界：{}",
                wt_canon.display()
            )));
        }
        ensure_git_info_exclude(&pre.common_dir, &[".worktrees/", ".env.cage.local"])?;

        let mut copied_env_files: Vec<String> = Vec::new();
        if opts.copy_env {
            for (clean_rel, src_canon) in collect_copy_env_sources(&pre.main_repo_canon) {
                let Ok(dst_clean_rel) = validate_worktree_relative_path(&wt_canon, &clean_rel)
                else {
                    continue;
                };
                let dst = wt_canon.join(&dst_clean_rel);
                if dst.exists() || fs::symlink_metadata(&dst).is_ok() {
                    continue;
                }
                if crate::system::ensure_non_symlink_parent_dirs(&dst).is_err() {
                    continue;
                }
                let Some(src_file) = crate::system::open_regular_nofollow(&src_canon) else {
                    continue;
                };
                let Ok(src_meta) = src_file.metadata() else {
                    continue;
                };
                if src_meta.len() > MAX_COPY_ENV_BYTES {
                    continue;
                }
                let mut dst_opts = fs::OpenOptions::new();
                dst_opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                    let fname = Path::new(&dst_clean_rel)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let src_mode = src_meta.permissions().mode();
                    let mode = if fname.starts_with(".env") || (src_mode & 0o077) == 0 {
                        0o600
                    } else {
                        (src_mode & 0o644) | 0o600
                    };
                    dst_opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
                }
                let mut dst_file = match dst_opts.open(&dst) {
                    Ok(f) => f,
                    Err(_) => continue,
                };
                use std::io::Read;
                let mut limited_src = src_file.take(MAX_COPY_ENV_BYTES);
                if std::io::copy(&mut limited_src, &mut dst_file).is_err() {
                    let _ = fs::remove_file(&dst);
                    continue;
                }
                copied_env_files.push(dst_clean_rel);
            }
        }

        let mut allocated_port = None;
        if opts.allocate_port {
            let _port_lock = acquire_port_alloc_lock(&pre.common_dir);
            let env_cage = wt_canon.join(".env.cage.local");
            if !env_cage.exists() && fs::symlink_metadata(&env_cage).is_err() {
                if let Some(port) =
                    allocate_free_ephemeral_port_for_repo(&pre.main_repo_canon, &pre.porcelain)
                {
                    use std::io::Write;
                    #[cfg(unix)]
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut fopts = fs::OpenOptions::new();
                    fopts.create_new(true).write(true);
                    #[cfg(unix)]
                    fopts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                    let mut f = fopts.open(&env_cage)?;
                    writeln!(f, "PORT={port}")?;
                    allocated_port = Some(port);
                }
            }
        }

        let mut linked_deps: Vec<String> = Vec::new();
        if opts.link_deps {
            for (dep, src_canon) in collect_linkable_dep_sources(&pre.main_repo_canon) {
                let dst = wt_canon.join(dep);
                if !dst.exists() && fs::symlink_metadata(&dst).is_err() {
                    #[cfg(unix)]
                    {
                        if std::os::unix::fs::symlink(&src_canon, &dst).is_ok() {
                            linked_deps.push(dep.to_string());
                        }
                    }
                }
            }
            if !linked_deps.is_empty() {
                let dep_refs: Vec<&str> = linked_deps.iter().map(String::as_str).collect();
                let _ = ensure_git_info_exclude(&pre.common_dir, &dep_refs);
            }
        }

        let wt_canon_str = wt_canon.display().to_string();
        let repo_trust = crate::skills_guard::audit_repo_trust(&wt_canon_str)?;

        Ok(WorktreeCreateResult {
            ok: true,
            repo_path: pre.main_repo_canon.display().to_string(),
            worktree_path: wt_canon_str.clone(),
            branch: pre.branch.clone(),
            copied_env_files,
            linked_deps,
            allocated_port,
            repo_trust,
            launched_terminal: None,
            message: format!("已创建隔离工作区 `{}` ({wt_canon_str})", pre.branch),
        })
    };

    match post_create() {
        Ok(res) => Ok(res),
        Err(err) => {
            let _ = git_safe_cmd(&pre.main_repo_canon)
                .args(["worktree", "remove", "--force", "--", &wt_path_str])
                .output();
            let _ = git_safe_cmd(&pre.main_repo_canon)
                .args(["worktree", "prune"])
                .output();
            if !pre.branch_exists {
                let _ = git_safe_cmd(&pre.main_repo_canon)
                    .args(["branch", "-D", "--", &pre.branch])
                    .output();
            }
            Err(err)
        }
    }
}

pub fn preview_create_agent_worktree(opts: &WorktreeCreateOptions) -> Result<WorktreeCreateResult> {
    let pre = preflight_worktree_create(opts)?;

    if pre
        .porcelain
        .iter()
        .any(|w| !w.is_detached && w.branch == pre.branch)
    {
        return Err(CageError::Command(format!(
            "分支 `{}` 已在其他工作区检出",
            pre.branch
        )));
    }

    if !pre.branch_exists {
        if let Some(ref b_ref) = pre.base_ref {
            let base_ok = git_safe_cmd(&pre.main_repo_canon)
                .args([
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    &format!("{b_ref}^{{commit}}"),
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !base_ok {
                return Err(CageError::NotFound(format!(
                    "未找到基准提交引用：`{b_ref}`"
                )));
            }
        }
    }

    let copied_env_files = if opts.copy_env {
        collect_copy_env_sources(&pre.main_repo_canon)
            .into_iter()
            .map(|(rel, _)| rel)
            .collect()
    } else {
        Vec::new()
    };

    let linked_deps = if opts.link_deps {
        collect_linkable_dep_sources(&pre.main_repo_canon)
            .into_iter()
            .map(|(dep, _)| dep.to_string())
            .collect()
    } else {
        Vec::new()
    };

    let allocated_port = if opts.allocate_port {
        allocate_free_ephemeral_port_for_repo(&pre.main_repo_canon, &pre.porcelain)
    } else {
        None
    };

    let repo_trust =
        crate::skills_guard::audit_repo_trust(&pre.main_repo_canon.display().to_string())?;
    let wt_str = pre.wt_path.display().to_string();
    Ok(WorktreeCreateResult {
        ok: true,
        repo_path: pre.main_repo_canon.display().to_string(),
        worktree_path: wt_str.clone(),
        branch: pre.branch.clone(),
        copied_env_files,
        linked_deps,
        allocated_port,
        repo_trust,
        launched_terminal: None,
        message: format!(
            "[dry-run] Would create isolated worktree `{}` at {wt_str}",
            pre.branch
        ),
    })
}

