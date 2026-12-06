use crate::cache::SingleFlightTtlCache;
use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use walkdir::WalkDir;

static CLEANER_CACHE: SingleFlightTtlCache<(PathBuf, CleanerReport)> =
    SingleFlightTtlCache::new();

fn current_home_cache_key() -> PathBuf {
    dirs::home_dir()
        .and_then(|h| fs::canonicalize(&h).ok().or(Some(h)))
        .unwrap_or_default()
}

pub fn invalidate_cleaner_cache() {
    CLEANER_CACHE.invalidate();
}

fn load_cleaner_cache_entry() -> (PathBuf, CleanerReport) {
    (current_home_cache_key(), scan_caches_uncached())
}

/// Return cached cache scan if fresher than `max_age` for the current `$HOME`,
/// otherwise run a coalesced fresh scan.
pub fn scan_caches_cached(max_age: Duration) -> CleanerReport {
    let home_key = current_home_cache_key();
    let entry = CLEANER_CACHE.get_or_load(max_age, false, load_cleaner_cache_entry);
    if entry.0 == home_key {
        return entry.1.clone();
    }
    scan_caches()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheItem {
    pub id: String,
    pub category: String, // "ai" | "packages" | "build" | "ide"
    pub name: String,
    pub description: String,
    pub path_display: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub safe_default: bool,
    pub app_running_blocker: Option<String>,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheCategoryTotal {
    pub category: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanerReport {
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub categories: Vec<CacheCategoryTotal>,
    pub items: Vec<CacheItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanResult {
    pub dry_run: bool,
    pub freed_bytes: u64,
    pub cleaned_ids: Vec<String>,
    pub skipped: Vec<String>,
    pub message: String,
}

struct CacheSpec {
    id: &'static str,
    category: &'static str,
    name: &'static str,
    description: &'static str,
    rel_paths: &'static [&'static str],
    safe_default: bool,
    conflict_process: Option<&'static str>,
    warning: Option<&'static str>,
    command_mode: Option<&'static str>,
}

const CACHE_SPECS: &[CacheSpec] = &[
    CacheSpec {
        id: "claude_cache",
        category: "ai",
        name: "Claude Code 运行缓存与调试日志",
        description: "清理 .claude/cache、debug 日志与 shell 快照（不触碰聊天记录与设置）",
        rel_paths: &[".claude/cache", ".claude/debug", ".claude/shell-snapshots"],
        safe_default: true,
        conflict_process: Some("claude"),
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "codex_cache",
        category: "ai",
        name: "Codex CLI 临时缓存",
        description: "清理 ~/.codex/cache 临时产物（保留会话历史与 config.toml）",
        rel_paths: &[".codex/cache"],
        safe_default: true,
        conflict_process: None,
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "claude_desktop_cache",
        category: "ai",
        name: "Claude Desktop 应用缓存",
        description: "清理 macOS 系统缓存（自动跳过更新器 ShipIt）",
        rel_paths: &["Library/Caches/com.anthropic.claudefordesktop"],
        safe_default: true,
        conflict_process: Some("Claude"),
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "cursor_cache",
        category: "ide",
        name: "Cursor 字节码与旧插件包缓存",
        description: "清理 Cache / Code Cache / GPUCache / CachedExtensionVSIXs（保留工作区聊天记录）",
        rel_paths: &[
            "Library/Application Support/Cursor/Cache",
            "Library/Application Support/Cursor/Code Cache",
            "Library/Application Support/Cursor/CachedData",
            "Library/Application Support/Cursor/GPUCache",
            "Library/Application Support/Cursor/CachedExtensionVSIXs",
            "Library/Application Support/Cursor/Crashpad",
        ],
        safe_default: true,
        conflict_process: Some("Cursor"),
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "vscode_cache",
        category: "ide",
        name: "VS Code 编辑器与扩展缓存",
        description: "清理 V8 字节码、GPU 缓存与历史 .vsix 安装包",
        rel_paths: &[
            "Library/Application Support/Code/Cache",
            "Library/Application Support/Code/Code Cache",
            "Library/Application Support/Code/CachedData",
            "Library/Application Support/Code/GPUCache",
            "Library/Application Support/Code/CachedExtensionVSIXs",
        ],
        safe_default: true,
        conflict_process: Some("Visual Studio Code"),
        warning: Some("若 VS Code 正在运行，清理后建议重启编辑器"),
        command_mode: None,
    },
    CacheSpec {
        id: "homebrew",
        category: "packages",
        name: "Homebrew 下载安装包缓存",
        description: "清理 ~/Library/Caches/Homebrew 旧版 bottle 与 dmg 缓存",
        rel_paths: &["Library/Caches/Homebrew"],
        safe_default: true,
        conflict_process: None,
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "cargo_cache",
        category: "packages",
        name: "Rust Cargo Crate 下载缓存",
        description: "清理 ~/.cargo/registry/cache 与解压源码（绝不碰 credentials.toml）",
        rel_paths: &[".cargo/registry/cache", ".cargo/registry/src"],
        safe_default: true,
        conflict_process: None,
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "npm_yarn_bun",
        category: "packages",
        name: "npm / Yarn / Bun 包缓存",
        description: "清理前端包管理器本地下载缓存（不触碰 .npmrc 凭据）",
        rel_paths: &[
            ".npm/_cacache",
            "Library/Caches/Yarn",
            ".cache/yarn",
            ".bun/install/cache",
        ],
        safe_default: true,
        conflict_process: None,
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "pip_uv",
        category: "packages",
        name: "Python pip / uv 依赖缓存",
        description: "清理 wheel 与 uv 下载缓存，下次安装按需自动重建",
        rel_paths: &["Library/Caches/pip", ".cache/pip", ".cache/uv"],
        safe_default: true,
        conflict_process: None,
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "go_build",
        category: "build",
        name: "Go 增量编译缓存",
        description: "清理 ~/Library/Caches/go-build 中间构建产物",
        rel_paths: &["Library/Caches/go-build"],
        safe_default: true,
        conflict_process: None,
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "xcode_derived",
        category: "build",
        name: "Xcode DerivedData & 模拟器缓存",
        description: "清理 Xcode 中间构建产物与 CoreSimulator 缓存（空间大户）",
        rel_paths: &[
            "Library/Developer/Xcode/DerivedData",
            "Library/Developer/CoreSimulator/Caches",
        ],
        safe_default: true,
        conflict_process: Some("Xcode"),
        warning: None,
        command_mode: None,
    },
    CacheSpec {
        id: "playwright",
        category: "build",
        name: "Playwright 浏览器测试缓存",
        description: "清理 ~/Library/Caches/ms-playwright（重跑 npx playwright install 可恢复）",
        rel_paths: &["Library/Caches/ms-playwright"],
        safe_default: false,
        conflict_process: None,
        warning: Some("清理后下次运行 E2E 测试需重新下载浏览器内核"),
        command_mode: None,
    },
    CacheSpec {
        id: "pnpm_store",
        category: "packages",
        name: "pnpm 全局孤立包回收（prune）",
        description: "安全调用 `pnpm store prune` 回收未被引用的硬链接包，绝不破坏现有项目",
        rel_paths: &["Library/pnpm/store"],
        safe_default: false,
        conflict_process: None,
        warning: Some("仅回收未被引用的孤立包（实际释放大小以 prune 结果为准）"),
        command_mode: Some("pnpm_prune"),
    },
    CacheSpec {
        id: "claude_file_history",
        category: "ai",
        name: "Claude Code 历史文件回滚快照",
        description: "清理 ~/.claude/file-history 中超过 14 天的旧回滚快照",
        rel_paths: &[".claude/file-history"],
        safe_default: false,
        conflict_process: Some("claude"),
        warning: Some("清理后无法对 14 天前的旧会话执行文件回退"),
        command_mode: Some("older_than_14d"),
    },
];

const BLOCKED_COMPONENTS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".claude.json",
    "settings.json",
    "credentials.toml",
    "auth.json",
    "oauth_creds.json",
    ".npmrc",
    ".pypirc",
    "state.vscdb",
    "workspaceStorage",
    "ShipIt",
];

/// Scan safe, regenerable AI & developer caches on macOS (read-only, zero side effects).
pub fn scan_caches() -> CleanerReport {
    let fresh = CLEANER_CACHE.get_or_load(Duration::ZERO, true, load_cleaner_cache_entry);
    fresh.1.clone()
}

fn scan_caches_uncached() -> CleanerReport {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => {
            return CleanerReport {
                total_reclaimable_bytes: 0,
                safe_reclaimable_bytes: 0,
                categories: vec![],
                items: vec![],
            }
        }
    };
    let canon_home = match fs::canonicalize(&home) {
        Ok(h) => h,
        Err(_) => {
            return CleanerReport {
                total_reclaimable_bytes: 0,
                safe_reclaimable_bytes: 0,
                categories: vec![],
                items: vec![],
            }
        }
    };

    let running = collect_running_procs();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 6))
        .unwrap_or(4)
        .min(CACHE_SPECS.len().max(1));
    let next_spec = AtomicUsize::new(0);
    let canon_home_ref = &canon_home;
    let running_ref = &running;
    let next_spec_ref = &next_spec;

    let mut items: Vec<CacheItem> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = next_spec_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(spec) = CACHE_SPECS.get(idx) else {
                            break;
                        };
                        let mut total_bytes = 0u64;
                        let mut total_files = 0usize;
                        let mut existing_paths = Vec::new();
                        let min_age = (spec.command_mode == Some("older_than_14d"))
                            .then(|| Duration::from_secs(14 * 86_400));

                        for rel in spec.rel_paths {
                            if let Ok(Some(target)) = resolve_confined_cache_dir(canon_home_ref, rel) {
                                existing_paths.push(format!("~/{rel}"));
                                let (b, f) = dir_size_with_age_opts(&target, min_age, false);
                                total_bytes = total_bytes.saturating_add(b);
                                total_files += f;
                            }
                        }

                        if total_bytes == 0 && total_files == 0 {
                            continue;
                        }

                        let blocker = spec.conflict_process.and_then(|proc_name| {
                            if is_conflict_process_running(proc_name, running_ref) {
                                Some(proc_name.to_string())
                            } else {
                                None
                            }
                        });

                        local.push(CacheItem {
                            id: spec.id.into(),
                            category: spec.category.into(),
                            name: spec.name.into(),
                            description: spec.description.into(),
                            path_display: existing_paths.join(" · "),
                            size_bytes: total_bytes,
                            file_count: total_files,
                            safe_default: spec.safe_default && blocker.is_none(),
                            app_running_blocker: blocker,
                            warning: spec.warning.map(|s| s.to_string()),
                        });
                    }
                    local
                })
            })
            .collect();
        let mut all = Vec::new();
        for h in handles {
            if let Ok(mut part) = h.join() {
                all.append(&mut part);
            }
        }
        all
    });

    let mut cat_totals: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    for it in &items {
        *cat_totals.entry(it.category.clone()).or_insert(0) += it.size_bytes;
    }

    items.sort_by_key(|i| std::cmp::Reverse(i.size_bytes));

    let total_reclaimable_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
    let safe_reclaimable_bytes: u64 = items
        .iter()
        .filter(|i| i.safe_default)
        .map(|i| i.size_bytes)
        .sum();

    let categories = cat_totals
        .into_iter()
        .map(|(cat, bytes)| CacheCategoryTotal {
            category: cat,
            bytes,
        })
        .collect();

    CleanerReport {
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        categories,
        items,
    }
}

fn is_trusted_executable_file(path: &Path) -> bool {
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canon) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode();
        if (mode & 0o111) == 0 || (mode & 0o002) != 0 {
            return false;
        }
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid && meta.uid() != 0 {
            return false;
        }
        if let Some(parent) = canon.parent() {
            if let Ok(pmeta) = fs::metadata(parent) {
                if (pmeta.permissions().mode() & 0o002) != 0
                    || (pmeta.uid() != my_uid && pmeta.uid() != 0)
                {
                    return false;
                }
            }
        }
    }
    true
}

pub(crate) fn resolve_trusted_pnpm_bin(canon_home: &Path) -> Option<PathBuf> {
    let fixed_candidates = [
        PathBuf::from("/opt/homebrew/bin/pnpm"),
        PathBuf::from("/usr/local/bin/pnpm"),
        PathBuf::from("/usr/bin/pnpm"),
        canon_home.join("Library/pnpm/pnpm"),
        canon_home.join(".local/share/pnpm/pnpm"),
        canon_home.join(".volta/bin/pnpm"),
        canon_home.join(".local/bin/pnpm"),
    ];
    for cand in &fixed_candidates {
        if is_trusted_executable_file(cand) {
            return Some(cand.clone());
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.is_absolute()
                || dir.components().any(|c| matches!(c, Component::ParentDir))
            {
                continue;
            }
            let dir_str = dir.to_string_lossy();
            if dir_str == "/tmp"
                || dir_str.starts_with("/tmp/")
                || dir_str == "/private/tmp"
                || dir_str.starts_with("/private/tmp/")
                || dir_str == "/var/tmp"
                || dir_str.starts_with("/var/tmp/")
                || dir_str == "/private/var/tmp"
                || dir_str.starts_with("/private/var/tmp/")
            {
                continue;
            }
            let cand = dir.join("pnpm");
            if is_trusted_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

/// Safely clean selected cache IDs (supports Dry-Run preview and strict $HOME + symlink + blocklist checks).
pub fn clean_caches(ids: &[String], dry_run: bool) -> Result<CleanResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let canon_home = fs::canonicalize(&home)?;
    let requested: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
    let known: HashSet<&str> = CACHE_SPECS.iter().map(|s| s.id).collect();
    let unknown: Vec<&str> = ids
        .iter()
        .map(String::as_str)
        .filter(|id| !known.contains(id))
        .collect();
    if !unknown.is_empty() {
        return Err(CageError::Command(format!(
            "未知的缓存 ID：{}",
            unknown.join(", ")
        )));
    }
    let running = collect_running_procs();

    let mut freed_bytes = 0u64;
    let mut cleaned_ids = Vec::new();
    let mut skipped = Vec::new();

    for spec in CACHE_SPECS {
        if !requested.contains(spec.id) {
            continue;
        }

        if let Some(proc_name) = spec.conflict_process {
            if is_conflict_process_running(proc_name, &running) && spec.id != "vscode_cache" {
                skipped.push(format!("{}（请先退出 {} 后再清理）", spec.name, proc_name));
                continue;
            }
        }

        if spec.command_mode == Some("pnpm_prune") {
            let store_dir = match resolve_confined_cache_dir(&canon_home, "Library/pnpm/store") {
                Ok(Some(p)) => p,
                Ok(None) => continue,
                Err(_) => {
                    skipped.push(format!("{}（安全围栏拦截）", spec.name));
                    continue;
                }
            };
            if dry_run {
                cleaned_ids.push(spec.id.into());
                continue;
            }
            let Some(pnpm_bin) = resolve_trusted_pnpm_bin(&canon_home) else {
                skipped.push(format!("{}（未找到受信任的 pnpm 可执行文件）", spec.name));
                continue;
            };
            let before = dir_size(&store_dir).0;
            let mut cmd = Command::new(&pnpm_bin);
            cmd.arg("--store-dir")
                .arg(&store_dir)
                .args(["store", "prune"])
                .current_dir(&store_dir)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            crate::system::clear_proxy_env(&mut cmd);
            crate::system::set_new_process_group(&mut cmd);
            let ok = match cmd.spawn() {
                Ok(mut child) => {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    loop {
                        match child.try_wait() {
                            Ok(Some(st)) => break st.success(),
                            Ok(None) if std::time::Instant::now() < deadline => {
                                std::thread::sleep(std::time::Duration::from_millis(25));
                            }
                            _ => {
                                crate::system::terminate_child_process_group(&mut child);
                                break false;
                            }
                        }
                    }
                }
                Err(_) => false,
            };
            if ok {
                let after = dir_size(&store_dir).0;
                freed_bytes += before.saturating_sub(after);
                cleaned_ids.push(spec.id.into());
            } else {
                skipped.push(format!("{}（pnpm 命令不可用或执行失败）", spec.name));
            }
            continue;
        }

        let mut spec_freed = 0u64;
        let mut had_valid_path = false;
        let mut had_blocked_path = false;
        for rel in spec.rel_paths {
            #[cfg(unix)]
            {
                let root_fd = match open_confined_cache_dir_fd(&canon_home, rel) {
                    Ok(Some(fd)) => fd,
                    Ok(None) => continue,
                    Err(_) => {
                        had_blocked_path = true;
                        skipped.push(format!("{}（安全围栏拦截）", rel));
                        continue;
                    }
                };
                had_valid_path = true;
                if spec.command_mode == Some("older_than_14d") {
                    spec_freed += clean_older_entries_fd(root_fd.0, 14, dry_run);
                } else {
                    spec_freed += clean_directory_contents_fd(root_fd.0, dry_run);
                }
            }
            #[cfg(not(unix))]
            {
                let canon = match resolve_confined_cache_dir(&canon_home, rel) {
                    Ok(Some(c)) => c,
                    Ok(None) => continue,
                    Err(_) => {
                        had_blocked_path = true;
                        skipped.push(format!("{}（安全围栏拦截）", rel));
                        continue;
                    }
                };
                had_valid_path = true;
                if spec.command_mode == Some("older_than_14d") {
                    spec_freed += clean_older_entries(&canon, 14, dry_run);
                } else {
                    spec_freed += clean_directory_contents(&canon, dry_run);
                }
            }
        }

        freed_bytes += spec_freed;
        if had_valid_path || !had_blocked_path {
            cleaned_ids.push(spec.id.into());
        }
    }

    let message = if dry_run {
        format!(
            "安全演练：将清理 {} 项缓存，预计可释放 {:.1} MB。",
            cleaned_ids.len(),
            freed_bytes as f64 / (1024.0 * 1024.0)
        )
    } else {
        format!(
            "清理完成：已处理 {} 项缓存，共释放 {:.1} MB 磁盘空间。",
            cleaned_ids.len(),
            freed_bytes as f64 / (1024.0 * 1024.0)
        )
    };

    if !dry_run {
        invalidate_cleaner_cache();
    }

    Ok(CleanResult {
        dry_run,
        freed_bytes,
        cleaned_ids,
        skipped,
        message,
    })
}

/// Walk every component from `canon_home` through `rel` using `symlink_metadata`,
/// rejecting any symlink ancestor, symlink leaf, non-directory leaf, or blocked path.
fn resolve_confined_cache_dir(
    canon_home: &Path,
    rel: &str,
) -> std::result::Result<Option<PathBuf>, &'static str> {
    let rel_path = Path::new(rel);
    let mut cur = canon_home.to_path_buf();
    let mut saw_component = false;

    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                saw_component = true;
                cur.push(seg);
                let meta = match fs::symlink_metadata(&cur) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(_) => return Err("unreadable cache path"),
                };
                if meta.file_type().is_symlink() {
                    return Err("symlink component rejected");
                }
                if !meta.file_type().is_dir() {
                    return Err("non-directory component rejected");
                }
            }
            _ => return Err("invalid relative path"),
        }
    }

    if !saw_component {
        return Err("empty relative path");
    }

    let canon = fs::canonicalize(&cur).map_err(|_| "canonicalize failed")?;
    let rel_under_home = canon
        .strip_prefix(canon_home)
        .map_err(|_| "path escaped confinement")?;
    if canon == canon_home || is_blocked_path(rel_under_home) {
        return Err("path escaped confinement or matched blocklist");
    }
    Ok(Some(canon))
}

fn is_blocked_component_name(name: &str) -> bool {
    BLOCKED_COMPONENTS
        .iter()
        .any(|b| name.eq_ignore_ascii_case(b))
}

fn is_blocked_path(path: &Path) -> bool {
    path.components().any(|comp| {
        if let Component::Normal(seg) = comp {
            is_blocked_component_name(&seg.to_string_lossy())
        } else {
            false
        }
    })
}

#[cfg(unix)]
struct FdGuard(libc::c_int);

#[cfg(unix)]
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(unix)]
fn open_dir_nofollow(path: &Path) -> Option<FdGuard> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        Some(FdGuard(fd))
    } else {
        None
    }
}

const MAX_CLEAN_DEPTH: usize = 64;

#[cfg(unix)]
fn open_confined_cache_dir_fd(
    canon_home: &Path,
    rel: &str,
) -> std::result::Result<Option<FdGuard>, &'static str> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Some(mut cur_fd) = open_dir_nofollow(canon_home) else {
        return Err("cannot open home directory");
    };
    let mut saw_component = false;
    for comp in Path::new(rel).components() {
        let Component::Normal(seg) = comp else {
            return Err("invalid relative path");
        };
        let seg_str = seg.to_string_lossy();
        if is_blocked_component_name(&seg_str) {
            return Err("path matched blocklist");
        }
        saw_component = true;
        let Ok(cseg) = CString::new(seg.as_bytes()) else {
            return Err("invalid path component");
        };
        let next_fd = unsafe {
            libc::openat(
                cur_fd.0,
                cseg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            return match err.kind() {
                std::io::ErrorKind::NotFound => Ok(None),
                _ => Err("symlink or non-directory component rejected"),
            };
        }
        cur_fd = FdGuard(next_fd);
    }
    if !saw_component {
        return Err("empty relative path");
    }
    Ok(Some(cur_fd))
}

#[cfg(unix)]
fn clean_dir_fd_contents(
    dir_fd: libc::c_int,
    root_dev: libc::dev_t,
    dry_run: bool,
    min_age: Option<Duration>,
    now_secs: i64,
    depth: usize,
) -> (u64, bool, bool) {
    use std::ffi::{CStr, CString};

    if depth >= MAX_CLEAN_DEPTH {
        return (0, false, false);
    }

    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return (0, false, false);
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe {
            libc::close(dup_fd);
        }
        return (0, false, false);
    }

    let mut names: Vec<CString> = Vec::new();
    loop {
        let dent = unsafe { libc::readdir(dirp) };
        if dent.is_null() {
            break;
        }
        let cname = unsafe { CStr::from_ptr((*dent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if let Ok(cs) = CString::new(bytes) {
            names.push(cs);
        }
    }
    // Close directory stream BEFORE recursing so open FDs stay bounded by tree depth.
    unsafe {
        libc::closedir(dirp);
    }

    let had_entries = !names.is_empty();
    let mut freed = 0u64;
    let mut all_removed = true;
    for cname in names {
        let name_str = cname.to_string_lossy();
        if is_blocked_component_name(&name_str) {
            all_removed = false;
            continue;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
        };
        if rc != 0 || st.st_dev != root_dev {
            all_removed = false;
            continue;
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            all_removed = false;
            continue;
        }
        if ftype == libc::S_IFDIR {
            let child_fd = unsafe {
                libc::openat(
                    dir_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd < 0 {
                all_removed = false;
                continue;
            }
            let child_guard = FdGuard(child_fd);
            let mut child_st: libc::stat = unsafe { std::mem::zeroed() };
            let fstat_rc = unsafe { libc::fstat(child_guard.0, &mut child_st) };
            if fstat_rc != 0 || child_st.st_dev != root_dev {
                drop(child_guard);
                all_removed = false;
                continue;
            }
            let (child_freed, child_removed, child_had_entries) =
                clean_dir_fd_contents(child_guard.0, root_dev, dry_run, min_age, now_secs, depth + 1);
            drop(child_guard);
            freed = freed.saturating_add(child_freed);
            let dir_old_enough = match min_age {
                None => true,
                Some(cutoff) => {
                    if child_had_entries {
                        true
                    } else {
                        let age_secs = now_secs.saturating_sub(st.st_mtime);
                        age_secs >= 0 && (age_secs as u64) >= cutoff.as_secs()
                    }
                }
            };
            if child_removed && dir_old_enough {
                if !dry_run {
                    let rm_rc = unsafe {
                        libc::unlinkat(dir_fd, cname.as_ptr(), libc::AT_REMOVEDIR)
                    };
                    if rm_rc != 0 {
                        all_removed = false;
                    }
                }
            } else {
                all_removed = false;
            }
        } else if ftype == libc::S_IFREG {
            if let Some(cutoff) = min_age {
                let age_secs = now_secs.saturating_sub(st.st_mtime);
                if age_secs < 0 || (age_secs as u64) < cutoff.as_secs() {
                    all_removed = false;
                    continue;
                }
            }
            let sz = st.st_size.max(0) as u64;
            if dry_run {
                freed = freed.saturating_add(sz);
            } else {
                let rm_rc = unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), 0) };
                if rm_rc == 0 {
                    freed = freed.saturating_add(sz);
                } else {
                    all_removed = false;
                }
            }
        } else {
            all_removed = false;
        }
    }
    (freed, all_removed, had_entries)
}

#[cfg(not(unix))]
fn clean_tree_safe_fallback(
    path: &Path,
    dry_run: bool,
    min_age: Option<Duration>,
    now: std::time::SystemTime,
) -> (u64, bool) {
    if path
        .file_name()
        .is_some_and(|n| is_blocked_component_name(&n.to_string_lossy()))
    {
        return (0, false);
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (0, false),
    };
    if meta.file_type().is_symlink() {
        return (0, false);
    }
    if !meta.is_dir() {
        if let Some(cutoff) = min_age {
            let is_old = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .map(|age| age >= cutoff)
                .unwrap_or(false);
            if !is_old {
                return (0, false);
            }
        }
        let sz = meta.len();
        if dry_run {
            return (sz, true);
        }
        return if fs::remove_file(path).is_ok() {
            (sz, true)
        } else {
            (0, false)
        };
    }
    let entries = match fs::read_dir(path) {
        Ok(e) => e,
        Err(_) => return (0, false),
    };
    let mut freed = 0u64;
    let mut all_removed = true;
    for entry in entries.flatten() {
        let (child_freed, child_removed) =
            clean_tree_safe_fallback(&entry.path(), dry_run, min_age, now);
        freed = freed.saturating_add(child_freed);
        if !child_removed {
            all_removed = false;
        }
    }
    if all_removed && !dry_run && fs::remove_dir(path).is_err() {
        return (freed, false);
    }
    (freed, all_removed)
}

#[cfg(all(unix, test))]
fn clean_directory_contents(dir: &Path, dry_run: bool) -> u64 {
    let Some(root_fd) = open_dir_nofollow(dir) else {
        return 0;
    };
    clean_directory_contents_fd(root_fd.0, dry_run)
}

#[cfg(all(unix, test))]
fn clean_older_entries(dir: &Path, max_age_days: u64, dry_run: bool) -> u64 {
    let Some(root_fd) = open_dir_nofollow(dir) else {
        return 0;
    };
    clean_older_entries_fd(root_fd.0, max_age_days, dry_run)
}

#[cfg(unix)]
fn clean_dir_fd_root(dir_fd: libc::c_int, dry_run: bool, min_age: Option<Duration>) -> u64 {
    let mut root_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd, &mut root_st) } != 0 {
        return 0;
    }
    let now_secs = if min_age.is_some() {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    } else {
        0
    };
    let (freed, _, _) =
        clean_dir_fd_contents(dir_fd, root_st.st_dev, dry_run, min_age, now_secs, 0);
    freed
}

#[cfg(unix)]
fn clean_directory_contents_fd(dir_fd: libc::c_int, dry_run: bool) -> u64 {
    clean_dir_fd_root(dir_fd, dry_run, None)
}

#[cfg(unix)]
fn clean_older_entries_fd(dir_fd: libc::c_int, max_age_days: u64, dry_run: bool) -> u64 {
    clean_dir_fd_root(dir_fd, dry_run, Some(Duration::from_secs(max_age_days * 86_400)))
}

#[cfg(not(unix))]
fn clean_directory_contents(dir: &Path, dry_run: bool) -> u64 {
    let now = std::time::SystemTime::now();
    let mut freed = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let (sz, _) = clean_tree_safe_fallback(&entry.path(), dry_run, None, now);
            freed = freed.saturating_add(sz);
        }
    }
    freed
}

#[cfg(not(unix))]
fn clean_older_entries(dir: &Path, max_age_days: u64, dry_run: bool) -> u64 {
    let cutoff = Duration::from_secs(max_age_days * 86_400);
    let now = std::time::SystemTime::now();
    let mut freed = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let (sz, _) = clean_tree_safe_fallback(&entry.path(), dry_run, Some(cutoff), now);
            freed = freed.saturating_add(sz);
        }
    }
    freed
}

pub(crate) fn dir_size(path: &Path) -> (u64, usize) {
    dir_size_with_age_opts(path, None, true)
}

#[cfg(test)]
fn dir_size_older_than(path: &Path, min_age: Duration) -> (u64, usize) {
    dir_size_with_age_opts(path, Some(min_age), true)
}

fn walk_dir_size_single(path: &Path, min_age: Option<Duration>, now: std::time::SystemTime) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut count = 0usize;
    let mut it = WalkDir::new(path)
        .max_depth(MAX_CLEAN_DEPTH)
        .follow_links(false)
        .same_file_system(true)
        .into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() > 0 && is_blocked_component_name(&entry.file_name().to_string_lossy()) {
            if entry.file_type().is_dir() {
                it.skip_current_dir();
            }
            continue;
        }
        if entry.file_type().is_file() {
            if let Ok(m) = entry.metadata() {
                if let Some(cutoff) = min_age {
                    let is_old = m
                        .modified()
                        .ok()
                        .and_then(|mt| now.duration_since(mt).ok())
                        .map(|age| age >= cutoff)
                        .unwrap_or(false);
                    if !is_old {
                        continue;
                    }
                }
                bytes = bytes.saturating_add(m.len());
                count += 1;
            }
        }
    }
    (bytes, count)
}

fn dir_size_with_age_opts(
    path: &Path,
    min_age: Option<Duration>,
    allow_parallel: bool,
) -> (u64, usize) {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    let Ok(root_meta) = fs::symlink_metadata(path) else {
        return (0, 0);
    };
    if root_meta.file_type().is_symlink() {
        return (0, 0);
    }
    #[cfg(unix)]
    let root_dev = root_meta.dev();
    let now = std::time::SystemTime::now();
    if !root_meta.is_dir() || !allow_parallel {
        return walk_dir_size_single(path, min_age, now);
    }

    let mut bytes = 0u64;
    let mut count = 0usize;
    let mut subdirs: Vec<PathBuf> = vec![path.to_path_buf()];
    for _ in 0..3 {
        if subdirs.is_empty() || subdirs.len() > 4 {
            break;
        }
        let mut next_dirs = Vec::new();
        for dir in subdirs {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let name = entry.file_name();
                if is_blocked_component_name(&name.to_string_lossy()) {
                    continue;
                }
                let entry_path = entry.path();
                let Ok(m) = fs::symlink_metadata(&entry_path) else {
                    continue;
                };
                if m.file_type().is_symlink() {
                    continue;
                }
                #[cfg(unix)]
                if m.dev() != root_dev {
                    continue;
                }
                if m.is_dir() {
                    next_dirs.push(entry_path);
                } else if m.is_file() {
                    if let Some(cutoff) = min_age {
                        let is_old = m
                            .modified()
                            .ok()
                            .and_then(|mt| now.duration_since(mt).ok())
                            .map(|age| age >= cutoff)
                            .unwrap_or(false);
                        if !is_old {
                            continue;
                        }
                    }
                    bytes = bytes.saturating_add(m.len());
                    count += 1;
                }
            }
        }
        subdirs = next_dirs;
    }

    if subdirs.len() < 12 {
        for sub in subdirs {
            let (b, c) = walk_dir_size_single(&sub, min_age, now);
            bytes = bytes.saturating_add(b);
            count += c;
        }
        return (bytes, count);
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 6))
        .unwrap_or(4)
        .min(subdirs.len());
    let next_idx = AtomicUsize::new(0);
    let sub_slice = &subdirs;
    let next_ref = &next_idx;
    let partials: Vec<(u64, usize)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(move || {
                    let mut lb = 0u64;
                    let mut lc = 0usize;
                    loop {
                        let i = next_ref.fetch_add(1, Ordering::Relaxed);
                        if i >= sub_slice.len() {
                            break;
                        }
                        let (b, c) = walk_dir_size_single(&sub_slice[i], min_age, now);
                        lb = lb.saturating_add(b);
                        lc += c;
                    }
                    (lb, lc)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or((0, 0)))
            .collect()
    });
    for (b, c) in partials {
        bytes = bytes.saturating_add(b);
        count += c;
    }
    (bytes, count)
}

#[derive(Debug, Clone)]
struct RunningProcInfo {
    name: String,
    argv0: String,
    full_cmd: String,
}

fn collect_running_procs() -> Vec<RunningProcInfo> {
    let mut sys = System::new();
    let refresh = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    sys.processes()
        .values()
        .map(|p| {
            let name = p.name().to_string_lossy().to_ascii_lowercase();
            let argv: Vec<String> = p
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .collect();
            let argv0 = argv.first().cloned().unwrap_or_default();
            let full_cmd = format!("{name} {}", argv.join(" "));
            RunningProcInfo {
                name,
                argv0,
                full_cmd,
            }
        })
        .collect()
}

fn is_conflict_process_running(conflict_proc: &str, procs: &[RunningProcInfo]) -> bool {
    procs.iter().any(|p| match conflict_proc {
        "claude" => {
            let argv0_base = p.argv0.rsplit('/').next().unwrap_or("");
            let in_app_bundle = p.argv0.contains(".app/contents/macos/");
            (!in_app_bundle && (argv0_base == "claude" || (p.argv0.is_empty() && p.name == "claude")))
                || p.full_cmd.contains("@anthropic-ai/claude-code")
        }
        "Claude" => p.argv0.contains("claude.app/") || p.full_cmd.contains("claude.app"),
        "Cursor" => {
            p.argv0.contains("cursor.app/")
                || p.full_cmd.contains("cursor.app")
                || p.name == "cursor"
        }
        "Visual Studio Code" => {
            p.argv0.contains("visual studio code.app/")
                || p.full_cmd.contains("visual studio code.app")
                || p.argv0.contains("/code.app/")
                || p.argv0.rsplit('/').next() == Some("code")
        }
        "Xcode" => {
            p.argv0.contains("xcode.app/")
                || p.full_cmd.contains("xcode.app")
                || p.name == "xcode"
        }
        other => {
            let ol = other.to_ascii_lowercase();
            p.name == ol || p.argv0.rsplit('/').next() == Some(ol.as_str())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_sensitive_credential_paths() {
        assert!(is_blocked_path(Path::new("/Users/dev/.ssh/id_ed25519")));
        assert!(is_blocked_path(Path::new("/Users/dev/.cargo/credentials.toml")));
        assert!(is_blocked_path(Path::new("/Users/dev/Library/Caches/com.anthropic.claudefordesktop/ShipIt")));
        assert!(is_blocked_path(Path::new("/Users/dev/Library/Caches/com.anthropic.claudefordesktop/shipit")));
        assert!(is_blocked_path(Path::new("/Users/dev/cache/SETTINGS.JSON")));
        assert!(!is_blocked_path(Path::new("/Users/dev/.cargo/registry/cache")));
    }

    #[test]
    fn rejects_symlink_cache_root_and_intermediate_components() {
        let base = std::env::temp_dir().join(format!("cage_cleaner_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let docs = base.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("important.txt"), b"keep").unwrap();
        fs::create_dir_all(base.join(".claude")).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&docs, base.join(".claude/cache")).unwrap();
            let canon_home = fs::canonicalize(&base).unwrap();
            assert!(
                resolve_confined_cache_dir(&canon_home, ".claude/cache").is_err(),
                "symlink cache root pointing into $HOME must be rejected"
            );
            assert_eq!(dir_size(&base.join(".claude/cache")), (0, 0));

            std::os::unix::fs::symlink(&docs, base.join(".codex")).unwrap();
            fs::create_dir_all(docs.join("cache")).unwrap();
            assert!(
                resolve_confined_cache_dir(&canon_home, ".codex/cache").is_err(),
                "intermediate symlink parent must be rejected"
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn preserves_nested_blocked_files_and_symlinks_during_clean() {
        let dir = std::env::temp_dir().join(format!("cage_cleaner_nested_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("nested/sub")).unwrap();
        fs::write(dir.join("nested/sub/junk.bin"), vec![1u8; 1024]).unwrap();
        fs::write(dir.join("nested/sub/SETTINGS.JSON"), b"{\"keep\":true}").unwrap();

        let dry = clean_directory_contents(&dir, true);
        assert_eq!(dry, 1024);

        let real = clean_directory_contents(&dir, false);
        assert_eq!(real, 1024);
        assert!(!dir.join("nested/sub/junk.bin").exists());
        assert!(
            dir.join("nested/sub/SETTINGS.JSON").exists(),
            "nested case-variant blocked file must survive cleanup"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleans_temp_cache_dir_dry_run_and_real() {
        let dir = std::env::temp_dir().join(format!("cage_cleaner_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.bin"), vec![0u8; 4096]).unwrap();
        fs::write(dir.join("sub/b.bin"), vec![0u8; 2048]).unwrap();

        let dry = clean_directory_contents(&dir, true);
        assert_eq!(dry, 6144);
        assert!(dir.join("a.bin").exists());

        let real = clean_directory_contents(&dir, false);
        assert_eq!(real, 6144);
        assert!(!dir.join("a.bin").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase9_blocklist_component_matching_age_leaf_cleaning_and_process_blockers() {
        assert!(!is_blocked_path(Path::new("/Users/dev/.cargo/registry/src/shipit-0.1.0")));
        let home_shipit = std::env::temp_dir().join(format!("cage_cleaner_shipit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home_shipit);
        fs::create_dir_all(home_shipit.join(".cargo/registry/cache")).unwrap();
        let canon_shipit = fs::canonicalize(&home_shipit).unwrap();
        assert!(
            resolve_confined_cache_dir(&canon_shipit, ".cargo/registry/cache")
                .unwrap()
                .is_some(),
            "username containing 'shipit' must not block valid caches"
        );
        let _ = fs::remove_dir_all(&home_shipit);

        let age_dir = std::env::temp_dir().join(format!("cage_cleaner_age_{}", std::process::id()));
        let _ = fs::remove_dir_all(&age_dir);
        let session_dir = age_dir.join("sess-old");
        fs::create_dir_all(&session_dir).unwrap();
        let old_file = session_dir.join("old.snap");
        let fresh_file = session_dir.join("fresh.snap");
        fs::write(&old_file, vec![1u8; 512]).unwrap();
        fs::write(&fresh_file, vec![2u8; 256]).unwrap();
        #[cfg(unix)]
        {
            let _ = Command::new("touch")
                .args(["-t", "202001010000"])
                .arg(&old_file)
                .status();
            let _ = Command::new("touch")
                .args(["-t", "202001010000"])
                .arg(&session_dir)
                .status();
            let (old_b, old_c) = dir_size_older_than(&age_dir, Duration::from_secs(14 * 86_400));
            assert_eq!((old_b, old_c), (512, 1), "scan must only count files >= 14d old");

            let freed = clean_older_entries(&age_dir, 14, false);
            assert_eq!(freed, 512);
            assert!(!old_file.exists(), "old leaf file should be deleted");
            assert!(fresh_file.exists(), "fresh leaf file inside old session dir MUST survive");

            let fresh_empty = age_dir.join("fresh-empty");
            fs::create_dir_all(&fresh_empty).unwrap();
            let _ = clean_older_entries(&age_dir, 14, false);
            assert!(fresh_empty.exists(), "fresh empty subdir must not be deleted by clean_older_entries");
        }
        let _ = fs::remove_dir_all(&age_dir);

        let procs = vec![
            RunningProcInfo {
                name: "claude".into(),
                argv0: "/applications/claude.app/contents/macos/claude".into(),
                full_cmd: "claude /applications/claude.app/contents/macos/claude".into(),
            },
            RunningProcInfo {
                name: "electron".into(),
                argv0: "/applications/slack.app/contents/macos/electron".into(),
                full_cmd: "electron /applications/slack.app/contents/macos/electron".into(),
            },
        ];
        assert!(is_conflict_process_running("Claude", &procs));
        assert!(!is_conflict_process_running("claude", &procs), "Claude Desktop must not block Claude Code CLI");
        assert!(!is_conflict_process_running("Visual Studio Code", &procs), "Slack Electron must not block VS Code");

        let cli_node = vec![RunningProcInfo {
            name: "node".into(),
            argv0: "/opt/homebrew/bin/node".into(),
            full_cmd: "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js".into(),
        }];
        assert!(is_conflict_process_running("claude", &cli_node), "npm Claude Code must trigger claude blocker");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp_dir = std::env::temp_dir().join(format!("cage_pnpm_trust_{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp_dir);
            fs::create_dir_all(&tmp_dir).unwrap();
            let world_bin = tmp_dir.join("pnpm");
            fs::write(&world_bin, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&world_bin, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(!is_trusted_executable_file(&world_bin), "world-writable pnpm binary must be rejected");
            fs::set_permissions(&world_bin, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(!is_trusted_executable_file(&world_bin), "pnpm in world-writable parent dir must be rejected");
            fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(is_trusted_executable_file(&world_bin), "owner-only executable in safe parent must be trusted");
            let _ = fs::remove_dir_all(&tmp_dir);
        }
    }
}
