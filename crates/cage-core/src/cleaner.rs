use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use walkdir::WalkDir;

static CLEANER_CACHE: OnceLock<Mutex<Option<(Instant, CleanerReport)>>> = OnceLock::new();

pub fn invalidate_cleaner_cache() {
    if let Ok(mut guard) = CLEANER_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        *guard = None;
    }
}

/// Return cached cache scan if fresher than `max_age`, otherwise run a parallel fresh scan.
pub fn scan_caches_cached(max_age: Duration) -> CleanerReport {
    if let Ok(guard) = CLEANER_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        if let Some((ts, ref report)) = *guard {
            if ts.elapsed() < max_age {
                return report.clone();
            }
        }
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
        conflict_process: Some("Electron"),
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

/// Hard-blocked sensitive prefixes that the cleaner will NEVER touch under any circumstance.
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

    let running = running_process_names();

    // Scan all cache specs in parallel across threads so large directories (pnpm, cargo, Homebrew)
    // don't serialize wall-clock time.
    let raw_items: Vec<Option<CacheItem>> = std::thread::scope(|s| {
        let handles: Vec<_> = CACHE_SPECS
            .iter()
            .map(|spec| {
                let canon_home_ref = &canon_home;
                let running_ref = &running;
                s.spawn(move || {
                    let mut total_bytes = 0u64;
                    let mut total_files = 0usize;
                    let mut existing_paths = Vec::new();

                    for rel in spec.rel_paths {
                        if let Ok(Some(target)) = resolve_confined_cache_dir(canon_home_ref, rel) {
                            existing_paths.push(format!("~/{rel}"));
                            let (b, f) = dir_size(&target);
                            total_bytes = total_bytes.saturating_add(b);
                            total_files += f;
                        }
                    }

                    if total_bytes == 0 && total_files == 0 {
                        return None;
                    }

                    let blocker = spec.conflict_process.and_then(|proc_name| {
                        if running_ref.contains(&proc_name.to_ascii_lowercase()) {
                            Some(proc_name.to_string())
                        } else {
                            None
                        }
                    });

                    Some(CacheItem {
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
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().ok().flatten())
            .collect()
    });

    let mut items: Vec<CacheItem> = raw_items.into_iter().flatten().collect();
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

    let report = CleanerReport {
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        categories,
        items,
    };
    if let Ok(mut guard) = CLEANER_CACHE.get_or_init(|| Mutex::new(None)).lock() {
        *guard = Some((Instant::now(), report.clone()));
    }
    report
}

/// Safely clean selected cache IDs (supports Dry-Run preview and strict $HOME + symlink + blocklist checks).
pub fn clean_caches(ids: &[String], dry_run: bool) -> Result<CleanResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let canon_home = fs::canonicalize(&home)?;
    let requested: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
    let running = running_process_names();

    let mut freed_bytes = 0u64;
    let mut cleaned_ids = Vec::new();
    let mut skipped = Vec::new();

    for spec in CACHE_SPECS {
        if !requested.contains(spec.id) {
            continue;
        }

        if let Some(proc_name) = spec.conflict_process {
            if running.contains(&proc_name.to_ascii_lowercase()) && spec.id != "vscode_cache" {
                skipped.push(format!("{}（请先退出 {} 后再清理）", spec.name, proc_name));
                continue;
            }
        }

        if spec.command_mode == Some("pnpm_prune") {
            if dry_run {
                cleaned_ids.push(spec.id.into());
                continue;
            }
            let store_dir = resolve_confined_cache_dir(&canon_home, "Library/pnpm/store")
                .ok()
                .flatten();
            let before = store_dir.as_deref().map(|p| dir_size(p).0).unwrap_or(0);
            let status = Command::new("pnpm").args(["store", "prune"]).status();
            match status {
                Ok(s) if s.success() => {
                    let after = store_dir.as_deref().map(|p| dir_size(p).0).unwrap_or(0);
                    freed_bytes += before.saturating_sub(after);
                    cleaned_ids.push(spec.id.into());
                }
                _ => skipped.push(format!("{}（pnpm 命令不可用或执行失败）", spec.name)),
            }
            continue;
        }

        let mut spec_freed = 0u64;
        for rel in spec.rel_paths {
            let canon = match resolve_confined_cache_dir(&canon_home, rel) {
                Ok(Some(c)) => c,
                Ok(None) => continue,
                Err(_) => {
                    skipped.push(format!("{}（安全围栏拦截）", rel));
                    continue;
                }
            };

            if spec.command_mode == Some("older_than_14d") {
                spec_freed += clean_older_entries(&canon, 14, dry_run);
            } else {
                spec_freed += clean_directory_contents(&canon, dry_run);
            }
        }

        freed_bytes += spec_freed;
        cleaned_ids.push(spec.id.into());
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
    if canon == canon_home || !canon.starts_with(canon_home) || is_blocked_path(&canon) {
        return Err("path escaped confinement or matched blocklist");
    }
    Ok(Some(canon))
}

fn is_blocked_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    BLOCKED_COMPONENTS
        .iter()
        .any(|b| lower.contains(&b.to_ascii_lowercase()))
}

/// Recursively remove or dry-run a cache entry without following symlinks and
/// enforcing `is_blocked_path` at every depth. Returns `(freed_bytes, fully_removed)`.
fn clean_tree_safe(path: &Path, dry_run: bool) -> (u64, bool) {
    if is_blocked_path(path) {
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
        let (child_freed, child_removed) = clean_tree_safe(&entry.path(), dry_run);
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

fn clean_directory_contents(dir: &Path, dry_run: bool) -> u64 {
    let mut freed = 0u64;
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    for entry in entries.flatten() {
        let (sz, _) = clean_tree_safe(&entry.path(), dry_run);
        freed = freed.saturating_add(sz);
    }
    freed
}

fn clean_older_entries(dir: &Path, max_age_days: u64, dry_run: bool) -> u64 {
    let mut freed = 0u64;
    let cutoff = std::time::Duration::from_secs(max_age_days * 86_400);
    let now = std::time::SystemTime::now();

    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if is_blocked_path(&p) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_old = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .map(|age| age >= cutoff)
                .unwrap_or(false);
            if !is_old {
                continue;
            }
            let (sz, _) = clean_tree_safe(&p, dry_run);
            freed = freed.saturating_add(sz);
        }
    }
    freed
}

pub(crate) fn dir_size(path: &Path) -> (u64, usize) {
    if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
    {
        return (0, 0);
    }
    let mut bytes = 0u64;
    let mut count = 0usize;
    for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file() && !is_blocked_path(entry.path()) {
            if let Ok(m) = entry.metadata() {
                bytes = bytes.saturating_add(m.len());
                count += 1;
            }
        }
    }
    (bytes, count)
}

fn running_process_names() -> HashSet<String> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    sys.processes()
        .values()
        .map(|p| p.name().to_string_lossy().to_ascii_lowercase())
        .collect()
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
            // Direct symlink leaf pointing inside $HOME (~/Documents)
            std::os::unix::fs::symlink(&docs, base.join(".claude/cache")).unwrap();
            let canon_home = fs::canonicalize(&base).unwrap();
            assert!(
                resolve_confined_cache_dir(&canon_home, ".claude/cache").is_err(),
                "symlink cache root pointing into $HOME must be rejected"
            );
            assert_eq!(dir_size(&base.join(".claude/cache")), (0, 0));

            // Intermediate symlink parent pointing inside $HOME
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
}
