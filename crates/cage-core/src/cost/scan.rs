use super::parsers_cli::{
    is_dsh_session_file, parse_alma_sqlite, parse_claude_jsonl, parse_codex_jsonl,
    parse_dsh_session, parse_gemini_cli_json, parse_omp_jsonl, parse_opencode_legacy_json,
    parse_opencode_sqlite, parse_openmausbot_jsonl, parse_workbuddy_jsonl, parse_zcode_jsonl,
};
use super::parsers_ide::{
    parse_aider_history_md, parse_aider_jsonl, parse_antigravity, parse_cline_like_tasks_dir,
    parse_cursor_jsonl, parse_cursor_sqlite, parse_magpie_usage_jsonl,
};
use super::UsageEvent;
use crate::config::CageConfig;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;
use walkdir::WalkDir;

#[derive(Clone)]
pub(super) struct CachedJsonlFile {
    mtime: Option<SystemTime>,
    len: u64,
    extra_mtime: Option<SystemTime>,
    extra_len: u64,
    last_access: u64,
    events: Vec<UsageEvent>,
}

static CACHE_ACCESS_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_cache_access_seq() -> u64 {
    CACHE_ACCESS_SEQ.fetch_add(1, Ordering::Relaxed)
}

pub(super) static JSONL_EVENT_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedJsonlFile>>> = OnceLock::new();


#[derive(Default, Clone)]
pub struct CostScanPaths {
    pub home_dir: Option<PathBuf>,
    pub claude_dir: Option<PathBuf>,
    pub codex_dir: Option<PathBuf>,
    pub omp_dirs: Vec<PathBuf>,
    pub alma_dbs: Vec<PathBuf>,
    pub dsh_dir: Option<PathBuf>,
    pub cue_dir: Option<PathBuf>,
    pub zcode_dir: Option<PathBuf>,
    pub workbuddy_dir: Option<PathBuf>,
    pub openmausbot_dir: Option<PathBuf>,
    pub opencode_db: Option<PathBuf>,
    pub opencode_legacy_dir: Option<PathBuf>,
    pub gemini_dir: Option<PathBuf>,
    pub cursor_dbs: Vec<PathBuf>,
    pub cursor_log_dirs: Vec<PathBuf>,
    pub antigravity_db: Option<PathBuf>,
    pub antigravity_brain_dir: Option<PathBuf>,
    pub antigravity_app_dir: Option<PathBuf>,
    pub cline_task_dirs: Vec<PathBuf>,
    pub roo_task_dirs: Vec<PathBuf>,
    pub aider_history_files: Vec<PathBuf>,
    pub aider_log_dirs: Vec<PathBuf>,
    pub magpie_usage: Option<PathBuf>,
}

pub(super) fn expand_tilde_path(raw: &str, home: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        home.to_path_buf()
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(trimmed)
    }
}

pub(super) fn find_git_root_up(start: &Path, max_levels: usize) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    for _ in 0..=max_levels {
        if cur.join(".git").exists() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

impl CostScanPaths {
    pub fn from_home(home: &Path) -> Self {
        Self::from_home_with_config(home, &CageConfig::default(), &[])
    }

    pub fn from_home_with_config(home: &Path, cfg: &CageConfig, extra_roots: &[PathBuf]) -> Self {
        let canon_home = std::fs::canonicalize(home).ok();
        let alma_dbs: Vec<PathBuf> = [
            "Library/Application Support/alma/chat_threads.db",
            ".config/alma/chat_threads.db",
            ".local/share/alma/chat_threads.db",
        ]
        .into_iter()
        .filter_map(|rel| crate::system::resolve_confined_home_sqlite_db(home, Path::new(rel)))
        .collect();

        let mut cursor_dbs: Vec<PathBuf> = Vec::new();
        let mut cursor_seen: HashSet<PathBuf> = HashSet::new();
        let mut push_confined_cursor_db = |db_canon: PathBuf| {
            if cursor_seen.insert(db_canon.clone()) {
                cursor_dbs.push(db_canon);
            }
        };
        for base_rel in [
            "Library/Application Support/Cursor/User",
            ".config/Cursor/User",
        ] {
            let global_rel = PathBuf::from(base_rel)
                .join("globalStorage")
                .join("state.vscdb");
            if let Some(canon_db) = crate::system::resolve_confined_home_sqlite_db(home, &global_rel)
            {
                push_confined_cursor_db(canon_db);
            }
            if let Some(ref ch) = canon_home {
                let ws_storage_raw = home.join(base_rel).join("workspaceStorage");
                if let Some(canon_ws) =
                    crate::system::confined_non_symlink_under(home, &ws_storage_raw, true)
                {
                    if let Ok(rd) = std::fs::read_dir(&canon_ws) {
                        for entry in rd.flatten().take(50) {
                            let candidate = entry.path().join("state.vscdb");
                            if let Some(canon_db) =
                                crate::system::confined_non_symlink_under(&canon_ws, &candidate, false)
                            {
                                if crate::system::sqlite_sidecars_safe(&canon_db, ch) {
                                    push_confined_cursor_db(canon_db);
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut cursor_log_dirs = Vec::new();
        if let Some(canon_cursor) =
            crate::system::confined_non_symlink_under(home, &home.join(".cursor"), true)
        {
            cursor_log_dirs.push(canon_cursor);
        }

        let mut cline_task_dirs = Vec::new();
        let mut roo_task_dirs = Vec::new();
        let hosts = [
            "Code",
            "Code - Insiders",
            "Cursor",
            "Windsurf",
            "Antigravity",
            "VSCodium",
        ];
        for app_base in [
            home.join("Library").join("Application Support"),
            home.join(".config"),
        ] {
            for host in hosts {
                let gs = app_base.join(host).join("User").join("globalStorage");
                let cline_tasks = gs.join("saoudrizwan.claude-dev").join("tasks");
                if let Some(canon) =
                    crate::system::confined_non_symlink_under(home, &cline_tasks, true)
                {
                    cline_task_dirs.push(canon);
                }
                let roo_tasks = gs.join("rooveterinaryinc.roo-cline").join("tasks");
                if let Some(canon) =
                    crate::system::confined_non_symlink_under(home, &roo_tasks, true)
                {
                    roo_task_dirs.push(canon);
                }
            }
        }

        let mut aider_history_files = Vec::new();
        let mut aider_seen: HashSet<PathBuf> = HashSet::new();
        let mut push_aider_dir = |dir: PathBuf| {
            let candidate = dir.join(".aider.chat.history.md");
            if let Some(canon) =
                crate::system::confined_non_symlink_under(&dir, &candidate, false)
            {
                if aider_seen.insert(canon.clone()) {
                    aider_history_files.push(canon);
                }
            }
        };

        push_aider_dir(home.to_path_buf());

        for root in extra_roots {
            push_aider_dir(root.clone());
            if let Some(git_root) = find_git_root_up(root, 5) {
                push_aider_dir(git_root);
            }
        }

        for r in &cfg.memory_watch_roots {
            let pb = expand_tilde_path(r, home);
            push_aider_dir(pb.clone());
            if let Ok(rd) = std::fs::read_dir(&pb) {
                for entry in rd.flatten().take(40) {
                    if let Some(sub) =
                        crate::system::confined_non_symlink_under(&pb, &entry.path(), true)
                    {
                        push_aider_dir(sub);
                    }
                }
            }
        }

        for r in &cfg.trusted_dirs {
            let pb = expand_tilde_path(r, home);
            push_aider_dir(pb);
        }

        for parent_name in ["workPlace", "workSpace", "Projects", "Developer", "workspace", "code"] {
            let parent = home.join(parent_name);
            if let Some(canon_parent) =
                crate::system::confined_non_symlink_under(home, &parent, true)
            {
                if let Ok(rd) = std::fs::read_dir(&canon_parent) {
                    for entry in rd.flatten().take(40) {
                        let p = entry.path();
                        let fname = entry.file_name().to_string_lossy().into_owned();
                        if !fname.starts_with('.') {
                            if let Some(sub) =
                                crate::system::confined_non_symlink_under(&canon_parent, &p, true)
                            {
                                push_aider_dir(sub);
                            }
                        }
                    }
                }
            }
        }

        let mut aider_log_dirs = Vec::new();
        if let Ok(rd) = std::fs::read_dir(home) {
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                if !fname.starts_with(".aider") || fname.starts_with(".aider.tags.cache") {
                    continue;
                }
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    if let Some(canon) = crate::system::confined_non_symlink_under(home, &p, true) {
                        aider_log_dirs.push(canon);
                    }
                } else if meta.is_file()
                    && (fname.ends_with(".history.md") || fname.ends_with(".jsonl"))
                {
                    if let Some(canon) = crate::system::confined_non_symlink_under(home, &p, false)
                    {
                        if aider_seen.insert(canon.clone()) {
                            aider_history_files.push(canon);
                        }
                    }
                }
            }
        }

        let ag_app_dir = [
            home.join("Library")
                .join("Application Support")
                .join("Antigravity"),
            home.join(".config").join("Antigravity"),
        ]
        .into_iter()
        .find_map(|p| crate::system::confined_non_symlink_under(home, &p, true));

        Self {
            home_dir: Some(home.to_path_buf()),
            claude_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".claude").join("projects"),
                true,
            ),
            codex_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".codex").join("sessions"),
                true,
            ),
            omp_dirs: [
                home.join(".omp").join("agent").join("sessions"),
                home.join(".pi").join("agent").join("sessions"),
            ]
            .into_iter()
            .filter_map(|p| crate::system::confined_non_symlink_under(home, &p, true))
            .collect(),
            alma_dbs,
            dsh_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".dsh").join("sessions"),
                true,
            ),
            cue_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".cue-dsh").join("sessions"),
                true,
            ),
            zcode_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".zcode").join("cli").join("rollout"),
                true,
            ),
            workbuddy_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".workbuddy-ai").join("projects"),
                true,
            ),
            openmausbot_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".openmausbot").join("usage"),
                true,
            ),
            opencode_db: crate::system::resolve_confined_home_sqlite_db(
                home,
                Path::new(".local/share/opencode/opencode.db"),
            ),
            opencode_legacy_dir: crate::system::confined_non_symlink_under(
                home,
                &home
                    .join(".local")
                    .join("share")
                    .join("opencode")
                    .join("storage")
                    .join("message"),
                true,
            ),
            gemini_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".gemini").join("tmp"),
                true,
            ),
            cursor_dbs,
            cursor_log_dirs,
            antigravity_db: crate::system::resolve_confined_home_sqlite_db(
                home,
                Path::new(".gemini/antigravity/conversation_summaries.db"),
            ),
            antigravity_brain_dir: crate::system::confined_non_symlink_under(
                home,
                &home.join(".gemini").join("antigravity").join("brain"),
                true,
            ),
            antigravity_app_dir: ag_app_dir,
            cline_task_dirs,
            roo_task_dirs,
            aider_history_files,
            aider_log_dirs,
            magpie_usage: crate::system::confined_non_symlink_under(
                home,
                &home.join(".config").join("magpie").join("usage.jsonl"),
                false,
            ),
        }
    }
}

pub(super) fn insert_cached_jsonl_entry(
    guard: &mut HashMap<PathBuf, CachedJsonlFile>,
    path: PathBuf,
    entry: CachedJsonlFile,
) {
    const MAX_JSONL_CACHE_ENTRIES: usize = 4096;
    const EVICT_BATCH: usize = 512;
    if guard.len() >= MAX_JSONL_CACHE_ENTRIES && !guard.contains_key(&path) {
        let mut by_lru: Vec<(u64, PathBuf)> = guard
            .iter()
            .map(|(k, v)| (v.last_access, k.clone()))
            .collect();
        let drop_n = EVICT_BATCH.min(by_lru.len());
        if drop_n > 0 {
            by_lru.select_nth_unstable_by_key(drop_n - 1, |&(seq, _)| seq);
            for (_, k) in by_lru.into_iter().take(drop_n) {
                guard.remove(&k);
            }
        }
    }
    guard.insert(path, entry);
}

pub(super) fn maybe_cached_parse_batch(
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
    paths: &[PathBuf],
    parser: fn(&Path, &mut Vec<UsageEvent>),
) -> Vec<UsageEvent> {
    if paths.is_empty() {
        return Vec::new();
    }
    if paths.len() <= 4 {
        let mut out = Vec::new();
        for p in paths {
            out.extend(maybe_cached_parse_file(cache, use_cache, p, None, parser));
        }
        return out;
    }

    let mut slots: Vec<Option<Vec<UsageEvent>>> = vec![None; paths.len()];
    let mut misses: Vec<(usize, &PathBuf, Option<SystemTime>, u64)> = Vec::new();
    let metas: Vec<(Option<SystemTime>, u64)> = if use_cache {
        paths
            .iter()
            .map(|p| {
                let meta = std::fs::metadata(p).ok();
                (
                    meta.as_ref().and_then(|m| m.modified().ok()),
                    meta.as_ref().map(|m| m.len()).unwrap_or(0),
                )
            })
            .collect()
    } else {
        Vec::new()
    };

    if use_cache {
        if let Ok(mut guard) = cache.lock() {
            for (idx, p) in paths.iter().enumerate() {
                let (mtime, len) = metas[idx];
                if let Some(entry) = guard.get_mut(p) {
                    if entry.len == len
                        && entry.mtime == mtime
                        && entry.extra_len == 0
                        && entry.extra_mtime.is_none()
                    {
                        entry.last_access = next_cache_access_seq();
                        slots[idx] = Some(entry.events.clone());
                        continue;
                    }
                }
                misses.push((idx, p, mtime, len));
            }
        } else {
            for (idx, p) in paths.iter().enumerate() {
                let (mtime, len) = metas[idx];
                misses.push((idx, p, mtime, len));
            }
        }
    } else {
        for (idx, p) in paths.iter().enumerate() {
            misses.push((idx, p, None, 0));
        }
    }

    if !misses.is_empty() {
        // Longest-Processing-Time-First dynamic work stealing so a few multi-MB session files
        // never stall one worker while the rest sit idle.
        let mut work_order: Vec<(usize, &PathBuf, u64)> = misses
            .iter()
            .map(|&(idx, p, _, len)| {
                let sz = if use_cache {
                    len
                } else {
                    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
                };
                (idx, p, sz)
            })
            .collect();
        work_order.sort_by_key(|a| std::cmp::Reverse(a.2));

        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 12))
            .unwrap_or(4)
            .min(work_order.len());
        let next_idx = AtomicUsize::new(0);
        let work_slice = &work_order;
        let next_ref = &next_idx;
        let parsed_batches: Vec<Vec<(usize, Vec<UsageEvent>)>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    s.spawn(move || {
                        let mut part = Vec::new();
                        loop {
                            let i = next_ref.fetch_add(1, Ordering::Relaxed);
                            if i >= work_slice.len() {
                                break;
                            }
                            let (orig_idx, p, _) = work_slice[i];
                            let mut evs = Vec::new();
                            parser(p, &mut evs);
                            part.push((orig_idx, evs));
                        }
                        part
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });

        let mut parsed_by_miss: Vec<(usize, Vec<UsageEvent>)> = Vec::with_capacity(misses.len());
        for batch in parsed_batches {
            parsed_by_miss.extend(batch);
        }

        if use_cache {
            if let Ok(mut guard) = cache.lock() {
                for (idx, evs) in &parsed_by_miss {
                    let (mtime, len) = metas[*idx];
                    insert_cached_jsonl_entry(
                        &mut guard,
                        paths[*idx].clone(),
                        CachedJsonlFile {
                            mtime,
                            len,
                            extra_mtime: None,
                            extra_len: 0,
                            last_access: next_cache_access_seq(),
                            events: evs.clone(),
                        },
                    );
                }
            }
        }

        for (idx, evs) in parsed_by_miss {
            slots[idx] = Some(evs);
        }
    }

    let mut out = Vec::new();
    for evs in slots.into_iter().flatten() {
        out.extend(evs);
    }
    out
}

pub(super) fn clear_jsonl_event_cache() {
    if let Some(cache) = JSONL_EVENT_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.clear();
        }
    }
}

pub(super) fn maybe_cached_parse_file_checked<F>(
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
    p: &Path,
    extra_sidecar: Option<&Path>,
    parser: F,
) -> Vec<UsageEvent>
where
    F: FnOnce(&Path, &mut Vec<UsageEvent>) -> bool,
{
    if !use_cache {
        let mut parsed = Vec::new();
        let _ = parser(p, &mut parsed);
        return parsed;
    }

    let meta = std::fs::metadata(p).ok();
    let mtime = meta.as_ref().and_then(|m| m.modified().ok());
    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let extra_meta = extra_sidecar.and_then(|ep| std::fs::metadata(ep).ok());
    let extra_wal_meta = extra_sidecar
        .filter(|ep| !ep.to_string_lossy().ends_with("-wal"))
        .and_then(|ep| std::fs::metadata(format!("{}-wal", ep.display())).ok());
    let extra_mtime = match (
        extra_meta.as_ref().and_then(|m| m.modified().ok()),
        extra_wal_meta.as_ref().and_then(|m| m.modified().ok()),
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let extra_len = extra_meta
        .as_ref()
        .map(|m| m.len())
        .unwrap_or(0)
        .saturating_add(extra_wal_meta.as_ref().map(|m| m.len()).unwrap_or(0));

    if let Ok(mut guard) = cache.lock() {
        if let Some(entry) = guard.get_mut(p) {
            if entry.len == len
                && entry.mtime == mtime
                && entry.extra_len == extra_len
                && entry.extra_mtime == extra_mtime
            {
                entry.last_access = next_cache_access_seq();
                return entry.events.clone();
            }
        }
    }

    let mut parsed = Vec::new();
    let cacheable = parser(p, &mut parsed);
    if cacheable {
        if let Ok(mut guard) = cache.lock() {
            insert_cached_jsonl_entry(
                &mut guard,
                p.to_path_buf(),
                CachedJsonlFile {
                    mtime,
                    len,
                    extra_mtime,
                    extra_len,
                    last_access: next_cache_access_seq(),
                    events: parsed.clone(),
                },
            );
        }
    }
    parsed
}

pub(super) fn maybe_cached_parse_file<F>(
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
    p: &Path,
    extra_sidecar: Option<&Path>,
    parser: F,
) -> Vec<UsageEvent>
where
    F: FnOnce(&Path, &mut Vec<UsageEvent>),
{
    maybe_cached_parse_file_checked(cache, use_cache, p, extra_sidecar, |path, out| {
        parser(path, out);
        true
    })
}

pub(super) fn confined_cost_sqlite_db(scan: &CostScanPaths, db_path: &Path) -> Option<PathBuf> {
    let canon_home = scan
        .home_dir
        .as_deref()
        .and_then(|h| std::fs::canonicalize(h).ok());
    confined_cost_sqlite_db_with_home(scan, canon_home.as_deref(), db_path)
}

fn confined_cost_sqlite_db_with_home(
    scan: &CostScanPaths,
    canon_home: Option<&Path>,
    db_path: &Path,
) -> Option<PathBuf> {
    if let Some(home) = scan.home_dir.as_deref() {
        let ch = canon_home?;
        let canon_db = crate::system::confined_non_symlink_under(home, db_path, false)
            .or_else(|| crate::system::confined_non_symlink_under(ch, db_path, false))?;
        if !crate::system::sqlite_sidecars_safe(&canon_db, ch) {
            return None;
        }
        Some(canon_db)
    } else {
        let meta = std::fs::symlink_metadata(db_path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        let canon_db = std::fs::canonicalize(db_path).ok()?;
        let parent = canon_db.parent()?;
        if !crate::system::sqlite_sidecars_safe(&canon_db, parent) {
            return None;
        }
        Some(canon_db)
    }
}

pub(super) fn confined_cost_dir(scan: &CostScanPaths, dir: &Path) -> Option<PathBuf> {
    let canon_home = scan
        .home_dir
        .as_deref()
        .and_then(|h| std::fs::canonicalize(h).ok());
    confined_cost_dir_with_home(scan, canon_home.as_deref(), dir)
}

fn confined_cost_path_with_home(
    scan: &CostScanPaths,
    canon_home: Option<&Path>,
    path: &Path,
    want_dir: bool,
) -> Option<PathBuf> {
    if let Some(home) = scan.home_dir.as_deref() {
        let ch = canon_home?;
        crate::system::confined_non_symlink_under(home, path, want_dir)
            .or_else(|| crate::system::confined_non_symlink_under(ch, path, want_dir))
    } else {
        let meta = std::fs::symlink_metadata(path).ok()?;
        let kind_ok = if want_dir { meta.is_dir() } else { meta.is_file() };
        if meta.file_type().is_symlink() || !kind_ok {
            return None;
        }
        std::fs::canonicalize(path)
            .ok()
            .filter(|c| if want_dir { c.is_dir() } else { c.is_file() })
    }
}

fn confined_cost_dir_with_home(
    scan: &CostScanPaths,
    canon_home: Option<&Path>,
    dir: &Path,
) -> Option<PathBuf> {
    confined_cost_path_with_home(scan, canon_home, dir, true)
}

fn confined_cost_file_with_home(
    scan: &CostScanPaths,
    canon_home: Option<&Path>,
    file_path: &Path,
) -> Option<PathBuf> {
    confined_cost_path_with_home(scan, canon_home, file_path, false)
}

pub(crate) fn load_events_from_scan_with_cache(
    scan: &CostScanPaths,
    use_cache: bool,
) -> (Vec<UsageEvent>, usize) {
    let cache = JSONL_EVENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let canon_home_owned = scan
        .home_dir
        .as_deref()
        .and_then(|h| std::fs::canonicalize(h).ok());
    let canon_home = canon_home_owned.as_deref();

    let (
        (claude_evs, claude_n),
        (codex_evs, codex_n),
        (omp_evs, omp_n),
        (alma_evs, alma_n),
        (cli_misc_evs, cli_misc_n),
        (opencode_evs, opencode_n),
        (gemini_evs, gemini_n),
        (cursor_evs, cursor_n),
        (ag_evs, ag_n),
        (ide_misc_evs, ide_misc_n),
        magpie_res,
    ) = std::thread::scope(|s| {
        let h_claude = s.spawn(move || {
            let mut out: Vec<UsageEvent> = Vec::new();
            let mut n = 0usize;
            if let Some(dir) = scan.claude_dir.as_deref() {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    let mut claude_paths = Vec::new();
                    for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if !entry.file_type().is_symlink()
                            && entry.file_type().is_file()
                            && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                            && p.starts_with(&canon_dir)
                        {
                            claude_paths.push(p.to_path_buf());
                        }
                    }
                    n = claude_paths.len();
                    let raw_events =
                        maybe_cached_parse_batch(cache, use_cache, &claude_paths, parse_claude_jsonl);
                    let mut by_dedup: HashMap<String, usize> = HashMap::new();
                    for ev in raw_events {
                        if let Some(ref did) = ev.dedup_id {
                            let new_sum = ev
                                .input_tokens
                                .saturating_add(ev.cache_write_tokens)
                                .saturating_add(ev.cache_read_tokens)
                                .saturating_add(ev.output_tokens);
                            if let Some(&prev_idx) = by_dedup.get(did) {
                                let prev = &out[prev_idx];
                                let old_sum = prev
                                    .input_tokens
                                    .saturating_add(prev.cache_write_tokens)
                                    .saturating_add(prev.cache_read_tokens)
                                    .saturating_add(prev.output_tokens);
                                if new_sum > old_sum {
                                    out[prev_idx] = ev;
                                }
                                continue;
                            }
                            by_dedup.insert(did.clone(), out.len());
                        }
                        out.push(ev);
                    }
                }
            }
            (out, n)
        });

        let h_codex = s.spawn(move || {
            let mut out = Vec::new();
            let mut n = 0usize;
            if let Some(dir) = scan.codex_dir.as_deref() {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    let mut codex_paths = Vec::new();
                    for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if !entry.file_type().is_symlink()
                            && entry.file_type().is_file()
                            && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                            && p.starts_with(&canon_dir)
                        {
                            codex_paths.push(p.to_path_buf());
                        }
                    }
                    n = codex_paths.len();
                    out = maybe_cached_parse_batch(cache, use_cache, &codex_paths, parse_codex_jsonl);
                }
            }
            (out, n)
        });

        let h_omp = s.spawn(move || {
            let mut omp_paths = Vec::new();
            for dir in &scan.omp_dirs {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if !entry.file_type().is_symlink()
                            && entry.file_type().is_file()
                            && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                            && p.starts_with(&canon_dir)
                        {
                            omp_paths.push(p.to_path_buf());
                        }
                    }
                }
            }
            let n = omp_paths.len();
            let out = maybe_cached_parse_batch(cache, use_cache, &omp_paths, parse_omp_jsonl);
            (out, n)
        });

        let h_alma = s.spawn(move || {
            let mut out = Vec::new();
            let mut n = 0usize;
            for db_path in &scan.alma_dbs {
                if let Some(canon_db) = confined_cost_sqlite_db_with_home(scan, canon_home, db_path) {
                    n += 1;
                    let wal = PathBuf::from(format!("{}-wal", canon_db.display()));
                    out.extend(maybe_cached_parse_file_checked(
                        cache,
                        use_cache,
                        &canon_db,
                        Some(&wal),
                        parse_alma_sqlite,
                    ));
                }
            }
            (out, n)
        });

        let h_cli_misc = s.spawn(move || {
            let mut out = Vec::new();
            let mut n = 0usize;
            for (opt_dir, label) in [
                (scan.dsh_dir.as_deref(), "DeepSeek Harness"),
                (scan.cue_dir.as_deref(), "Cue"),
            ] {
                if let Some(dir) = opt_dir {
                    if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                        for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                            let p = entry.path();
                            if !entry.file_type().is_symlink()
                                && entry.file_type().is_file()
                                && is_dsh_session_file(p)
                                && p.starts_with(&canon_dir)
                            {
                                n += 1;
                                out.extend(maybe_cached_parse_file(cache, use_cache, p, None, |path, buf| {
                                    parse_dsh_session(path, label, buf);
                                }));
                            }
                        }
                    }
                }
            }
            if let Some(dir) = scan.zcode_dir.as_deref() {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    let mut paths = Vec::new();
                    for entry in WalkDir::new(&canon_dir).follow_links(false).max_depth(2).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if !entry.file_type().is_symlink()
                            && entry.file_type().is_file()
                            && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                            && p.starts_with(&canon_dir)
                        {
                            paths.push(p.to_path_buf());
                        }
                    }
                    n += paths.len();
                    out.extend(maybe_cached_parse_batch(cache, use_cache, &paths, parse_zcode_jsonl));
                }
            }
            if let Some(dir) = scan.workbuddy_dir.as_deref() {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    let mut paths = Vec::new();
                    for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if !entry.file_type().is_symlink()
                            && entry.file_type().is_file()
                            && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                        {
                            if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, p, false) {
                                paths.push(canon_p);
                            }
                        }
                    }
                    n += paths.len();
                    out.extend(maybe_cached_parse_batch(cache, use_cache, &paths, parse_workbuddy_jsonl));
                }
            }
            if let Some(dir) = scan.openmausbot_dir.as_deref() {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    if let Ok(rd) = std::fs::read_dir(&canon_dir) {
                        let mut paths = Vec::new();
                        for entry in rd.flatten() {
                            let p = entry.path();
                            if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                                if let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_dir, &p, false) {
                                    paths.push(canon_p);
                                }
                            }
                        }
                        n += paths.len();
                        out.extend(maybe_cached_parse_batch(cache, use_cache, &paths, parse_openmausbot_jsonl));
                    }
                }
            }
            (out, n)
        });

        let h_opencode = s.spawn(move || {
            let mut out = Vec::new();
            let mut n = 0usize;
            let mut db_session_ids: HashSet<String> = HashSet::new();
            if let Some(db_path) = scan.opencode_db.as_deref() {
                if let Some(canon_db) = confined_cost_sqlite_db_with_home(scan, canon_home, db_path) {
                    n += 1;
                    let wal = PathBuf::from(format!("{}-wal", canon_db.display()));
                    let db_evs = maybe_cached_parse_file_checked(
                        cache,
                        use_cache,
                        &canon_db,
                        Some(&wal),
                        parse_opencode_sqlite,
                    );
                    for ev in &db_evs {
                        db_session_ids.insert(ev.session_id.clone());
                    }
                    out.extend(db_evs);
                }
            }
            if let Some(dir) = scan.opencode_legacy_dir.as_deref() {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    let mut paths = Vec::new();
                    for entry in WalkDir::new(&canon_dir).follow_links(false).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if !entry.file_type().is_symlink()
                            && entry.file_type().is_file()
                            && p.extension().and_then(|s| s.to_str()) == Some("json")
                            && p.starts_with(&canon_dir)
                        {
                            paths.push(p.to_path_buf());
                        }
                    }
                    n += paths.len();
                    let legacy_evs =
                        maybe_cached_parse_batch(cache, use_cache, &paths, parse_opencode_legacy_json);
                    for ev in legacy_evs {
                        if !db_session_ids.contains(&ev.session_id) {
                            out.push(ev);
                        }
                    }
                }
            }
            (out, n)
        });

        let h_gemini = s.spawn(move || {
            let mut out = Vec::new();
            let mut n = 0usize;
            if let Some(dir) = scan.gemini_dir.as_deref() {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    let mut gemini_paths = Vec::new();
                    for entry in WalkDir::new(&canon_dir).follow_links(false).max_depth(4).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        let is_chat_json = !entry.file_type().is_symlink()
                            && entry.file_type().is_file()
                            && p.extension().and_then(|s| s.to_str()) == Some("json")
                            && p.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()) == Some("chats")
                            && p.starts_with(&canon_dir);
                        if is_chat_json {
                            gemini_paths.push(p.to_path_buf());
                        }
                    }
                    n = gemini_paths.len();
                    out = maybe_cached_parse_batch(cache, use_cache, &gemini_paths, parse_gemini_cli_json);
                }
            }
            (out, n)
        });

        let h_cursor = s.spawn(move || {
            let mut out = Vec::new();
            let valid_dbs: Vec<PathBuf> = scan
                .cursor_dbs
                .iter()
                .filter_map(|p| confined_cost_sqlite_db_with_home(scan, canon_home, p))
                .collect();
            let mut n = valid_dbs.len();
            let per_db_events: Vec<Vec<UsageEvent>> = if valid_dbs.len() >= 2 {
                let workers = std::thread::available_parallelism()
                    .map(|w| w.get().clamp(2, 4))
                    .unwrap_or(2)
                    .min(valid_dbs.len());
                let next_idx = AtomicUsize::new(0);
                let db_slice = valid_dbs.as_slice();
                let next_ref = &next_idx;
                let slot_mutexes: Vec<Mutex<Vec<UsageEvent>>> = (0..valid_dbs.len())
                    .map(|_| Mutex::new(Vec::new()))
                    .collect();
                let slots_ref = &slot_mutexes;
                std::thread::scope(|s2| {
                    for _ in 0..workers {
                        s2.spawn(move || loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= db_slice.len() {
                                break;
                            }
                            let canon_db = &db_slice[idx];
                            let wal = PathBuf::from(format!("{}-wal", canon_db.display()));
                            let parsed = maybe_cached_parse_file_checked(
                                cache,
                                use_cache,
                                canon_db,
                                Some(&wal),
                                parse_cursor_sqlite,
                            );
                            if let Ok(mut slot) = slots_ref[idx].lock() {
                                *slot = parsed;
                            }
                        });
                    }
                });
                slot_mutexes
                    .into_iter()
                    .map(|slot| slot.into_inner().unwrap_or_default())
                    .collect()
            } else {
                valid_dbs
                    .iter()
                    .map(|canon_db| {
                        let wal = PathBuf::from(format!("{}-wal", canon_db.display()));
                        maybe_cached_parse_file_checked(
                            cache,
                            use_cache,
                            canon_db,
                            Some(&wal),
                            parse_cursor_sqlite,
                        )
                    })
                    .collect()
            };
            let mut seen_cursor_bubbles: HashSet<String> = HashSet::new();
            for parsed in per_db_events {
                for ev in parsed {
                    if let Some(bid) = ev.dedup_id.as_ref() {
                        if !seen_cursor_bubbles.insert(bid.clone()) {
                            continue;
                        }
                    }
                    out.push(ev);
                }
            }
            for dir in &scan.cursor_log_dirs {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    for entry in WalkDir::new(&canon_dir).follow_links(false).max_depth(3).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if !entry.file_type().is_symlink()
                            && entry.file_type().is_file()
                            && p.extension().and_then(|s| s.to_str()) == Some("jsonl")
                            && p.file_name()
                                .and_then(|s| s.to_str())
                                .map(|nm| nm.contains("usage") || nm.contains("token"))
                                .unwrap_or(false)
                            && p.starts_with(&canon_dir)
                        {
                            n += 1;
                            out.extend(maybe_cached_parse_file(cache, use_cache, p, None, parse_cursor_jsonl));
                        }
                    }
                }
            }
            (out, n)
        });

        let h_ag = s.spawn(move || {
            let mut out = Vec::new();
            let mut n = 0usize;
            parse_antigravity(scan, &mut out, &mut n, cache, use_cache);
            (out, n)
        });

        let h_ide_misc = s.spawn(move || {
            let mut out = Vec::new();
            let mut n = 0usize;
            for tasks_dir in &scan.cline_task_dirs {
                if let Some(canon_tasks_dir) = confined_cost_dir_with_home(scan, canon_home, tasks_dir) {
                    parse_cline_like_tasks_dir(&canon_tasks_dir, "Cline", &mut out, &mut n, cache, use_cache);
                }
            }
            for tasks_dir in &scan.roo_task_dirs {
                if let Some(canon_tasks_dir) = confined_cost_dir_with_home(scan, canon_home, tasks_dir) {
                    parse_cline_like_tasks_dir(&canon_tasks_dir, "Roo Code", &mut out, &mut n, cache, use_cache);
                }
            }
            let home_ref = scan.home_dir.as_deref();
            for hist_path in &scan.aider_history_files {
                if std::fs::symlink_metadata(hist_path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
                    n += 1;
                    if hist_path.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                        out.extend(maybe_cached_parse_file(cache, use_cache, hist_path, None, parse_aider_jsonl));
                    } else {
                        out.extend(maybe_cached_parse_file(
                            cache,
                            use_cache,
                            hist_path,
                            None,
                            |p, buf| parse_aider_history_md(p, home_ref, buf),
                        ));
                    }
                }
            }
            for dir in &scan.aider_log_dirs {
                if let Some(canon_dir) = confined_cost_dir_with_home(scan, canon_home, dir) {
                    for entry in WalkDir::new(&canon_dir).follow_links(false).max_depth(3).into_iter().filter_map(|e| e.ok()) {
                        let p = entry.path();
                        if !entry.file_type().is_symlink() && entry.file_type().is_file() {
                            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                            if fname.contains(".aider.tags.cache") {
                                continue;
                            }
                            if fname.ends_with(".jsonl") && p.starts_with(&canon_dir) {
                                n += 1;
                                out.extend(maybe_cached_parse_file(cache, use_cache, p, None, parse_aider_jsonl));
                            } else if fname.ends_with(".history.md") && p.starts_with(&canon_dir) {
                                n += 1;
                                out.extend(maybe_cached_parse_file(
                                    cache,
                                    use_cache,
                                    p,
                                    None,
                                    |path, buf| parse_aider_history_md(path, home_ref, buf),
                                ));
                            }
                        }
                    }
                }
            }
            (out, n)
        });

        let h_magpie = s.spawn(move || -> Option<Vec<UsageEvent>> {
            let mp_path = scan.magpie_usage.as_deref()?;
            let canon_mp = confined_cost_file_with_home(scan, canon_home, mp_path)?;
            Some(maybe_cached_parse_file(
                cache,
                use_cache,
                &canon_mp,
                None,
                parse_magpie_usage_jsonl,
            ))
        });

        (
            h_claude.join().unwrap_or_default(),
            h_codex.join().unwrap_or_default(),
            h_omp.join().unwrap_or_default(),
            h_alma.join().unwrap_or_default(),
            h_cli_misc.join().unwrap_or_default(),
            h_opencode.join().unwrap_or_default(),
            h_gemini.join().unwrap_or_default(),
            h_cursor.join().unwrap_or_default(),
            h_ag.join().unwrap_or_default(),
            h_ide_misc.join().unwrap_or_default(),
            h_magpie.join().unwrap_or_default(),
        )
    });

    let mut events = Vec::with_capacity(
        claude_evs.len()
            + codex_evs.len()
            + omp_evs.len()
            + alma_evs.len()
            + cli_misc_evs.len()
            + opencode_evs.len()
            + gemini_evs.len()
            + cursor_evs.len()
            + ag_evs.len()
            + ide_misc_evs.len(),
    );
    let mut files_scanned = claude_n
        + codex_n
        + omp_n
        + alma_n
        + cli_misc_n
        + opencode_n
        + gemini_n
        + cursor_n
        + ag_n
        + ide_misc_n;

    events.extend(claude_evs);
    events.extend(codex_evs);
    events.extend(omp_evs);
    events.extend(alma_evs);
    events.extend(cli_misc_evs);
    events.extend(opencode_evs);
    events.extend(gemini_evs);
    events.extend(cursor_evs);
    events.extend(ag_evs);
    events.extend(ide_misc_evs);

    if let Some(parsed) = magpie_res {
        let native_sources: HashSet<String> = events.iter().map(|e| e.source.clone()).collect();
        files_scanned += 1;
        events.extend(
            parsed
                .into_iter()
                .filter(|e| !native_sources.contains(&e.source)),
        );
    }

    events.sort_by_key(|e| e.timestamp);
    (events, files_scanned)
}

