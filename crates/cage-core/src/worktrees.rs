use crate::memory::discover_project_roots;
use crate::ports::{scan_ports, PortEntry};
use crate::sessions::{scan_live_sessions_cached, LiveAgentSession};
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeSessionBadge {
    pub id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub state: String,
    pub pid: Option<u32>,
    pub last_tool: Option<String>,
    pub session_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreePortBadge {
    pub port: u16,
    pub framework: String,
    pub pid: u32,
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeItem {
    pub path: String,
    pub name: String,
    pub branch: String,
    pub head_short: String,
    pub is_main: bool,
    pub is_detached: bool,
    pub is_locked: bool,
    pub is_prunable: bool,
    pub is_merged: bool,
    pub is_stale_clean: bool,
    pub dirty_files: Vec<String>,
    pub dirty_count: usize,
    pub missing_env_files: Vec<String>,
    pub bloat_bytes: u64,
    pub last_commit_at: Option<String>,
    pub active_sessions: Vec<WorktreeSessionBadge>,
    pub active_ports: Vec<WorktreePortBadge>,
    pub safe_to_prune: bool,
    pub prune_block_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeCollision {
    pub repo_name: String,
    pub repo_common_dir: String,
    /// "critical" | "high" | "medium"
    pub severity: String,
    /// "same_file" | "semantic_dependency"
    pub kind: String,
    pub file_path: String,
    pub related_file_path: Option<String>,
    pub worktrees: Vec<String>,
    pub agents: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeRepoGroup {
    pub repo_name: String,
    pub common_dir: String,
    pub main_worktree_path: String,
    pub worktrees: Vec<WorktreeItem>,
    pub collisions: Vec<WorktreeCollision>,
    pub total_bloat_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeRadarReport {
    pub generated_at: DateTime<Utc>,
    pub total_repos: usize,
    pub multi_worktree_repos: usize,
    pub total_worktrees: usize,
    pub collision_count: usize,
    pub critical_collisions: usize,
    pub missing_env_count: usize,
    pub prunable_count: usize,
    pub total_bloat_bytes: u64,
    pub repos: Vec<WorktreeRepoGroup>,
    pub collisions: Vec<WorktreeCollision>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreePruneResult {
    pub ok: bool,
    pub path: String,
    pub dry_run: bool,
    pub message: String,
}

#[derive(Debug, Clone)]
struct ParsedPorcelainWorktree {
    path: PathBuf,
    head: String,
    branch: String,
    is_detached: bool,
    is_bare: bool,
    is_locked: bool,
    is_prunable: bool,
}

fn canonical_path_buf(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn git_common_dir(dir: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    let abs = if p.is_absolute() { p } else { dir.join(p) };
    Some(canonical_path_buf(&abs))
}

fn list_porcelain_worktrees(repo_dir: &Path) -> Vec<ParsedPorcelainWorktree> {
    let Ok(out) = Command::new("git")
        .current_dir(repo_dir)
        .args(["-c", "core.quotePath=false", "worktree", "list", "--porcelain"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    let mut cur: Option<ParsedPorcelainWorktree> = None;

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            if let Some(item) = cur.take() {
                if !item.is_bare {
                    items.push(item);
                }
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("worktree ") {
            if let Some(item) = cur.take() {
                if !item.is_bare {
                    items.push(item);
                }
            }
            cur = Some(ParsedPorcelainWorktree {
                path: canonical_path_buf(Path::new(rest.trim())),
                head: String::new(),
                branch: String::new(),
                is_detached: false,
                is_bare: false,
                is_locked: false,
                is_prunable: false,
            });
        } else if let Some(ref mut item) = cur {
            if let Some(h) = t.strip_prefix("HEAD ") {
                item.head = h.trim().to_string();
            } else if let Some(b) = t.strip_prefix("branch ") {
                let clean = b
                    .trim()
                    .strip_prefix("refs/heads/")
                    .unwrap_or(b.trim())
                    .to_string();
                item.branch = clean;
            } else if t == "detached" {
                item.is_detached = true;
            } else if t == "bare" {
                item.is_bare = true;
            } else if t == "locked" || t.starts_with("locked ") {
                item.is_locked = true;
            } else if t == "prunable" || t.starts_with("prunable ") {
                item.is_prunable = true;
            }
        }
    }
    if let Some(item) = cur.take() {
        if !item.is_bare {
            items.push(item);
        }
    }
    items
}

fn parse_porcelain_z(stdout: &[u8], include_rename_old: bool) -> Vec<String> {
    let mut files = Vec::new();
    let mut iter = stdout.split(|&b| b == 0);
    while let Some(rec_bytes) = iter.next() {
        if rec_bytes.is_empty() {
            continue;
        }
        let rec = String::from_utf8_lossy(rec_bytes);
        if rec.len() < 4 {
            continue;
        }
        let xy = &rec[..2];
        let first = rec[3..].trim_start_matches("./").to_string();
        if !first.is_empty() && !files.contains(&first) {
            files.push(first);
        }
        let is_rename_or_copy = xy.starts_with('R')
            || xy.starts_with('C')
            || xy.ends_with('R')
            || xy.ends_with('C');
        if is_rename_or_copy {
            if let Some(old_bytes) = iter.next() {
                if include_rename_old {
                    let old_path = String::from_utf8_lossy(old_bytes)
                        .trim_start_matches("./")
                        .to_string();
                    if !old_path.is_empty() && !files.contains(&old_path) {
                        files.push(old_path);
                    }
                }
            }
        }
    }
    files
}

fn collect_dirty_files(wt_dir: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git")
        .current_dir(wt_dir)
        .args(["status", "--porcelain=v1", "-z", "-unormal"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_porcelain_z(&out.stdout, false)
}

fn collect_discard_targets(wt_dir: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git")
        .current_dir(wt_dir)
        .args(["status", "--porcelain=v1", "-z", "-uall"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_porcelain_z(&out.stdout, true)
        .into_iter()
        .filter(|rel| {
            let trimmed = rel.trim_end_matches('/');
            if trimmed == ".worktrees" || trimmed.starts_with(".worktrees/") {
                return false;
            }
            let full = wt_dir.join(trimmed);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if !meta.file_type().is_symlink()
                    && meta.is_dir()
                    && contains_nested_git_metadata(&full)
                {
                    return false;
                }
            }
            true
        })
        .collect()
}

fn contains_nested_git_metadata(dir: &Path) -> bool {
    for entry in walkdir::WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name == ".git" || name == ".worktrees" {
                return true;
            }
        }
    }
    false
}

fn detect_default_branch(main_dir: &Path) -> Option<String> {
    for cand in ["main", "master"] {
        let ok = Command::new("git")
            .current_dir(main_dir)
            .args(["rev-parse", "--verify", "--quiet", cand])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return Some(cand.into());
        }
    }
    None
}

fn is_head_merged_into(wt_dir: &Path, default_branch: &str) -> bool {
    Command::new("git")
        .current_dir(wt_dir)
        .args(["merge-base", "--is-ancestor", "HEAD", default_branch])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn last_commit_epoch(wt_dir: &Path) -> Option<i64> {
    let out = Command::new("git")
        .current_dir(wt_dir)
        .args(["log", "-1", "--format=%ct"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<i64>().ok()
}

fn measure_worktree_bloat_bytes(wt_dir: &Path) -> u64 {
    let mut total = 0u64;
    for sub in ["target", "node_modules", ".venv", ".next", "dist"] {
        let p = wt_dir.join(sub);
        if !p.is_dir() {
            continue;
        }
        // Prefer native `du -sk` for fast size accounting on large Rust `target/` or `node_modules/`.
        if let Ok(out) = Command::new("du").args(["-sk"]).arg(&p).output() {
            if out.status.success() {
                if let Some(kb) = String::from_utf8_lossy(&out.stdout)
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    total = total.saturating_add(kb.saturating_mul(1024));
                    continue;
                }
            }
        }
        total = total.saturating_add(crate::cleaner::dir_size(&p).0);
    }
    total
}

/// Match a session or port path to the LONGEST matching worktree root (handles nested `.claude/worktrees/<wt>`).
fn longest_matching_worktree_idx(target_path: &str, wt_roots: &[PathBuf]) -> Option<usize> {
    let trimmed = target_path.trim();
    if trimmed.is_empty() || trimmed == "unknown" {
        return None;
    }
    let canon = canonical_path_buf(Path::new(trimmed));
    let mut best: Option<(usize, usize)> = None;
    for (idx, root) in wt_roots.iter().enumerate() {
        if canon == *root || canon.starts_with(root) {
            let depth = root.as_os_str().len();
            if best.is_none_or(|(_, best_len)| depth > best_len) {
                best = Some((idx, depth));
            }
        }
    }
    best.map(|(i, _)| i)
}

/// Scan parallel Git worktrees across all discovered projects, active coding-agent sessions,
/// and listening dev ports — surfacing live cross-worktree file collisions, semantic 1-hop
/// dependency collisions, missing `.env` files, and optional cache bloat sizing.
pub fn scan_worktrees(extra_dirs: &[PathBuf], include_bloat: bool) -> WorktreeRadarReport {
    let sessions_rep = scan_live_sessions_cached(90, Duration::from_secs(10));
    let ports = scan_ports(true).unwrap_or_default();
    let mut candidate_roots = discover_project_roots(extra_dirs);
    if let Ok(cwd) = std::env::current_dir() {
        candidate_roots.push(cwd);
    }
    for s in &sessions_rep.sessions {
        if !s.project_path.is_empty() && s.project_path != "unknown" {
            candidate_roots.push(PathBuf::from(&s.project_path));
        }
    }
    for p in &ports {
        if let Some(ref c) = p.cwd {
            candidate_roots.push(PathBuf::from(c));
        }
    }
    scan_worktrees_from_inputs(
        &candidate_roots,
        &sessions_rep.sessions,
        &ports,
        include_bloat,
        Utc::now(),
    )
}

pub(crate) fn scan_worktrees_from_inputs(
    candidate_roots: &[PathBuf],
    sessions: &[LiveAgentSession],
    ports: &[PortEntry],
    include_bloat: bool,
    now: DateTime<Utc>,
) -> WorktreeRadarReport {
    // 1. Deduplicate Git repos by canonicalized `--git-common-dir`
    let mut unique_repos: HashMap<PathBuf, PathBuf> = HashMap::new();
    for raw in candidate_roots {
        if !raw.is_dir() {
            continue;
        }
        if let Some(common) = git_common_dir(raw) {
            unique_repos
                .entry(common)
                .or_insert_with(|| canonical_path_buf(raw));
        }
    }

    let mut repo_groups: Vec<WorktreeRepoGroup> = Vec::new();
    let mut all_collisions: Vec<WorktreeCollision> = Vec::new();
    let mut total_worktrees = 0usize;
    let mut missing_env_count = 0usize;
    let mut prunable_count = 0usize;
    let mut total_bloat_bytes = 0u64;

    let repo_list: Vec<(PathBuf, PathBuf)> = unique_repos.into_iter().collect();

    for (common_dir, sample_dir) in repo_list {
        let porcelain = list_porcelain_worktrees(&sample_dir);
        if porcelain.is_empty() {
            continue;
        }
        let main_path = porcelain[0].path.clone();
        let repo_name = main_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repo")
            .to_string();
        let default_branch = detect_default_branch(&main_path);

        // Identify `.env` / `.env.local` present in main worktree to detect missing env in linked worktrees
        let main_env_files: Vec<&'static str> = [".env", ".env.local"]
            .into_iter()
            .filter(|f| main_path.join(f).is_file())
            .collect();

        let wt_roots: Vec<PathBuf> = porcelain.iter().map(|w| w.path.clone()).collect();

        // Map sessions & ports to exact worktree via longest-prefix canonical matching
        let mut sessions_by_wt: HashMap<usize, Vec<WorktreeSessionBadge>> = HashMap::new();
        for s in sessions {
            if let Some(idx) = longest_matching_worktree_idx(&s.project_path, &wt_roots) {
                sessions_by_wt
                    .entry(idx)
                    .or_default()
                    .push(WorktreeSessionBadge {
                        id: s.id.clone(),
                        agent_id: s.agent_id.clone(),
                        agent_name: s.agent_name.clone(),
                        state: s.state.clone(),
                        pid: s.pid,
                        last_tool: s.last_tool.clone(),
                        session_cost_usd: s.session_cost_usd,
                    });
            }
        }
        let mut ports_by_wt: HashMap<usize, Vec<WorktreePortBadge>> = HashMap::new();
        for p in ports {
            if let Some(ref c) = p.cwd {
                if let Some(idx) = longest_matching_worktree_idx(c, &wt_roots) {
                    ports_by_wt.entry(idx).or_default().push(WorktreePortBadge {
                        port: p.port,
                        framework: p.framework.clone(),
                        pid: p.pid,
                        memory_bytes: p.memory_bytes,
                    });
                }
            }
        }

        // Parallel per-worktree inspection (dirty files, merge status, last commit, optional bloat)
        let per_wt_data: Vec<(Vec<String>, bool, Option<i64>, u64)> = std::thread::scope(|s| {
            let handles: Vec<_> = porcelain
                .iter()
                .enumerate()
                .map(|(idx, wt)| {
                    let def_br = default_branch.as_deref();
                    s.spawn(move || {
                        if !wt.path.is_dir() {
                            return (Vec::new(), false, None, 0u64);
                        }
                        let dirty = collect_dirty_files(&wt.path);
                        let merged = if idx == 0 {
                            false
                        } else {
                            def_br
                                .map(|b| is_head_merged_into(&wt.path, b))
                                .unwrap_or(false)
                        };
                        let last_ts = last_commit_epoch(&wt.path);
                        let bloat = if include_bloat {
                            measure_worktree_bloat_bytes(&wt.path)
                        } else {
                            0
                        };
                        (dirty, merged, last_ts, bloat)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|_| (Vec::new(), false, None, 0)))
                .collect()
        });

        let mut worktrees: Vec<WorktreeItem> = Vec::with_capacity(porcelain.len());
        let mut repo_bloat = 0u64;

        for (idx, (wt, (dirty_files, is_merged, last_ts, bloat_bytes))) in
            porcelain.iter().zip(per_wt_data).enumerate()
        {
            let is_main = idx == 0;
            let name = wt
                .path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("worktree")
                .to_string();
            let active_sessions = sessions_by_wt.remove(&idx).unwrap_or_default();
            let active_ports = ports_by_wt.remove(&idx).unwrap_or_default();
            let missing_env_files: Vec<String> = if is_main || !wt.path.is_dir() {
                Vec::new()
            } else {
                main_env_files
                    .iter()
                    .filter(|f| !wt.path.join(f).is_file())
                    .map(|f| (*f).to_string())
                    .collect()
            };
            if !missing_env_files.is_empty() {
                missing_env_count += 1;
            }
            let last_commit_at = last_ts
                .and_then(|secs| DateTime::from_timestamp(secs, 0))
                .map(|dt| dt.to_rfc3339());
            let idle_days = last_ts
                .map(|secs| (now.timestamp() - secs).max(0) / 86_400)
                .unwrap_or(0);
            let is_stale_clean = !is_main && dirty_files.is_empty() && idle_days >= 14;
            let has_live_agent = active_sessions
                .iter()
                .any(|s| s.pid.is_some() || matches!(s.state.as_str(), "working" | "waiting_approval"));

            let prune_block_reason = if is_main {
                Some("主工作区不可移除".into())
            } else if wt.is_locked {
                Some("工作区已锁定 (locked)".into())
            } else if has_live_agent {
                Some("存在活跃 Coding Agent 会话".into())
            } else if !active_ports.is_empty() {
                Some(format!("存在 {} 个监听中的开发端口", active_ports.len()))
            } else if !dirty_files.is_empty() {
                Some(format!("存在 {} 个未提交改动", dirty_files.len()))
            } else {
                None
            };
            let safe_to_prune = prune_block_reason.is_none() && (wt.is_prunable || is_merged || is_stale_clean);
            if safe_to_prune {
                prunable_count += 1;
            }
            repo_bloat = repo_bloat.saturating_add(bloat_bytes);
            total_bloat_bytes = total_bloat_bytes.saturating_add(bloat_bytes);
            total_worktrees += 1;

            worktrees.push(WorktreeItem {
                path: wt.path.display().to_string(),
                name,
                branch: if wt.branch.is_empty() {
                    "(detached)".into()
                } else {
                    wt.branch.clone()
                },
                head_short: wt.head.chars().take(8).collect(),
                is_main,
                is_detached: wt.is_detached,
                is_locked: wt.is_locked,
                is_prunable: wt.is_prunable,
                is_merged,
                is_stale_clean,
                dirty_count: dirty_files.len(),
                dirty_files,
                missing_env_files,
                bloat_bytes,
                last_commit_at,
                active_sessions,
                active_ports,
                safe_to_prune,
                prune_block_reason,
            });
        }

        // 2. Cross-worktree file collision radar (exact same file + optional 1-hop semantic dependency collision)
        let mut repo_collisions: Vec<WorktreeCollision> = Vec::new();
        if worktrees.len() >= 2 {
            let mut file_owners: HashMap<String, Vec<usize>> = HashMap::new();
            for (idx, wt) in worktrees.iter().enumerate() {
                for f in &wt.dirty_files {
                    file_owners.entry(f.clone()).or_default().push(idx);
                }
            }
            let mut exact_collided_pairs: HashSet<(usize, usize, String)> = HashSet::new();
            for (file_path, idxs) in &file_owners {
                if idxs.len() < 2 {
                    continue;
                }
                let active_wt_count = idxs
                    .iter()
                    .filter(|&&i| {
                        worktrees[i].active_sessions.iter().any(|s| {
                            matches!(s.state.as_str(), "working" | "waiting_approval")
                                || s.pid.is_some()
                        })
                    })
                    .count();
                let severity = if active_wt_count >= 2 {
                    "critical"
                } else if active_wt_count >= 1 {
                    "high"
                } else {
                    "medium"
                };
                let wt_labels: Vec<String> = idxs
                    .iter()
                    .map(|&i| format!("{} ({})", worktrees[i].name, worktrees[i].branch))
                    .collect();
                let mut agents: Vec<String> = Vec::new();
                for &i in idxs {
                    for s in &worktrees[i].active_sessions {
                        let lbl = format!("{}@{}", s.agent_name, worktrees[i].branch);
                        if !agents.contains(&lbl) {
                            agents.push(lbl);
                        }
                    }
                }
                for a in 0..idxs.len() {
                    for b in (a + 1)..idxs.len() {
                        exact_collided_pairs.insert((idxs[a], idxs[b], file_path.clone()));
                    }
                }
                let detail = format!(
                    "{} 同时修改了 `{file_path}`{}",
                    wt_labels.join(" 与 "),
                    if active_wt_count >= 2 {
                        "，多 Agent 并行写入存在极高合并冲突风险"
                    } else if active_wt_count == 1 {
                        "，含活跃 Agent 正在编辑"
                    } else {
                        ""
                    }
                );
                repo_collisions.push(WorktreeCollision {
                    repo_name: repo_name.clone(),
                    repo_common_dir: common_dir.display().to_string(),
                    severity: severity.into(),
                    kind: "same_file".into(),
                    file_path: file_path.clone(),
                    related_file_path: None,
                    worktrees: wt_labels,
                    agents,
                    detail,
                });
            }

            // Semantic 1-hop dependency collision using cached project code graph (zero extra disk I/O)
            for i in 0..worktrees.len() {
                let active_i = worktrees[i]
                    .active_sessions
                    .iter()
                    .any(|s| matches!(s.state.as_str(), "working" | "waiting_approval") || s.pid.is_some());
                if !active_i || worktrees[i].dirty_files.is_empty() {
                    continue;
                }
                for j in (i + 1)..worktrees.len() {
                    let active_j = worktrees[j].active_sessions.iter().any(|s| {
                        matches!(s.state.as_str(), "working" | "waiting_approval") || s.pid.is_some()
                    });
                    if !active_j || worktrees[j].dirty_files.is_empty() {
                        continue;
                    }
                    if let Some((fa, fb)) = crate::memory_graph::find_direct_dependency_pair(
                        &main_path,
                        &worktrees[i].dirty_files,
                        &worktrees[j].dirty_files,
                    ) {
                        let wt_labels = vec![
                            format!("{} ({})", worktrees[i].name, worktrees[i].branch),
                            format!("{} ({})", worktrees[j].name, worktrees[j].branch),
                        ];
                        let agents: Vec<String> = worktrees[i]
                            .active_sessions
                            .iter()
                            .chain(worktrees[j].active_sessions.iter())
                            .map(|s| s.agent_name.clone())
                            .collect();
                        repo_collisions.push(WorktreeCollision {
                            repo_name: repo_name.clone(),
                            repo_common_dir: common_dir.display().to_string(),
                            severity: "high".into(),
                            kind: "semantic_dependency".into(),
                            file_path: fa.clone(),
                            related_file_path: Some(fb.clone()),
                            worktrees: wt_labels,
                            agents,
                            detail: format!(
                                "跨 Worktree 耦合修改：`{fa}` 与 `{fb}` 存在直接 1 跳依赖关系"
                            ),
                        });
                    }
                }
            }
        }

        repo_collisions.sort_by_key(|c| match c.severity.as_str() {
            "critical" => 0u8,
            "high" => 1u8,
            _ => 2u8,
        });
        all_collisions.extend(repo_collisions.clone());

        repo_groups.push(WorktreeRepoGroup {
            repo_name,
            common_dir: common_dir.display().to_string(),
            main_worktree_path: main_path.display().to_string(),
            worktrees,
            collisions: repo_collisions,
            total_bloat_bytes: repo_bloat,
        });
    }

    // Sort repos: colliding / multi-worktree repos first, then alphabetically
    repo_groups.sort_by(|a, b| {
        b.collisions
            .len()
            .cmp(&a.collisions.len())
            .then(b.worktrees.len().cmp(&a.worktrees.len()))
            .then(a.repo_name.cmp(&b.repo_name))
    });
    all_collisions.sort_by_key(|c| match c.severity.as_str() {
        "critical" => 0u8,
        "high" => 1u8,
        _ => 2u8,
    });

    let multi_worktree_repos = repo_groups.iter().filter(|r| r.worktrees.len() >= 2).count();
    let critical_collisions = all_collisions
        .iter()
        .filter(|c| c.severity == "critical")
        .count();

    WorktreeRadarReport {
        generated_at: now,
        total_repos: repo_groups.len(),
        multi_worktree_repos,
        total_worktrees,
        collision_count: all_collisions.len(),
        critical_collisions,
        missing_env_count,
        prunable_count,
        total_bloat_bytes,
        repos: repo_groups,
        collisions: all_collisions,
    }
}

/// Safely remove a linked Git worktree via `git worktree remove` + `git worktree prune`.
/// Always refuses main worktrees; refuses locked, dirty, active-agent, or live-port worktrees unless `force == true`.
pub fn prune_worktree(
    worktree_path: &str,
    force: bool,
    dry_run: bool,
) -> Result<WorktreePruneResult> {
    let raw_target = PathBuf::from(worktree_path.trim());
    let target = canonical_path_buf(&raw_target);
    let target_exists = target.exists();
    let extra_roots: Vec<PathBuf> = if target_exists {
        vec![target.clone()]
    } else {
        raw_target
            .parent()
            .filter(|p| p.exists())
            .map(|p| vec![p.to_path_buf()])
            .unwrap_or_default()
    };
    let report = scan_worktrees(&extra_roots, false);
    let target_str = target.display().to_string();
    let raw_str = raw_target.display().to_string();

    let found = report.repos.iter().find_map(|repo| {
        repo.worktrees
            .iter()
            .find(|w| w.path == target_str || w.path == raw_str)
            .map(|w| (repo.main_worktree_path.clone(), w.clone()))
    });

    let Some((main_path, wt)) = found else {
        return Err(CageError::NotFound(if !target_exists {
            format!("工作区路径不存在且未登记为可清理的 Git Worktree：{target_str}")
        } else {
            format!("未识别为有效的 Git Worktree：{target_str}")
        }));
    };
    if wt.is_main {
        return Err(CageError::SafetyBlocked(
            "拒绝移除 Git 主工作区（仅允许清理派生的 linked worktree）".into(),
        ));
    }
    if !force {
        if let Some(reason) = wt.prune_block_reason {
            return Err(CageError::SafetyBlocked(format!(
                "已拒绝清理 worktree `{}`：{reason}（如确认强制移除请传 --force）",
                wt.name
            )));
        }
    }

    if dry_run {
        return Ok(WorktreePruneResult {
            ok: true,
            path: wt.path.clone(),
            dry_run: true,
            message: format!("[预览] 将移除 linked worktree `{}` ({})", wt.name, wt.branch),
        });
    }

    if !target_exists || wt.is_prunable {
        let prune_out = Command::new("git")
            .current_dir(&main_path)
            .args(["worktree", "prune"])
            .output()?;
        if !prune_out.status.success() {
            return Err(CageError::Command(format!(
                "git worktree prune 失败：{}",
                String::from_utf8_lossy(&prune_out.stderr).trim()
            )));
        }
        return Ok(WorktreePruneResult {
            ok: true,
            path: wt.path,
            dry_run: false,
            message: format!("已清理失效的 linked worktree `{}` ({})", wt.name, wt.branch),
        });
    }

    let mut args = vec!["worktree", "remove"];
    if force {
        args.push("--force");
    }
    args.push(&target_str);

    let out = Command::new("git")
        .current_dir(&main_path)
        .args(&args)
        .output()?;
    if !out.status.success() {
        return Err(CageError::Command(format!(
            "移除 worktree 失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let _ = Command::new("git")
        .current_dir(&main_path)
        .args(["worktree", "prune"])
        .output();

    Ok(WorktreePruneResult {
        ok: true,
        path: target_str,
        dry_run: false,
        message: format!("已清理 linked worktree `{}` ({})", wt.name, wt.branch),
    })
}

// ---------------------------------------------------------------------------
// W4-F1: Worktree Diff Review, Pre-Commit Gate & Safe Discard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeDiffFile {
    pub path: String,
    pub status: String, // "M" | "A" | "D" | "R" | "U"
    pub additions: usize,
    pub deletions: usize,
    pub is_binary: bool,
    pub truncated: bool,
    pub patch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeDiffReport {
    pub worktree_path: String,
    pub branch: String,
    pub base_ref: String,
    pub total_files: usize,
    pub total_additions: usize,
    pub total_deletions: usize,
    pub truncated_total: bool,
    pub files: Vec<WorktreeDiffFile>,
    pub secret_scan: crate::git_gate::StagedSecretsReport,
    pub diff_impact: Option<crate::memory_graph::GitDiffImpactReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeCommitResult {
    pub ok: bool,
    pub worktree_path: String,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub gate_report: crate::git_gate::PreCommitGateReport,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeDiscardResult {
    pub ok: bool,
    pub worktree_path: String,
    pub dry_run: bool,
    pub discarded_files: Vec<String>,
    #[serde(default)]
    pub safety_checkpoint_id: Option<String>,
    pub message: String,
}

const MAX_DIFF_FILE_BYTES: usize = 64 * 1024;
const MAX_DIFF_TOTAL_BYTES: usize = 256 * 1024;
const MAX_DIFF_FILES: usize = 200;

fn validate_git_ref(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CageError::SafetyBlocked("Git 引用不能为空".into()));
    }
    if trimmed.starts_with('-')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CageError::SafetyBlocked(format!(
            "非法的 Git 引用名称：`{trimmed}`"
        )));
    }
    Ok(trimmed.to_string())
}

fn sanitize_diff_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if c.is_control() && c != '\n' && c != '\t' {
            continue;
        }
        out.push(c);
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn ensure_valid_git_worktree(worktree_path: &str) -> Result<PathBuf> {
    let raw = Path::new(worktree_path);
    if !raw.is_dir() {
        return Err(CageError::NotFound(format!(
            "工作区目录不存在：{}",
            raw.display()
        )));
    }
    let canon = fs::canonicalize(raw)?;
    let out = Command::new("git")
        .current_dir(&canon)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()?;
    if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != "true" {
        return Err(CageError::NotFound(format!(
            "目录不是有效的 Git 工作区：{}",
            canon.display()
        )));
    }
    let top_out = Command::new("git")
        .current_dir(&canon)
        .args(["rev-parse", "--show-toplevel"])
        .output()?;
    let toplevel = String::from_utf8_lossy(&top_out.stdout).trim().to_string();
    if !top_out.status.success() || toplevel.is_empty() {
        return Err(CageError::NotFound(format!(
            "无法解析 Git 工作区根目录：{}",
            canon.display()
        )));
    }
    Ok(fs::canonicalize(PathBuf::from(toplevel))?)
}

fn current_worktree_branch(wt_canon: &Path) -> String {
    let out = Command::new("git")
        .current_dir(wt_canon)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let b = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if b.is_empty() {
                "(detached)".into()
            } else {
                b
            }
        }
        _ => "(unborn)".into(),
    }
}

fn count_patch_add_del(patch: &str) -> (usize, usize) {
    let mut add = 0usize;
    let mut del = 0usize;
    for line in patch.lines() {
        if line.starts_with("+++ ") || line.starts_with("--- ") {
            continue;
        }
        if line.starts_with('+') {
            add += 1;
        } else if line.starts_with('-') {
            del += 1;
        }
    }
    (add, del)
}

pub fn inspect_worktree_diff(
    worktree_path: &str,
    base_ref: Option<&str>,
    include_untracked: bool,
) -> Result<WorktreeDiffReport> {
    let wt_canon = ensure_valid_git_worktree(worktree_path)?;
    let wt_str = wt_canon.display().to_string();
    let branch = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&current_worktree_branch(
        &wt_canon,
    )));

    let validated_base = match base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => Some(validate_git_ref(r)?),
        None => None,
    };

    let has_head = Command::new("git")
        .current_dir(&wt_canon)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let eff_base = if let Some(ref b) = validated_base {
        b.clone()
    } else if has_head {
        "HEAD".to_string()
    } else {
        "(unborn)".to_string()
    };

    // Collect changed tracked files (status + path)
    let mut tracked_entries: Vec<(String, String)> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    fn parse_diff_name_status_z(
        stdout: &[u8],
        tracked_entries: &mut Vec<(String, String)>,
        seen_paths: &mut HashSet<String>,
    ) {
        let mut iter = stdout.split(|&b| b == 0);
        while let Some(st_bytes) = iter.next() {
            if st_bytes.is_empty() {
                continue;
            }
            let st_str = String::from_utf8_lossy(st_bytes);
            let st_char = st_str.chars().next().unwrap_or('M');
            let status = match st_char {
                'A' => "A",
                'D' => "D",
                'R' => "R",
                _ => "M",
            }
            .to_string();
            let path = if st_char == 'R' || st_char == 'C' {
                let _old = iter.next();
                let Some(new_bytes) = iter.next() else {
                    break;
                };
                String::from_utf8_lossy(new_bytes).into_owned()
            } else {
                let Some(p_bytes) = iter.next() else {
                    break;
                };
                String::from_utf8_lossy(p_bytes).into_owned()
            };
            if !path.is_empty() && seen_paths.insert(path.clone()) {
                tracked_entries.push((status, path));
            }
        }
    }

    if validated_base.is_some() || has_head {
        let ns_out = Command::new("git")
            .current_dir(&wt_canon)
            .args([
                "diff",
                "--name-status",
                "-M",
                "-z",
                &eff_base,
                "--",
            ])
            .output()?;
        if !ns_out.status.success() {
            return Err(CageError::Command(format!(
                "读取工作区 diff 列表失败：{}",
                String::from_utf8_lossy(&ns_out.stderr).trim()
            )));
        }
        parse_diff_name_status_z(&ns_out.stdout, &mut tracked_entries, &mut seen_paths);
    } else {
        for extra_flag in [Some("--cached"), None] {
            let mut args = vec!["diff"];
            if let Some(f) = extra_flag {
                args.push(f);
            }
            args.extend(["--name-status", "-M", "-z", "--"]);
            let ns_out = Command::new("git").current_dir(&wt_canon).args(&args).output()?;
            if ns_out.status.success() {
                parse_diff_name_status_z(&ns_out.stdout, &mut tracked_entries, &mut seen_paths);
            }
        }
    }

    let mut untracked_files: Vec<String> = Vec::new();
    if include_untracked {
        let u_out = Command::new("git")
            .current_dir(&wt_canon)
            .args([
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ])
            .output()?;
        if u_out.status.success() {
            for p_bytes in u_out.stdout.split(|&b| b == 0) {
                if p_bytes.is_empty() {
                    continue;
                }
                let p = String::from_utf8_lossy(p_bytes).into_owned();
                if !p.is_empty() && seen_paths.insert(p.clone()) {
                    untracked_files.push(p);
                }
            }
        }
    }

    let changed_paths: Vec<String> = tracked_entries.iter().map(|(_, p)| p.clone()).collect();
    let total_files = tracked_entries.len() + untracked_files.len();

    let mut files: Vec<WorktreeDiffFile> = Vec::new();
    let mut total_additions = 0usize;
    let mut total_deletions = 0usize;
    let mut total_bytes = 0usize;
    let mut truncated_total = false;

    for (status, rel_path) in tracked_entries.into_iter().take(MAX_DIFF_FILES) {
        let mut raw_patch = String::new();
        if validated_base.is_some() || has_head {
            let out = Command::new("git")
                .current_dir(&wt_canon)
                .args([
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    "-M",
                    &eff_base,
                    "--",
                    &rel_path,
                ])
                .output()?;
            raw_patch = String::from_utf8_lossy(&out.stdout).into_owned();
        } else {
            let out_cached = Command::new("git")
                .current_dir(&wt_canon)
                .args([
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "--cached",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    "-M",
                    "--",
                    &rel_path,
                ])
                .output()?;
            let out_wt = Command::new("git")
                .current_dir(&wt_canon)
                .args([
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    "-M",
                    "--",
                    &rel_path,
                ])
                .output()?;
            raw_patch.push_str(&String::from_utf8_lossy(&out_cached.stdout));
            raw_patch.push_str(&String::from_utf8_lossy(&out_wt.stdout));
        }

        let is_binary = raw_patch.contains("\nBinary files ")
            || raw_patch.starts_with("Binary files ")
            || raw_patch.contains("\nGIT binary patch")
            || raw_patch.as_bytes()[..raw_patch.len().min(8192)].contains(&0);

        let display_path = sanitize_diff_text(&rel_path);
        if is_binary {
            files.push(WorktreeDiffFile {
                path: display_path,
                status,
                additions: 0,
                deletions: 0,
                is_binary: true,
                truncated: false,
                patch: String::new(),
            });
            continue;
        }

        let clean = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&raw_patch));
        let (add, del) = count_patch_add_del(&clean);
        total_additions += add;
        total_deletions += del;

        let remaining = MAX_DIFF_TOTAL_BYTES.saturating_sub(total_bytes);
        let cap = MAX_DIFF_FILE_BYTES.min(remaining);
        let (patch, mut truncated) = truncate_utf8_bytes(&clean, cap);
        if clean.len() > remaining {
            truncated_total = true;
            truncated = true;
        }
        total_bytes = total_bytes.saturating_add(patch.len());

        files.push(WorktreeDiffFile {
            path: display_path,
            status,
            additions: add,
            deletions: del,
            is_binary: false,
            truncated,
            patch,
        });
    }

    let remaining_slots = MAX_DIFF_FILES.saturating_sub(files.len());
    for rel_path in untracked_files.iter().take(remaining_slots) {
        let full = wt_canon.join(rel_path);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let display_path = sanitize_diff_text(rel_path);
        const MAX_UNTRACKED_READ: u64 = 256 * 1024;
        let file_exceeded_cap = meta.len() > MAX_UNTRACKED_READ;
        let mut bytes = Vec::with_capacity(meta.len().min(MAX_UNTRACKED_READ) as usize);
        if let Ok(f) = fs::File::open(&full) {
            use std::io::Read;
            let _ = f.take(MAX_UNTRACKED_READ).read_to_end(&mut bytes);
        }
        let is_binary = bytes[..bytes.len().min(8192)].contains(&0);
        if is_binary {
            files.push(WorktreeDiffFile {
                path: display_path,
                status: "U".into(),
                additions: 0,
                deletions: 0,
                is_binary: true,
                truncated: false,
                patch: String::new(),
            });
            continue;
        }
        let text =
            crate::guard::redact_secrets_in_text(&sanitize_diff_text(&String::from_utf8_lossy(&bytes)));
        let lines: Vec<&str> = text.lines().collect();
        let line_count = lines.len().max(1);
        total_additions += lines.len();

        let header_path = crate::guard::redact_secrets_in_text(&display_path);
        let mut synth = format!(
            "--- /dev/null\n+++ b/{header_path}\n@@ -0,0 +1,{line_count} @@\n"
        );
        for l in &lines {
            synth.push('+');
            synth.push_str(l);
            synth.push('\n');
        }
        let remaining = MAX_DIFF_TOTAL_BYTES.saturating_sub(total_bytes);
        let cap = MAX_DIFF_FILE_BYTES.min(remaining);
        let (patch, mut truncated) = truncate_utf8_bytes(&synth, cap);
        if file_exceeded_cap || synth.len() > remaining {
            truncated_total = true;
            truncated = true;
        }
        total_bytes = total_bytes.saturating_add(patch.len());

        files.push(WorktreeDiffFile {
            path: display_path,
            status: "U".into(),
            additions: lines.len(),
            deletions: 0,
            is_binary: false,
            truncated,
            patch,
        });
    }

    if total_files > MAX_DIFF_FILES {
        truncated_total = true;
    }

    let mut secret_scan = crate::git_gate::scan_working_tree_secrets(
        &wt_canon,
        validated_base.as_deref(),
        &changed_paths,
        &untracked_files,
    )?;
    secret_scan.repo_path = crate::guard::redact_secrets_in_text(&secret_scan.repo_path);
    secret_scan.mode = crate::guard::redact_secrets_in_text(&secret_scan.mode);
    for finding in &mut secret_scan.findings {
        finding.file = crate::guard::redact_secrets_in_text(&finding.file);
    }

    let mut diff_impact = crate::memory_graph::analyze_git_diff_impact_with_options(
        &wt_str,
        validated_base.as_deref(),
        false,
    )
    .ok();
    if let Some(ref mut impact) = diff_impact {
        impact.base_ref = crate::guard::redact_secrets_in_text(&impact.base_ref);
        impact.risk_summary = crate::guard::redact_secrets_in_text(&impact.risk_summary);
        for rf in &mut impact.related_facts {
            rf.title = crate::guard::redact_secrets_in_text(&rf.title);
            rf.source_label = crate::guard::redact_secrets_in_text(&rf.source_label);
        }
        for hint in &mut impact.stale_doc_hints {
            hint.doc_path = crate::guard::redact_secrets_in_text(&hint.doc_path);
            hint.reason = crate::guard::redact_secrets_in_text(&hint.reason);
        }
    }

    let eff_base = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&eff_base));

    Ok(WorktreeDiffReport {
        worktree_path: wt_str,
        branch,
        base_ref: eff_base,
        total_files,
        total_additions,
        total_deletions,
        truncated_total,
        files,
        secret_scan,
        diff_impact,
    })
}

pub fn commit_worktree(
    worktree_path: &str,
    message: &str,
    stage_all: bool,
    bypass_gate: bool,
) -> Result<WorktreeCommitResult> {
    let wt_canon = ensure_valid_git_worktree(worktree_path)?;
    let wt_str = wt_canon.display().to_string();
    let branch = crate::guard::redact_secrets_in_text(&sanitize_diff_text(&current_worktree_branch(
        &wt_canon,
    )));

    let msg = message.trim();
    if msg.is_empty() || msg.contains('\0') {
        return Err(CageError::SafetyBlocked(
            "提交说明不能为空或包含空字符".into(),
        ));
    }

    if stage_all {
        let add_out = Command::new("git")
            .current_dir(&wt_canon)
            .args(["add", "-A"])
            .output()?;
        if !add_out.status.success() {
            return Err(CageError::Command(format!(
                "暂存工作区变更失败：{}",
                String::from_utf8_lossy(&add_out.stderr).trim()
            )));
        }
    }

    let gate_report = if !bypass_gate {
        let report = crate::git_gate::run_pre_commit_gate(&wt_str, false)?;
        if !report.passed {
            if stage_all {
                // Restore index cleanly so blocked commits don't leave everything staged behind.
                let _ = Command::new("git")
                    .current_dir(&wt_canon)
                    .args(["reset", "--quiet"])
                    .output();
            }
            let reason = if report.blocked_reasons.is_empty() {
                "预检未通过，已拦截提交".into()
            } else {
                report.blocked_reasons.join("；")
            };
            return Ok(WorktreeCommitResult {
                ok: false,
                worktree_path: wt_str,
                branch,
                commit_sha: None,
                gate_report: report,
                message: reason,
            });
        }
        report
    } else {
        let secrets = crate::git_gate::scan_git_diff_secrets(&wt_str, true, None).unwrap_or(
            crate::git_gate::StagedSecretsReport {
                repo_path: wt_str.clone(),
                mode: "staged".into(),
                scanned_files: 0,
                skipped_ignored_files: 0,
                findings: vec![],
            },
        );
        crate::git_gate::PreCommitGateReport {
            repo_path: wt_str.clone(),
            passed: true,
            blocked_reasons: vec![],
            warnings: vec!["已显式跳过预检拦截 (--bypass-gate)".into()],
            secret_findings: secrets.findings,
            critical_trust_findings: vec![],
            broken_memory_refs: vec![],
            latency_ms: 0,
        }
    };

    // Check if there are staged changes
    let has_staged = Command::new("git")
        .current_dir(&wt_canon)
        .args(["diff", "--cached", "--quiet"])
        .status()
        .map(|s| !s.success())
        .unwrap_or(true);
    if !has_staged {
        return Ok(WorktreeCommitResult {
            ok: false,
            worktree_path: wt_str,
            branch,
            commit_sha: None,
            gate_report,
            message: "暂存区没有可提交的变更".into(),
        });
    }

    let commit_out = Command::new("git")
        .current_dir(&wt_canon)
        .args(["commit", "-m", msg])
        .output()?;
    if !commit_out.status.success() {
        return Err(CageError::Command(format!(
            "Git 提交失败：{}",
            String::from_utf8_lossy(&commit_out.stderr).trim()
        )));
    }

    let sha_out = Command::new("git")
        .current_dir(&wt_canon)
        .args(["rev-parse", "--short", "HEAD"])
        .output()?;
    let commit_sha = if sha_out.status.success() {
        let s = String::from_utf8_lossy(&sha_out.stdout).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    };

    Ok(WorktreeCommitResult {
        ok: true,
        worktree_path: wt_str,
        branch: branch.clone(),
        commit_sha: commit_sha.clone(),
        gate_report,
        message: format!(
            "已提交到 `{branch}`{}",
            commit_sha
                .as_ref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default()
        ),
    })
}

fn path_enters_git_metadata(wt_canon: &Path, resolved: &Path) -> bool {
    let Ok(rel) = resolved.strip_prefix(wt_canon) else {
        return false;
    };
    rel.components().any(|c| {
        matches!(
            c,
            Component::Normal(seg) if seg.to_string_lossy().eq_ignore_ascii_case(".git")
        )
    })
}

fn validate_worktree_relative_path(wt_canon: &Path, raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(CageError::SafetyBlocked(
            "文件路径不能为空或包含非法控制字符".into(),
        ));
    }
    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝使用绝对路径：`{trimmed}`"
        )));
    }
    let mut comps: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝路径越界跳转：`{trimmed}`"
                )));
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy().into_owned();
                if s.eq_ignore_ascii_case(".git") {
                    return Err(CageError::SafetyBlocked(format!(
                        "禁止丢弃或修改 `.git` 元数据目录：`{trimmed}`"
                    )));
                }
                comps.push(s);
            }
            Component::CurDir => {}
        }
    }
    if comps.is_empty() {
        return Err(CageError::SafetyBlocked("无效的目标路径".into()));
    }
    let normalized = comps.join("/");

    // Check EVERY component 0..comps.len() for symlink escapes (including final target and dangling symlinks)
    let mut cur = wt_canon.to_path_buf();
    for (idx, seg) in comps.iter().enumerate() {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                let resolved = fs::canonicalize(&cur).map_err(|_| {
                    CageError::SafetyBlocked(format!(
                        "拒绝通过悬空符号链接丢弃文件：`{normalized}`"
                    ))
                })?;
                if !resolved.starts_with(wt_canon) {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝通过越界符号链接操作：`{normalized}`"
                    )));
                }
                if idx + 1 < comps.len() && path_enters_git_metadata(wt_canon, &resolved) {
                    return Err(CageError::SafetyBlocked(format!(
                        "禁止通过符号链接操作 `.git` 元数据目录：`{normalized}`"
                    )));
                }
            }
        }
    }

    let full = wt_canon.join(&normalized);
    if let Some(parent) = full.parent() {
        if parent.exists() {
            let parent_canon = fs::canonicalize(parent)?;
            if !parent_canon.starts_with(wt_canon) {
                return Err(CageError::SafetyBlocked(format!(
                    "目标父目录越界：`{normalized}`"
                )));
            }
            if path_enters_git_metadata(wt_canon, &parent_canon) {
                return Err(CageError::SafetyBlocked(format!(
                    "禁止通过符号链接操作 `.git` 元数据目录：`{normalized}`"
                )));
            }
        }
    }

    Ok(normalized)
}

pub fn discard_worktree_changes(
    worktree_path: &str,
    files: &[String],
    dry_run: bool,
) -> Result<WorktreeDiscardResult> {
    let wt_canon = ensure_valid_git_worktree(worktree_path)?;
    let wt_str = wt_canon.display().to_string();

    let raw_targets = if files.is_empty() {
        collect_discard_targets(&wt_canon)
    } else {
        files.to_vec()
    };

    let mut validated: Vec<String> = Vec::new();
    for f in &raw_targets {
        let clean = validate_worktree_relative_path(&wt_canon, f)?;
        if !validated.contains(&clean) {
            validated.push(clean);
        }
    }

    if validated.is_empty() {
        return Ok(WorktreeDiscardResult {
            ok: true,
            worktree_path: wt_str,
            dry_run,
            discarded_files: vec![],
            safety_checkpoint_id: None,
            message: "当前工作区没有需要丢弃的变更".into(),
        });
    }

    if dry_run {
        return Ok(WorktreeDiscardResult {
            ok: true,
            worktree_path: wt_str,
            dry_run: true,
            discarded_files: validated.clone(),
            safety_checkpoint_id: None,
            message: format!("[预览] 将丢弃 {} 个文件的变更", validated.len()),
        });
    }

    // Best-effort safety shadow checkpoint before permanently discarding local changes
    let safety_checkpoint_id = crate::checkpoint::create_checkpoint(
        &wt_str,
        Some("pre-discard"),
        Some("cage"),
        true,
    )
    .ok()
    .map(|r| r.checkpoint.id);

    let has_head = Command::new("git")
        .current_dir(&wt_canon)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    for rel in &validated {
        let in_head = has_head
            && Command::new("git")
                .current_dir(&wt_canon)
                .args(["cat-file", "-e", &format!("HEAD:{rel}")])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);

        if in_head {
            let st = Command::new("git")
                .current_dir(&wt_canon)
                .args(["restore", "--source=HEAD", "--staged", "--worktree", "--", rel])
                .status()?;
            if !st.success() {
                let _ = Command::new("git")
                    .current_dir(&wt_canon)
                    .args(["reset", "-q", "HEAD", "--", rel])
                    .status();
                let out = Command::new("git")
                    .current_dir(&wt_canon)
                    .args(["checkout", "HEAD", "--", rel])
                    .output()?;
                if !out.status.success() {
                    return Err(CageError::Command(format!(
                        "恢复文件 `{rel}` 失败：{}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
            }
        } else {
            let in_index = Command::new("git")
                .current_dir(&wt_canon)
                .args(["ls-files", "--error-unmatch", "--", rel])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if in_index {
                if has_head {
                    let _ = Command::new("git")
                        .current_dir(&wt_canon)
                        .args(["reset", "-q", "HEAD", "--", rel])
                        .output();
                } else {
                    let _ = Command::new("git")
                        .current_dir(&wt_canon)
                        .args(["rm", "-f", "--cached", "--", rel])
                        .output();
                }
            }
            let full = wt_canon.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.file_type().is_symlink() {
                    fs::remove_file(&full)?;
                } else if meta.is_dir() {
                    if rel == ".worktrees"
                        || rel.starts_with(".worktrees/")
                        || contains_nested_git_metadata(&full)
                    {
                        return Err(CageError::SafetyBlocked(format!(
                            "拒绝整目录丢弃含嵌套 Git 仓库或工作区的目录：`{rel}`"
                        )));
                    }
                    let clean_out = Command::new("git")
                        .current_dir(&wt_canon)
                        .args(["clean", "-fd", "--", rel])
                        .output()?;
                    if !clean_out.status.success() {
                        return Err(CageError::Command(format!(
                            "清理未跟踪目录 `{rel}` 失败：{}",
                            String::from_utf8_lossy(&clean_out.stderr).trim()
                        )));
                    }
                } else {
                    fs::remove_file(&full)?;
                }
            }
        }
    }

    Ok(WorktreeDiscardResult {
        ok: true,
        worktree_path: wt_str,
        dry_run: false,
        discarded_files: validated.clone(),
        message: format!(
            "已丢弃 {} 个文件的变更{}",
            validated.len(),
            safety_checkpoint_id
                .as_deref()
                .map(|id| format!(" · 已保留安全快照 {id}"))
                .unwrap_or_default()
        ),
        safety_checkpoint_id,
    })
}

// ---------------------------------------------------------------------------
// W4-F2: Isolated Worktree Provisioning
// ---------------------------------------------------------------------------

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

fn validate_branch_slug(raw: &str) -> Result<String> {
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
    fs::create_dir_all(&info_dir)?;
    let exclude_path = info_dir.join("exclude");
    let mut existing = fs::read_to_string(&exclude_path).unwrap_or_default();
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
        fs::write(&exclude_path, existing)?;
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
    let Ok(raw) = fs::read_to_string(&inc_path) else {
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
        // Simple wildcard support inside root or subdirectory (e.g. `.env.*` or `config/*.local.json`)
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
            let matches = if let Some((prefix, suffix)) = file_pat.split_once('*') {
                fname.starts_with(prefix) && fname.ends_with(suffix)
            } else {
                fname == file_pat
            };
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

fn allocate_free_ephemeral_port() -> Option<u16> {
    let used: HashSet<u16> = scan_ports(false)
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.port)
        .collect();
    for port in (3001..=3999).chain(8001..=8999) {
        if used.contains(&port) {
            continue;
        }
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            drop(listener);
            return Some(port);
        }
    }
    None
}

pub fn create_agent_worktree(opts: &WorktreeCreateOptions) -> Result<WorktreeCreateResult> {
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

    fs::create_dir_all(&wt_root)?;

    let branch_exists = Command::new("git")
        .current_dir(&main_repo_canon)
        .args(["show-ref", "--verify", "--quiet", &format!("refs/heads/{branch}")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let wt_path_str = wt_path.display().to_string();
    let add_out = if branch_exists {
        Command::new("git")
            .current_dir(&main_repo_canon)
            .args(["worktree", "add", "--", &wt_path_str, &branch])
            .output()?
    } else if let Some(ref b_ref) = base_ref {
        Command::new("git")
            .current_dir(&main_repo_canon)
            .args(["worktree", "add", "-b", &branch, "--", &wt_path_str, b_ref])
            .output()?
    } else {
        Command::new("git")
            .current_dir(&main_repo_canon)
            .args(["worktree", "add", "-b", &branch, "--", &wt_path_str])
            .output()?
    };

    if !add_out.status.success() {
        return Err(CageError::Command(format!(
            "创建隔离工作区失败：{}",
            String::from_utf8_lossy(&add_out.stderr).trim()
        )));
    }

    let wt_canon = fs::canonicalize(&wt_path)?;
    if !wt_canon.starts_with(&main_repo_canon) {
        return Err(CageError::SafetyBlocked(format!(
            "隔离工作区路径越界：{}",
            wt_canon.display()
        )));
    }
    ensure_git_info_exclude(&common_dir, &[".worktrees/", ".env.cage.local"])?;

    let mut copied_env_files: Vec<String> = Vec::new();
    if opts.copy_env {
        for rel in collect_worktreeinclude_candidates(&main_repo_canon) {
            if let Ok(clean_rel) = validate_worktree_relative_path(&main_repo_canon, &rel) {
                let src = main_repo_canon.join(&clean_rel);
                let Ok(src_meta) = fs::symlink_metadata(&src) else {
                    continue;
                };
                if src_meta.file_type().is_symlink() || !src_meta.is_file() {
                    continue;
                }
                let Ok(src_canon) = fs::canonicalize(&src) else {
                    continue;
                };
                if !src_canon.starts_with(&main_repo_canon) {
                    continue;
                }
                let Ok(dst_clean_rel) = validate_worktree_relative_path(&wt_canon, &clean_rel) else {
                    continue;
                };
                let dst = wt_canon.join(&dst_clean_rel);
                if dst.exists() || fs::symlink_metadata(&dst).is_ok() {
                    continue;
                }
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&src_canon, &dst)?;
                #[cfg(unix)]
                {
                    let fname = Path::new(&dst_clean_rel)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    if fname.starts_with(".env") {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
                    }
                }
                copied_env_files.push(dst_clean_rel);
            }
        }
    }

    let mut allocated_port = None;
    if opts.allocate_port {
        if let Some(port) = allocate_free_ephemeral_port() {
            let env_cage = wt_canon.join(".env.cage.local");
            if !env_cage.exists() && fs::symlink_metadata(&env_cage).is_err() {
                use std::io::Write;
                #[cfg(unix)]
                use std::os::unix::fs::OpenOptionsExt;
                let mut fopts = fs::OpenOptions::new();
                fopts.create_new(true).write(true);
                #[cfg(unix)]
                fopts.mode(0o600);
                let mut f = fopts.open(&env_cage)?;
                writeln!(f, "PORT={port}")?;
            }
            allocated_port = Some(port);
        }
    }

    let mut linked_deps: Vec<String> = Vec::new();
    if opts.link_deps {
        for dep in ["node_modules", ".venv", "target"] {
            let src = main_repo_canon.join(dep);
            let dst = wt_canon.join(dep);
            let Ok(src_meta) = fs::symlink_metadata(&src) else {
                continue;
            };
            if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
                continue;
            }
            let Ok(src_canon) = fs::canonicalize(&src) else {
                continue;
            };
            if !src_canon.starts_with(&main_repo_canon)
                || path_enters_git_metadata(&main_repo_canon, &src_canon)
            {
                continue;
            }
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
            let _ = ensure_git_info_exclude(&common_dir, &dep_refs);
        }
    }

    let wt_canon_str = wt_canon.display().to_string();
    let repo_trust = crate::skills_guard::audit_repo_trust(&wt_canon_str)?;

    Ok(WorktreeCreateResult {
        ok: true,
        repo_path: main_repo_canon.display().to_string(),
        worktree_path: wt_canon_str.clone(),
        branch: branch.clone(),
        copied_env_files,
        linked_deps,
        allocated_port,
        repo_trust,
        launched_terminal: None,
        message: format!("已创建隔离工作区 `{branch}` ({wt_canon_str})"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_nested_worktree_sessions_file_collisions_missing_env_and_safe_prune() {
        let base = std::env::temp_dir().join(format!("cage_wt_radar_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let main_repo = base.join("app");
        let nested_wt = main_repo.join(".claude/worktrees/feat-auth");
        let clean_wt = base.join("app-clean-wt");
        fs::create_dir_all(main_repo.join("src")).unwrap();

        let git = |dir: &Path, args: &[&str]| {
            let st = Command::new("git")
                .current_dir(dir)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} in {} failed", dir.display());
        };
        git(&main_repo, &["init", "-q", "-b", "main"]);
        git(&main_repo, &["config", "user.email", "test@cage.local"]);
        git(&main_repo, &["config", "user.name", "Cage Test"]);
        fs::write(main_repo.join("src/auth.rs"), "pub fn login() {}\n").unwrap();
        fs::write(main_repo.join(".gitignore"), ".env\n.claude/\n").unwrap();
        fs::write(main_repo.join(".env"), "PORT=3000\n").unwrap();
        git(&main_repo, &["add", "src/auth.rs", ".gitignore"]);
        git(&main_repo, &["commit", "-q", "-m", "init"]);

        git(
            &main_repo,
            &["worktree", "add", "-q", "-b", "feat/auth", &nested_wt.display().to_string()],
        );
        git(
            &main_repo,
            &["worktree", "add", "-q", "-b", "chore/merged", &clean_wt.display().to_string()],
        );

        // Both main_repo and nested_wt modify `src/auth.rs` simultaneously!
        fs::write(main_repo.join("src/auth.rs"), "pub fn login() { /* main */ }\n").unwrap();
        fs::write(nested_wt.join("src/auth.rs"), "pub fn login() { /* wt */ }\n").unwrap();

        let now = Utc::now();
        let make_sess = |id: &str, agent: &str, path: &Path, pid: u32| LiveAgentSession {
            id: id.into(),
            agent_id: agent.into(),
            agent_name: agent.into(),
            project_name: "app".into(),
            project_path: path.display().to_string(),
            state: "working".into(),
            model: None,
            last_tool: Some("Edit".into()),
            git_branch: None,
            attention_message: None,
            last_activity_at: now.to_rfc3339(),
            active_duration_secs: 30,
            idle_secs: 5,
            turns: 2,
            context_tokens: 1000,
            context_limit_tokens: 200_000,
            context_pct: 1,
            pid: Some(pid),
            memory_bytes: 0,
            session_cost_usd: 0.1,
            cache_hit_pct: 80,
            transcript_path: None,
        };
        let sessions = vec![
            make_sess("s1", "Claude Code", &main_repo, 11111),
            make_sess("s2", "Codex CLI", &nested_wt, 22222),
        ];

        // Passing both main_repo and nested_wt must deduplicate to 1 repo with 3 worktrees!
        let report = scan_worktrees_from_inputs(
            &[main_repo.clone(), nested_wt.clone()],
            &sessions,
            &[],
            false,
            now,
        );
        assert_eq!(report.total_repos, 1);
        assert_eq!(report.multi_worktree_repos, 1);
        assert_eq!(report.total_worktrees, 3);
        assert_eq!(report.critical_collisions, 1);
        assert_eq!(report.collisions[0].file_path, "src/auth.rs");
        assert_eq!(report.collisions[0].severity, "critical");

        // Verify nested worktree session was matched to nested_wt (NOT main_repo!) via longest prefix
        let repo = &report.repos[0];
        let main_wt_item = repo.worktrees.iter().find(|w| w.is_main).unwrap();
        let nested_wt_item = repo
            .worktrees
            .iter()
            .find(|w| w.branch == "feat/auth")
            .unwrap();
        let clean_wt_item = repo
            .worktrees
            .iter()
            .find(|w| w.branch == "chore/merged")
            .unwrap();
        assert_eq!(main_wt_item.active_sessions.len(), 1);
        assert_eq!(main_wt_item.active_sessions[0].agent_name, "Claude Code");
        assert_eq!(nested_wt_item.active_sessions.len(), 1);
        assert_eq!(nested_wt_item.active_sessions[0].agent_name, "Codex CLI");
        assert!(nested_wt_item.missing_env_files.contains(&".env".to_string()));
        assert!(!nested_wt_item.safe_to_prune);
        assert!(clean_wt_item.safe_to_prune && clean_wt_item.is_merged);

        // Safe prune: refuses main_repo and dirty nested_wt; succeeds on clean merged worktree
        assert!(prune_worktree(&main_repo.display().to_string(), true, true).is_err());
        assert!(prune_worktree(&nested_wt.display().to_string(), false, true).is_err());
        let dry = prune_worktree(&clean_wt.display().to_string(), false, true).unwrap();
        assert!(dry.ok && dry.dry_run);
        let real = prune_worktree(&clean_wt.display().to_string(), false, false).unwrap();
        assert!(real.ok && !real.dry_run);
        assert!(!clean_wt.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn w4_f1_inspect_commit_gate_and_safe_discard_worktree() {
        let base = std::env::temp_dir().join(format!("cage_wt_f1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();

        let git = |args: &[&str]| {
            let st = Command::new("git").current_dir(&repo).args(args).status().unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);
        fs::write(repo.join("README.md"), "# Test Repo\n").unwrap();
        git(&["add", "README.md"]);
        git(&["commit", "-q", "-m", "init"]);

        // Reject invalid base_ref
        assert!(inspect_worktree_diff(&repo.display().to_string(), Some("-exec=evil"), true).is_err());
        assert!(inspect_worktree_diff(&repo.display().to_string(), Some("a..b"), true).is_err());

        // Modify tracked file with ANSI escape in content? Wait: ANSI in diff output, plus untracked secret
        let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        fs::write(repo.join("README.md"), "# Test Repo\n\x1b[31mred\x1b[0m\n").unwrap();
        fs::write(repo.join("secret.txt"), format!("KEY={fake_ant}\n")).unwrap();
        fs::write(repo.join("bin.dat"), b"\x00\x01\x02\x03").unwrap();

        let diff = inspect_worktree_diff(&repo.display().to_string(), None, true).unwrap();
        assert_eq!(diff.branch, "main");
        assert_eq!(diff.total_files, 3);
        assert!(diff.diff_impact.is_none()); // docs-only repo has no parsed code graph -> None
        assert!(!diff.secret_scan.findings.is_empty());
        let secret_file = diff.files.iter().find(|f| f.path == "secret.txt").unwrap();
        assert!(
            !secret_file.patch.contains(&fake_ant),
            "inspect_worktree_diff must redact secrets inside file.patch: {}",
            secret_file.patch
        );
        let readme = diff.files.iter().find(|f| f.path == "README.md").unwrap();
        assert!(!readme.patch.contains('\x1b'));
        let bin = diff.files.iter().find(|f| f.path == "bin.dat").unwrap();
        assert!(bin.is_binary);

        // Commit must be blocked by pre-commit gate (secret in secret.txt)
        let blocked = commit_worktree(&repo.display().to_string(), "add secret", true, false).unwrap();
        assert!(!blocked.ok);
        assert!(blocked.commit_sha.is_none());
        assert!(!blocked.gate_report.passed);

        // Empty commit message rejected
        assert!(commit_worktree(&repo.display().to_string(), "   ", false, false).is_err());

        // Discard dry-run makes zero disk writes; rejects traversal / .git / abs paths
        assert!(discard_worktree_changes(&repo.display().to_string(), &["../escape".into()], true).is_err());
        assert!(discard_worktree_changes(&repo.display().to_string(), &[".git/config".into()], true).is_err());
        assert!(discard_worktree_changes(&repo.display().to_string(), &["/etc/passwd".into()], true).is_err());

        #[cfg(unix)]
        {
            let outside_dir = base.join("outside_dir");
            fs::create_dir_all(&outside_dir).unwrap();
            fs::write(outside_dir.join("target.txt"), "keep").unwrap();
            std::os::unix::fs::symlink(&outside_dir, repo.join("sym_dir")).unwrap();
            assert!(
                discard_worktree_changes(&repo.display().to_string(), &["sym_dir/target.txt".into()], false)
                    .is_err()
            );
            // SEC-08 regression: trailing slash on symlink-to-dir must also be rejected and leave outside_dir intact
            assert!(
                discard_worktree_changes(&repo.display().to_string(), &["sym_dir/".into()], false)
                    .is_err()
            );
            assert_eq!(fs::read_to_string(outside_dir.join("target.txt")).unwrap(), "keep");
            let _ = fs::remove_file(repo.join("sym_dir"));

            // SEC-08 regression: symlink pointing to `.git` must NOT allow mutating `.git/config`
            std::os::unix::fs::symlink(repo.join(".git"), repo.join("sym_git")).unwrap();
            let git_cfg_before = fs::read_to_string(repo.join(".git/config")).unwrap();
            assert!(
                discard_worktree_changes(&repo.display().to_string(), &["sym_git/config".into()], false)
                    .is_err()
            );
            assert!(
                discard_worktree_changes(&repo.display().to_string(), &["sym_git/hooks/pre-commit".into()], false)
                    .is_err()
            );
            assert_eq!(fs::read_to_string(repo.join(".git/config")).unwrap(), git_cfg_before);
            // Unlinking the rogue symlink itself via `files = &[]` removes `sym_git` without touching `.git/config`
            let unlink_res = discard_worktree_changes(&repo.display().to_string(), &["sym_git".into()], false).unwrap();
            assert!(unlink_res.ok);
            assert!(fs::symlink_metadata(repo.join("sym_git")).is_err());
            assert_eq!(fs::read_to_string(repo.join(".git/config")).unwrap(), git_cfg_before);
        }

        let dry = discard_worktree_changes(&repo.display().to_string(), &[], true).unwrap();
        assert!(dry.ok && dry.dry_run);
        assert!(repo.join("secret.txt").is_file());

        // Real discard restores README.md and removes secret.txt (staged-new) and bin.dat
        let real = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
        assert!(real.ok && !real.dry_run);
        assert_eq!(fs::read_to_string(repo.join("README.md")).unwrap(), "# Test Repo\n");
        assert!(!repo.join("secret.txt").exists());
        assert!(!repo.join("bin.dat").exists());

        // Clean commit with special quotes in message (Command::arg)
        fs::write(repo.join("README.md"), "# Updated\n").unwrap();
        let ok_commit = commit_worktree(
            &repo.display().to_string(),
            "feat: quote \"safe\" 'test'",
            true,
            false,
        )
        .unwrap();
        assert!(ok_commit.ok);
        assert!(ok_commit.commit_sha.is_some());

        // Bypass gate commits cleanly when explicitly requested
        fs::write(repo.join("bypass_note.txt"), format!("KEY={fake_ant}\n")).unwrap();
        let bypassed =
            commit_worktree(&repo.display().to_string(), "bypass test", true, true).unwrap();
        assert!(bypassed.ok);
        assert!(bypassed.commit_sha.is_some());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn w4_f2_create_agent_worktree_validates_slug_copies_env_and_allocates_port() {
        let base = std::env::temp_dir().join(format!("cage_wt_f2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside_secret");
        fs::create_dir_all(&repo).unwrap();
        fs::write(&outside, "OUTSIDE=1\n").unwrap();

        let git = |args: &[&str]| {
            let st = Command::new("git").current_dir(&repo).args(args).status().unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);
        fs::write(repo.join("app.txt"), "hello\n").unwrap();
        fs::write(repo.join(".env"), "API_URL=http://localhost:3000\n").unwrap();
        fs::write(repo.join(".worktreeinclude"), ".env\nconfig/*.local\n../outside_secret\n").unwrap();
        fs::create_dir_all(repo.join("config")).unwrap();
        fs::write(repo.join("config/dev.local"), "DEV=1\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, repo.join(".env.local")).unwrap();
        }
        git(&["add", "app.txt"]);
        git(&["commit", "-q", "-m", "init"]);

        // Invalid branch slugs rejected
        for bad in ["", "-bad", "feat..auth", "feat//auth", "feat;rm", "feat.lock", "feat/"] {
            let res = create_agent_worktree(&WorktreeCreateOptions {
                repo_path: repo.display().to_string(),
                branch: bad.into(),
                ..Default::default()
            });
            assert!(res.is_err(), "branch `{bad}` should be rejected");
        }

        let created = create_agent_worktree(&WorktreeCreateOptions {
            repo_path: repo.display().to_string(),
            branch: "feat/agent-one".into(),
            base_ref: None,
            copy_env: true,
            allocate_port: true,
            link_deps: false,
        })
        .unwrap();

        assert!(created.ok);
        let wt = PathBuf::from(&created.worktree_path);
        assert!(wt.ends_with(".worktrees/feat-agent-one"));
        assert!(created.copied_env_files.contains(&".env".to_string()));
        assert!(created.copied_env_files.contains(&"config/dev.local".to_string()));
        // Escaping symlink .env.local must NOT be copied!
        assert!(!created.copied_env_files.contains(&".env.local".to_string()));
        assert!(!wt.join(".env.local").exists());
        assert!(created.allocated_port.is_some());
        let env_cage = fs::read_to_string(wt.join(".env.cage.local")).unwrap();
        assert!(env_cage.starts_with("PORT="));

        // .git/info/exclude must contain .worktrees/ and .env.cage.local
        let exclude = fs::read_to_string(repo.join(".git/info/exclude")).unwrap();
        assert!(exclude.contains(".worktrees/"));
        assert!(exclude.contains(".env.cage.local"));

        // Re-creating non-empty target directory fails
        let dup = create_agent_worktree(&WorktreeCreateOptions {
            repo_path: repo.display().to_string(),
            branch: "feat/agent-one".into(),
            ..Default::default()
        });
        assert!(dup.is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn w4_f1_discard_restores_git_rm_and_git_mv_and_diff_handles_control_char_filenames() {
        let base = std::env::temp_dir().join(format!("cage_wt_f1_reg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();

        let git = |args: &[&str]| {
            let out = Command::new("git").current_dir(&repo).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);
        fs::write(repo.join("note.txt"), "original note\n").unwrap();
        let evil_name = "evil_\x1b[31mred\x1b[0m.txt";
        fs::write(repo.join(evil_name), "line1\n").unwrap();
        git(&["add", "note.txt", evil_name]);
        git(&["commit", "-q", "-m", "init"]);

        // 1. Staged deletion (`git rm`) -> discard must restore note.txt cleanly
        git(&["rm", "-q", "note.txt"]);
        assert!(!repo.join("note.txt").exists());
        let res_rm = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
        assert!(res_rm.ok);
        assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "original note\n");
        assert_eq!(git(&["status", "--porcelain"]), "");

        // 2. Rename (`git mv`) -> discard must remove moved.txt and restore note.txt cleanly
        git(&["mv", "note.txt", "moved.txt"]);
        let res_mv = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
        assert!(res_mv.ok);
        assert!(!repo.join("moved.txt").exists());
        assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "original note\n");
        assert_eq!(git(&["status", "--porcelain"]), "");

        // 3. Control-character filenames (both tracked-modified and untracked) in inspect_worktree_diff
        fs::write(repo.join(evil_name), "line1\nline2\n").unwrap();
        let untracked_evil = "untracked_\x1b[32mgreen\x1b[0m.txt";
        fs::write(repo.join(untracked_evil), "hello\n").unwrap();

        let diff = inspect_worktree_diff(&repo.display().to_string(), None, true).unwrap();
        assert_eq!(diff.total_files, 2);
        assert_eq!(diff.files.len(), 2);

        let tracked_f = diff.files.iter().find(|f| f.status == "M").unwrap();
        assert_eq!(tracked_f.path, "evil_red.txt");
        assert!(!tracked_f.path.contains('\x1b'));
        assert!(!tracked_f.patch.contains('\x1b'));
        assert!(tracked_f.patch.contains("+line2"));

        let untracked_f = diff.files.iter().find(|f| f.status == "U").unwrap();
        assert_eq!(untracked_f.path, "untracked_green.txt");
        assert!(!untracked_f.path.contains('\x1b'));
        assert!(!untracked_f.patch.contains('\x1b'));
        assert!(untracked_f.patch.contains("+hello"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn create_agent_worktree_rejects_symlinked_worktrees_root() {
        let base = std::env::temp_dir().join(format!("cage_wt_symroot_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside_wt");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let git = |args: &[&str]| {
            let out = Command::new("git").current_dir(&repo).args(args).output().unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);
        fs::write(repo.join("README.md"), "# Demo\n").unwrap();
        git(&["add", "README.md"]);
        git(&["commit", "-q", "-m", "init"]);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, repo.join(".worktrees")).unwrap();
            let err = create_agent_worktree(&WorktreeCreateOptions {
                repo_path: repo.display().to_string(),
                branch: "feat/evil-sym".into(),
                ..Default::default()
            })
            .unwrap_err();
            assert!(
                err.to_string().contains(".worktrees"),
                "expected .worktrees symlink rejection, got: {err}"
            );
            assert!(fs::read_dir(&outside).unwrap().next().is_none());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase5_worktree_hardening_toplevel_nested_git_redaction_and_link_deps() {
        let base = std::env::temp_dir().join(format!(
            "cage_wt_p5_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let repo = base.join("repo");
        let outside = base.join("outside_deps");
        fs::create_dir_all(repo.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "external").unwrap();

        let git_in = |dir: &Path, args: &[&str]| {
            let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?} in {} failed: {}",
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git_in(&repo, &["init", "-q", "-b", "main"]);
        git_in(&repo, &["config", "user.email", "test@cage.local"]);
        git_in(&repo, &["config", "user.name", "Cage Test"]);
        fs::write(repo.join(".gitignore"), "*.env\n").unwrap();
        fs::write(repo.join("sub/notes.txt"), "committed sub file\n").unwrap();
        git_in(&repo, &["add", ".gitignore", "sub/notes.txt"]);
        git_in(&repo, &["commit", "-q", "-m", "init"]);

        // 1. Subdirectory discard must resolve --show-toplevel and NEVER delete committed sub/notes.txt
        fs::write(repo.join("notes.txt"), "untracked root file\n").unwrap();
        let res = discard_worktree_changes(&repo.join("sub").display().to_string(), &[], false).unwrap();
        assert!(res.ok);
        assert!(
            repo.join("sub/notes.txt").is_file(),
            "committed sub/notes.txt must remain intact"
        );
        assert!(
            !repo.join("notes.txt").exists(),
            "untracked root notes.txt should be discarded"
        );

        // 2. Discard all must preserve gitignored files inside untracked dir AND nested git repos
        fs::create_dir_all(repo.join("draft")).unwrap();
        fs::write(repo.join("draft/temp.txt"), "untracked\n").unwrap();
        fs::write(repo.join("draft/local.env"), "KEEP_ME=1\n").unwrap();

        let nested = repo.join(".claude/worktrees/agent-wt");
        fs::create_dir_all(&nested).unwrap();
        git_in(&nested, &["init", "-q", "-b", "main"]);
        fs::write(nested.join("work.rs"), "fn important() {}\n").unwrap();

        let disc = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
        assert!(disc.ok);
        assert!(!repo.join("draft/temp.txt").exists());
        assert_eq!(
            fs::read_to_string(repo.join("draft/local.env")).unwrap(),
            "KEEP_ME=1\n",
            "gitignored file inside untracked dir must survive discard"
        );
        assert!(
            nested.join("work.rs").is_file(),
            "nested git worktree must survive discard all"
        );

        // Explicit discard of directory containing nested .git must be blocked
        assert!(
            discard_worktree_changes(&repo.display().to_string(), &[".claude".into()], false)
                .is_err()
        );
        assert!(nested.join("work.rs").is_file());

        // 3. link_deps must refuse symlinked node_modules pointing outside repo
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, repo.join("node_modules")).unwrap();
            let created = create_agent_worktree(&WorktreeCreateOptions {
                repo_path: repo.display().to_string(),
                branch: "feat/safe-link-deps".into(),
                copy_env: false,
                link_deps: true,
                ..Default::default()
            })
            .unwrap();
            assert!(
                created.linked_deps.is_empty(),
                "symlinked node_modules must NOT be linked into agent worktree"
            );
            assert!(
                fs::symlink_metadata(Path::new(&created.worktree_path).join("node_modules"))
                    .is_err()
            );
            // Explicit discard of .worktrees must be blocked
            assert!(
                discard_worktree_changes(&repo.display().to_string(), &[".worktrees".into()], false)
                    .is_err()
            );
        }

        // 4. Truncate-after-redact: secret crossing 64 KB boundary in tracked diff must be redacted
        let mut big = "a".repeat(65_500);
        let secret_val = format!("{}{}", "sk-ant-api03-", "BoundarySecret99887766554433221100");
        big.push('\n');
        big.push_str(&format!("TOKEN={secret_val}\n"));
        fs::write(repo.join("sub/notes.txt"), big).unwrap();
        let diff = inspect_worktree_diff(&repo.display().to_string(), None, true).unwrap();
        let notes = diff.files.iter().find(|f| f.path == "sub/notes.txt").unwrap();
        assert!(!notes.patch.contains("BoundarySecret99887766554433221100"));

        let _ = fs::remove_dir_all(&base);
    }
}
