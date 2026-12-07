use super::*;

/// Scan parallel Git worktrees across all discovered projects, active coding-agent sessions,
/// and listening dev ports — surfacing live cross-worktree file collisions, semantic 1-hop
/// dependency collisions, missing `.env` files, and optional cache bloat sizing.
pub fn scan_worktrees(extra_dirs: &[PathBuf], include_bloat: bool) -> WorktreeRadarReport {
    let (sessions_rep, ports, mut candidate_roots) = std::thread::scope(|s| {
        let h_sess = s.spawn(|| scan_live_sessions_cached(90, Duration::from_secs(10)));
        let h_ports = s.spawn(|| scan_ports(true).unwrap_or_default());
        let h_roots = s.spawn(|| discover_project_roots(extra_dirs));
        (
            h_sess.join().unwrap_or_else(|_| scan_live_sessions_cached(90, Duration::from_secs(10))),
            h_ports.join().unwrap_or_default(),
            h_roots.join().unwrap_or_default(),
        )
    });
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

struct RepoScanOutcome {
    group: WorktreeRepoGroup,
    collisions: Vec<WorktreeCollision>,
    worktree_count: usize,
    missing_env_count: usize,
    prunable_count: usize,
    bloat_bytes: u64,
}

fn is_main_git_worktree(wt_path: &Path) -> bool {
    let dot_git = wt_path.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&dot_git) {
        if meta.file_type().is_symlink() {
            return false;
        }
        if meta.is_dir() {
            return true;
        }
        if !meta.is_file() {
            return false;
        }
        let Some(content) = crate::system::read_file_capped_nofollow(&dot_git, 4096) else {
            return false;
        };
        let Some(raw) = content
            .lines()
            .find_map(|l| l.trim().strip_prefix("gitdir:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let gd_p = PathBuf::from(raw);
        let resolved = if gd_p.is_absolute() {
            gd_p
        } else {
            wt_path.join(gd_p)
        };
        return resolved.is_dir() && !resolved.join("commondir").exists();
    }
    wt_path.join("HEAD").is_file()
        && wt_path.join("objects").is_dir()
        && !wt_path.join("commondir").exists()
}

fn inspect_single_repo_worktrees(
    common_dir: PathBuf,
    sample_dir: PathBuf,
    sessions: &[(Option<PathBuf>, &LiveAgentSession)],
    ports: &[(Option<PathBuf>, &PortEntry)],
    include_bloat: bool,
    now: DateTime<Utc>,
) -> Option<RepoScanOutcome> {
    let porcelain = list_porcelain_worktrees(&sample_dir);
    if porcelain.is_empty() {
        return None;
    }
    let main_path = porcelain[0].path.clone();
    let repo_name = main_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo")
        .to_string();
    let default_branch = detect_default_branch_fast(&common_dir, &main_path);

    let main_env_files: Vec<&'static str> = [".env", ".env.local"]
        .into_iter()
        .filter(|f| main_path.join(f).is_file())
        .collect();

    let wt_roots: Vec<PathBuf> = porcelain.iter().map(|w| w.path.clone()).collect();

    let mut sessions_by_wt: HashMap<usize, Vec<WorktreeSessionBadge>> = HashMap::new();
    for (canon_opt, s) in sessions {
        let Some(canon) = canon_opt.as_deref() else {
            continue;
        };
        if let Some(idx) = longest_matching_worktree_idx_canon(canon, &wt_roots) {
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
    for (canon_opt, p) in ports {
        let Some(canon) = canon_opt.as_deref() else {
            continue;
        };
        if let Some(idx) = longest_matching_worktree_idx_canon(canon, &wt_roots) {
            ports_by_wt.entry(idx).or_default().push(WorktreePortBadge {
                port: p.port,
                framework: p.framework.clone(),
                pid: p.pid,
                memory_bytes: p.memory_bytes,
            });
        }
    }

    let main_head = porcelain[0].head.as_str();
    let main_on_default = default_branch
        .as_deref()
        .is_some_and(|b| porcelain[0].branch == b);
    let wt_is_main_flags: Vec<bool> = porcelain
        .iter()
        .map(|wt| is_main_git_worktree(&wt.path))
        .collect();

    let mut per_wt_data: Vec<(Vec<String>, bool, Option<i64>, u64)> = if porcelain.len() == 1 {
        let wt = &porcelain[0];
        if !wt.path.is_dir() {
            vec![(Vec::new(), false, None, 0u64)]
        } else {
            let dirty = collect_dirty_files(&wt.path);
            let merged = if wt_is_main_flags[0] {
                false
            } else {
                default_branch
                    .as_deref()
                    .map(|b| is_head_merged_into(&wt.path, b))
                    .unwrap_or(false)
            };
            let last_ts = last_commit_epoch(&wt.path);
            let bloat = if include_bloat {
                measure_worktree_bloat_bytes(&wt.path)
            } else {
                0
            };
            vec![(dirty, merged, last_ts, bloat)]
        }
    } else {
        std::thread::scope(|s| {
            let handles: Vec<_> = porcelain
                .iter()
                .enumerate()
                .map(|(idx, wt)| {
                    let def_br = default_branch.as_deref();
                    let wt_is_main = wt_is_main_flags[idx];
                    let shares_main_head = idx > 0 && !main_head.is_empty() && wt.head == main_head;
                    s.spawn(move || {
                        if !wt.path.is_dir() {
                            return (Vec::new(), false, None, 0u64);
                        }
                        let dirty = collect_dirty_files(&wt.path);
                        let merged = if wt_is_main {
                            false
                        } else if shares_main_head && main_on_default {
                            true
                        } else {
                            def_br
                                .map(|b| is_head_merged_into(&wt.path, b))
                                .unwrap_or(false)
                        };
                        let last_ts = if shares_main_head {
                            None
                        } else {
                            last_commit_epoch(&wt.path)
                        };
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
        })
    };

    let main_last_ts = per_wt_data.first().and_then(|d| d.2);
    for (idx, wt) in porcelain.iter().enumerate().skip(1) {
        if wt.path.is_dir() && !main_head.is_empty() && wt.head == main_head && per_wt_data[idx].2.is_none() {
            per_wt_data[idx].2 = main_last_ts;
        }
    }

    let mut worktrees: Vec<WorktreeItem> = Vec::with_capacity(porcelain.len());
    let mut repo_bloat = 0u64;
    let mut missing_env_count = 0usize;
    let mut prunable_count = 0usize;

    for (idx, (wt, (dirty_files, is_merged, last_ts, bloat_bytes))) in
        porcelain.iter().zip(per_wt_data).enumerate()
    {
        let is_main = wt_is_main_flags[idx];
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
        } else if wt.is_detached && !is_merged && !wt.is_prunable {
            Some("游离 HEAD 包含未合并提交".into())
        } else {
            None
        };
        let safe_to_prune = prune_block_reason.is_none() && (wt.is_prunable || is_merged || is_stale_clean);
        if safe_to_prune {
            prunable_count += 1;
        }
        repo_bloat = repo_bloat.saturating_add(bloat_bytes);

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

    let mut repo_collisions: Vec<WorktreeCollision> = Vec::new();
    if worktrees.len() >= 2 {
        let mut file_owners: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, wt) in worktrees.iter().enumerate() {
            for f in &wt.dirty_files {
                file_owners.entry(f.clone()).or_default().push(idx);
            }
        }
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

    repo_collisions.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "critical" => 0u8,
            "high" => 1u8,
            _ => 2u8,
        };
        rank(&a.severity)
            .cmp(&rank(&b.severity))
            .then_with(|| a.file_path.cmp(&b.file_path))
    });

    let worktree_count = worktrees.len();
    Some(RepoScanOutcome {
        group: WorktreeRepoGroup {
            repo_name,
            common_dir: common_dir.display().to_string(),
            main_worktree_path: main_path.display().to_string(),
            worktrees,
            collisions: repo_collisions.clone(),
            total_bloat_bytes: repo_bloat,
        },
        collisions: repo_collisions,
        worktree_count,
        missing_env_count,
        prunable_count,
        bloat_bytes: repo_bloat,
    })
}

pub(crate) fn scan_worktrees_from_inputs(
    candidate_roots: &[PathBuf],
    sessions: &[LiveAgentSession],
    ports: &[PortEntry],
    include_bloat: bool,
    now: DateTime<Utc>,
) -> WorktreeRadarReport {
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut unique_dirs: Vec<PathBuf> = Vec::new();
    for raw in candidate_roots {
        if !raw.is_dir() {
            continue;
        }
        let canon = canonical_path_buf(raw);
        if seen_dirs.insert(canon.clone()) {
            unique_dirs.push(canon);
        }
    }

    let mut unique_repos: HashMap<PathBuf, PathBuf> = HashMap::new();
    for dir in unique_dirs {
        if let Some(common) = git_common_dir(&dir) {
            unique_repos.entry(common).or_insert(dir);
        }
    }

    let canon_sessions: Vec<(Option<PathBuf>, &LiveAgentSession)> = sessions
        .iter()
        .map(|s| {
            let trimmed = s.project_path.trim();
            let canon = (!trimmed.is_empty() && trimmed != "unknown")
                .then(|| canonical_path_buf(Path::new(trimmed)));
            (canon, s)
        })
        .collect();
    let canon_ports: Vec<(Option<PathBuf>, &PortEntry)> = ports
        .iter()
        .map(|p| {
            let canon = p.cwd.as_deref().and_then(|c| {
                let trimmed = c.trim();
                (!trimmed.is_empty() && trimmed != "unknown")
                    .then(|| canonical_path_buf(Path::new(trimmed)))
            });
            (canon, p)
        })
        .collect();
    let canon_sessions_ref = &canon_sessions;
    let canon_ports_ref = &canon_ports;

    let repo_list: Vec<(PathBuf, PathBuf)> = unique_repos.into_iter().collect();
    let outcomes: Vec<RepoScanOutcome> = if repo_list.len() <= 1 {
        repo_list
            .into_iter()
            .filter_map(|(common_dir, sample_dir)| {
                inspect_single_repo_worktrees(
                    common_dir,
                    sample_dir,
                    canon_sessions_ref,
                    canon_ports_ref,
                    include_bloat,
                    now,
                )
            })
            .collect()
    } else {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4)
            .min(repo_list.len());
        let chunk_size = repo_list.len().div_ceil(workers).max(1);
        std::thread::scope(|s| {
            let handles: Vec<_> = repo_list
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        let mut part = Vec::with_capacity(chunk.len());
                        for (common_dir, sample_dir) in chunk {
                            if let Some(outcome) = inspect_single_repo_worktrees(
                                common_dir.clone(),
                                sample_dir.clone(),
                                canon_sessions_ref,
                                canon_ports_ref,
                                include_bloat,
                                now,
                            ) {
                                part.push(outcome);
                            }
                        }
                        part
                    })
                })
                .collect();
            let mut merged = Vec::with_capacity(repo_list.len());
            for h in handles {
                if let Ok(part) = h.join() {
                    merged.extend(part);
                }
            }
            merged
        })
    };

    let mut repo_groups: Vec<WorktreeRepoGroup> = Vec::with_capacity(outcomes.len());
    let mut all_collisions: Vec<WorktreeCollision> = Vec::new();
    let mut total_worktrees = 0usize;
    let mut missing_env_count = 0usize;
    let mut prunable_count = 0usize;
    let mut total_bloat_bytes = 0u64;

    for outcome in outcomes {
        total_worktrees += outcome.worktree_count;
        missing_env_count += outcome.missing_env_count;
        prunable_count += outcome.prunable_count;
        total_bloat_bytes = total_bloat_bytes.saturating_add(outcome.bloat_bytes);
        all_collisions.extend(outcome.collisions);
        repo_groups.push(outcome.group);
    }

    repo_groups.sort_by(|a, b| {
        b.collisions
            .len()
            .cmp(&a.collisions.len())
            .then(b.worktrees.len().cmp(&a.worktrees.len()))
            .then(a.repo_name.cmp(&b.repo_name))
    });
    all_collisions.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "critical" => 0u8,
            "high" => 1u8,
            _ => 2u8,
        };
        rank(&a.severity)
            .cmp(&rank(&b.severity))
            .then_with(|| a.repo_name.cmp(&b.repo_name))
            .then_with(|| a.file_path.cmp(&b.file_path))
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
    let target_str = target.display().to_string();
    let raw_str = raw_target.display().to_string();
    let find_in_report = |rep: &WorktreeRadarReport| {
        rep.repos.iter().find_map(|repo| {
            repo.worktrees
                .iter()
                .find(|w| w.path == target_str || w.path == raw_str)
                .map(|w| (repo.main_worktree_path.clone(), repo.common_dir.clone(), w.clone()))
        })
    };

    let scoped_found = if !extra_roots.is_empty()
        && extra_roots.iter().any(|r| git_common_dir(r).is_some())
    {
        let (sessions_rep, ports) = std::thread::scope(|s| {
            let h_sess = s.spawn(|| scan_live_sessions_cached(90, Duration::from_secs(10)));
            let h_ports = s.spawn(|| scan_ports(true).unwrap_or_default());
            (
                h_sess
                    .join()
                    .unwrap_or_else(|_| scan_live_sessions_cached(90, Duration::from_secs(10))),
                h_ports.join().unwrap_or_default(),
            )
        });
        let scoped_report = scan_worktrees_from_inputs(
            &extra_roots,
            &sessions_rep.sessions,
            &ports,
            false,
            Utc::now(),
        );
        find_in_report(&scoped_report)
    } else {
        None
    };

    let found = scoped_found.or_else(|| {
        let report = scan_worktrees(&extra_roots, false);
        find_in_report(&report)
    });

    let Some((main_path, common_dir, wt)) = found else {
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

    let git_exec_dir = if main_path == target_str || main_path == raw_str || !Path::new(&main_path).is_dir() {
        let cd = PathBuf::from(&common_dir);
        if cd.is_dir() {
            cd
        } else {
            PathBuf::from(&main_path)
        }
    } else {
        PathBuf::from(&main_path)
    };

    if !target_exists || wt.is_prunable {
        if force && wt.is_locked {
            let _ = git_safe_cmd(&git_exec_dir)
                .args(["worktree", "unlock", "--", &wt.path])
                .output();
        }
        let prune_out = git_safe_cmd(&git_exec_dir)
            .args(["worktree", "prune"])
            .output()?;
        if !prune_out.status.success() {
            return Err(CageError::Command(format!(
                "git worktree prune 失败：{}",
                String::from_utf8_lossy(&prune_out.stderr).trim()
            )));
        }
        let target_canon = canonical_path_buf(Path::new(&wt.path));
        let still_registered = list_porcelain_worktrees(&git_exec_dir)
            .into_iter()
            .any(|p| p.path == target_canon || p.path.display().to_string() == wt.path);
        if still_registered {
            return Err(CageError::Command(format!(
                "git worktree prune 未能移除失效的 linked worktree `{}`（可能仍处于锁定状态）",
                wt.name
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
        if wt.is_locked {
            args.push("--force");
        }
    }
    args.push("--");
    args.push(&target_str);

    let out = git_safe_cmd(&git_exec_dir).args(&args).output()?;
    if !out.status.success() {
        return Err(CageError::Command(format!(
            "移除 worktree 失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let _ = git_safe_cmd(&git_exec_dir)
        .args(["worktree", "prune"])
        .output();

    Ok(WorktreePruneResult {
        ok: true,
        path: target_str,
        dry_run: false,
        message: format!("已清理 linked worktree `{}` ({})", wt.name, wt.branch),
    })
}

