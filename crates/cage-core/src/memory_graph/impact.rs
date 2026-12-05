use super::cluster::analyze_code_architecture_inner;
use super::extract::{is_parsable_source_file, module_seed_label};
use super::{
    cache_key_for_root, ChangedFileImpact, CodeGraphIndex, DocGapHint, GitDiffImpactReport,
    ImpactFactRef, ImpactNode, ImpactReport, CODE_GRAPH_CACHE,
};
use crate::memory::ProjectMemoryDetail;
use crate::{CageError, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Mutex;

/// Multi-hop reverse-dependency blast-radius tracer for a file path or exported symbol.
pub fn trace_code_impact(project_path: &str, target: &str) -> Result<ImpactReport> {
    let q = target.trim();
    if q.is_empty() {
        return Err(CageError::Command("请输入要分析的文件路径或符号名".into()));
    }
    let detail = crate::memory::inspect_project_memory(project_path)?;
    if detail.summary.is_global {
        return Err(CageError::SafetyBlocked(
            "全局记忆没有单一代码仓库，请选择具体项目后再追踪影响半径".into(),
        ));
    }
    let root = Path::new(&detail.summary.path);
    let key = cache_key_for_root(root);

    let index = {
        let existing = CODE_GRAPH_CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .ok()
            .and_then(|g| g.get(&key).cloned());
        if let Some(idx) = existing {
            idx
        } else {
            // Re-inspect without cache if index was cleared separately
            crate::memory::invalidate_memory_cache();
            let _ = crate::memory::inspect_project_memory(project_path)?;
            CODE_GRAPH_CACHE
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .ok()
                .and_then(|g| g.get(&key).cloned())
                .ok_or_else(|| {
                    CageError::NotFound("当前项目未解析到可分析的源代码拓扑图".into())
                })?
        }
    };

    Ok(trace_impact_from_index(&index, &detail, q))
}

fn trace_impact_from_index(
    index: &CodeGraphIndex,
    detail: &ProjectMemoryDetail,
    query: &str,
) -> ImpactReport {
    let norm_q = query
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_ascii_lowercase();

    // Rank matching files: exact path > exact symbol > suffix/basename > substring path > substring symbol
    let mut ranked: Vec<(u8, String)> = Vec::new();
    for f in &index.parsed_files {
        let flc = f.to_ascii_lowercase();
        let basename = flc.rsplit('/').next().unwrap_or(&flc);
        let syms = index.file_symbols.get(f);
        if flc == norm_q {
            ranked.push((0, f.clone()));
        } else if syms
            .map(|v| v.iter().any(|s| s.to_ascii_lowercase() == norm_q))
            .unwrap_or(false)
        {
            ranked.push((1, f.clone()));
        } else if basename == norm_q || flc.ends_with(&format!("/{norm_q}")) {
            ranked.push((2, f.clone()));
        } else if flc.contains(&norm_q) {
            ranked.push((3, f.clone()));
        } else if syms
            .map(|v| v.iter().any(|s| s.to_ascii_lowercase().contains(&norm_q)))
            .unwrap_or(false)
        {
            ranked.push((4, f.clone()));
        }
    }
    ranked.sort_by(|a, b| {
        let deg_a = index.in_deg.get(&a.1).copied().unwrap_or(0);
        let deg_b = index.in_deg.get(&b.1).copied().unwrap_or(0);
        a.0.cmp(&b.0).then(deg_b.cmp(&deg_a)).then(a.1.cmp(&b.1))
    });
    let best_tier = ranked.first().map(|(t, _)| *t);
    let matched_files: Vec<String> = ranked
        .into_iter()
        .filter(|(t, _)| Some(*t) == best_tier || *t <= 1)
        .map(|(_, f)| f)
        .take(5)
        .collect();

    let mut visited: HashSet<String> = matched_files.iter().cloned().collect();
    let mut queue: VecDeque<(String, u8)> = matched_files.iter().cloned().map(|f| (f, 0)).collect();
    let mut direct_dependents: Vec<ImpactNode> = Vec::new();
    let mut transitive_dependents: Vec<ImpactNode> = Vec::new();
    let mut affected_comm_set: HashSet<String> = HashSet::new();

    for f in &matched_files {
        if let Some(c) = index.labels.get(f) {
            affected_comm_set.insert(c.clone());
        }
    }

    while let Some((curr, hop)) = queue.pop_front() {
        if hop >= 3 {
            continue;
        }
        if let Some(importers) = index.reverse_edges.get(&curr) {
            for imp in importers {
                if !visited.insert(imp.clone()) {
                    continue;
                }
                let next_hop = hop + 1;
                let comm = index
                    .labels
                    .get(imp)
                    .cloned()
                    .unwrap_or_else(|| "root".into());
                affected_comm_set.insert(comm.clone());
                let node = ImpactNode {
                    path: imp.clone(),
                    community_label: comm,
                    hop: next_hop,
                    in_degree: index.in_deg.get(imp).copied().unwrap_or(0),
                    symbols: index
                        .file_symbols
                        .get(imp)
                        .map(|v| v.iter().take(4).cloned().collect())
                        .unwrap_or_default(),
                    via: curr.clone(),
                };
                if next_hop == 1 {
                    direct_dependents.push(node);
                } else {
                    transitive_dependents.push(node);
                }
                queue.push_back((imp.clone(), next_hop));
            }
        }
    }

    direct_dependents.sort_by(|a, b| b.in_degree.cmp(&a.in_degree).then(a.path.cmp(&b.path)));
    transitive_dependents.sort_by(|a, b| {
        a.hop
            .cmp(&b.hop)
            .then(b.in_degree.cmp(&a.in_degree))
            .then(a.path.cmp(&b.path))
    });

    let mut dep_seen: HashSet<String> = matched_files.iter().cloned().collect();
    let mut direct_dependencies: Vec<ImpactNode> = Vec::new();
    for seed in &matched_files {
        if let Some(outs) = index.forward_edges.get(seed) {
            for out in outs {
                if !dep_seen.insert(out.clone()) {
                    continue;
                }
                let comm = index
                    .labels
                    .get(out)
                    .cloned()
                    .unwrap_or_else(|| "root".into());
                direct_dependencies.push(ImpactNode {
                    path: out.clone(),
                    community_label: comm,
                    hop: 1,
                    in_degree: index.in_deg.get(out).copied().unwrap_or(0),
                    symbols: index
                        .file_symbols
                        .get(out)
                        .map(|v| v.iter().take(4).cloned().collect())
                        .unwrap_or_default(),
                    via: seed.clone(),
                });
            }
        }
    }
    direct_dependencies.sort_by(|a, b| b.in_degree.cmp(&a.in_degree).then(a.path.cmp(&b.path)));

    let god_paths: HashSet<&str> = detail
        .architecture
        .as_ref()
        .map(|a| a.god_nodes.iter().map(|g| g.path.as_str()).collect())
        .unwrap_or_default();
    let is_god_node = matched_files.iter().any(|f| god_paths.contains(f.as_str()));

    let total_blast_radius = direct_dependents.len() + transitive_dependents.len();
    let (risk_level, risk_reason) = if matched_files.is_empty() {
        (
            "low".to_string(),
            format!("未在已解析代码中匹配到「{query}」"),
        )
    } else if total_blast_radius >= 15 || (is_god_node && direct_dependents.len() >= 6) {
        (
            "critical".to_string(),
            format!(
                "核心枢纽文件，直接影响 {} 个文件、3 跳内波及 {} 个文件、跨 {} 个社区",
                direct_dependents.len(),
                total_blast_radius,
                affected_comm_set.len()
            ),
        )
    } else if total_blast_radius >= 7 || direct_dependents.len() >= 4 || is_god_node {
        (
            "high".to_string(),
            format!(
                "高耦合节点，直接被 {} 个文件依赖、间接波及 {} 个文件",
                direct_dependents.len(),
                transitive_dependents.len()
            ),
        )
    } else if total_blast_radius >= 2 {
        (
            "medium".to_string(),
            format!("中等波及面，共有 {} 个上游依赖方", total_blast_radius),
        )
    } else {
        (
            "low".to_string(),
            "叶子或低耦合模块，改动影响面可控".to_string(),
        )
    };

    // Match related verified / drifted / pinned memory facts mentioning matched files, symbols, or direct dependents
    let mut match_needles: Vec<String> = Vec::new();
    for f in &matched_files {
        match_needles.push(f.to_ascii_lowercase());
        if let Some(base) = f.rsplit('/').next() {
            if base.len() >= 5 {
                match_needles.push(base.to_ascii_lowercase());
            }
        }
        if let Some(syms) = index.file_symbols.get(f) {
            for s in syms.iter().take(6) {
                if s.len() >= 6 {
                    match_needles.push(s.to_ascii_lowercase());
                }
            }
        }
    }
    for d in direct_dependents.iter().take(8) {
        match_needles.push(d.path.to_ascii_lowercase());
    }
    match_needles.sort();
    match_needles.dedup();

    let mut related_facts: Vec<(u8, ImpactFactRef)> = Vec::new();
    for fact in detail.facts.iter().filter(|f| !f.dismissed) {
        let path_hit = fact.referenced_paths.iter().any(|pc| {
            let norm = pc
                .path
                .strip_prefix("./")
                .unwrap_or(&pc.path)
                .to_ascii_lowercase();
            matched_files.iter().any(|m| {
                let mlc = m.to_ascii_lowercase();
                mlc == norm || mlc.starts_with(&format!("{norm}/"))
            })
        });
        let text_lc = format!("{} {}", fact.title, fact.detail).to_ascii_lowercase();
        let text_hit = !path_hit && match_needles.iter().any(|n| text_lc.contains(n));
        if path_hit || text_hit {
            let prio = match fact.status.as_str() {
                "conflict" => 0,
                "hallucinated" => 1,
                _ if fact.pinned => 2,
                "verified" => 3,
                _ => 4,
            };
            related_facts.push((
                prio,
                ImpactFactRef {
                    id: fact.id.clone(),
                    title: fact.title.clone(),
                    status: fact.status.clone(),
                    source_label: fact.source_label.clone(),
                    line_number: fact.line_number,
                },
            ));
        }
    }
    related_facts.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.source_label.cmp(&b.1.source_label)));
    let related_facts: Vec<ImpactFactRef> = related_facts
        .into_iter()
        .map(|(_, f)| f)
        .take(12)
        .collect();

    let mut affected_communities: Vec<String> = affected_comm_set.into_iter().collect();
    affected_communities.sort();

    direct_dependents.truncate(40);
    transitive_dependents.truncate(60);
    direct_dependencies.truncate(30);

    ImpactReport {
        query: query.to_string(),
        matched_files,
        direct_dependents,
        transitive_dependents,
        direct_dependencies,
        affected_communities,
        total_blast_radius,
        risk_level,
        risk_reason,
        is_god_node,
        related_facts,
    }
}

/// Batch lookup acquiring the code-graph cache lock ONCE per worktree pair with zero index clones.
pub(crate) fn find_direct_dependency_pair(
    root: &Path,
    files_a: &[String],
    files_b: &[String],
) -> Option<(String, String)> {
    if files_a.is_empty() || files_b.is_empty() {
        return None;
    }
    let key = cache_key_for_root(root);
    let Ok(guard) = CODE_GRAPH_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    else {
        return None;
    };
    let index = guard.get(&key)?;
    for fa in files_a.iter().take(20) {
        for fb in files_b.iter().take(20) {
            if fa == fb {
                continue;
            }
            let a_dep_b = index
                .reverse_edges
                .get(fa.as_str())
                .is_some_and(|v| v.iter().any(|x| x == fb));
            let b_dep_a = index
                .reverse_edges
                .get(fb.as_str())
                .is_some_and(|v| v.iter().any(|x| x == fa));
            if a_dep_b || b_dep_a {
                return Some((fa.clone(), fb.clone()));
            }
        }
    }
    None
}

pub(crate) type GitChangedEntry = (String, String, Option<String>);

pub(crate) fn collect_git_changed_files(
    root: &Path,
    base_ref: Option<&str>,
    staged_only: bool,
) -> Result<(String, Vec<GitChangedEntry>)> {
    let mut entries: Vec<GitChangedEntry> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_entry = |status: String, path: String, old_path: Option<String>| {
        let clean = path.trim().trim_start_matches("./").to_string();
        let clean_old = old_path
            .map(|o| o.trim().trim_start_matches("./").to_string())
            .filter(|o| !o.is_empty());
        if !clean.is_empty() && seen.insert(clean.clone()) {
            entries.push((status, clean, clean_old));
        }
    };

    if staged_only {
        let out = std::process::Command::new("git")
            .current_dir(root)
            .args(["-c", "core.quotePath=false", "diff", "--cached", "--name-status"])
            .output()?;
        if !out.status.success() {
            return Err(CageError::Command(format!(
                "无法读取暂存区改动：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() >= 2 {
                let st = parts[0].chars().next().unwrap_or('M').to_string();
                let old_path = if (st == "R" || st == "C") && parts.len() >= 3 {
                    Some(parts[1].to_string())
                } else {
                    None
                };
                let path = parts.last().copied().unwrap_or("").to_string();
                push_entry(st, path, old_path);
            }
        }
        return Ok(("staged".to_string(), entries));
    }

    if let Some(base) = base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        // Prevent flag injection via base_ref
        if base.starts_with('-') || base.contains('\n') || base.contains('\r') {
            return Err(CageError::SafetyBlocked("非法的 Git 基准分支名称".into()));
        }
        let range = format!("{base}...HEAD");
        let out = std::process::Command::new("git")
            .current_dir(root)
            .args(["-c", "core.quotePath=false", "diff", "--name-status", &range, "--"])
            .output()?;
        if !out.status.success() {
            return Err(CageError::Command(format!(
                "无法比对基准分支 {base}：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() >= 2 {
                let st = parts[0].chars().next().unwrap_or('M').to_string();
                let old_path = if (st == "R" || st == "C") && parts.len() >= 3 {
                    Some(parts[1].to_string())
                } else {
                    None
                };
                let path = parts.last().copied().unwrap_or("").to_string();
                push_entry(st, path, old_path);
            }
        }
        return Ok((base.to_string(), entries));
    }

    // Working tree (staged + unstaged + untracked)
    let out = std::process::Command::new("git")
        .current_dir(root)
        .args(["-c", "core.quotePath=false", "status", "--porcelain=v1", "-unormal"])
        .output()?;
    if !out.status.success() {
        return Err(CageError::Command(
            "当前目录不是 Git 仓库，无法扫描改动爆炸半径".into(),
        ));
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.len() < 4 {
            continue;
        }
        let xy = &line[..2];
        let raw_path = line[3..].trim();
        let (old_path, path) = if let Some((lhs, rhs)) = raw_path.split_once(" -> ") {
            (
                Some(lhs.trim_matches('"').to_string()),
                rhs.trim_matches('"').to_string(),
            )
        } else {
            (None, raw_path.trim_matches('"').to_string())
        };
        let st = if xy == "??" {
            "A".to_string()
        } else if xy.contains('D') {
            "D".to_string()
        } else if xy.contains('R') {
            "R".to_string()
        } else if xy.contains('A') {
            "A".to_string()
        } else {
            "M".to_string()
        };
        push_entry(st, path, old_path);
    }
    Ok(("working-tree".to_string(), entries))
}

/// Analyze the aggregated 1–3 hop reverse-dependency blast radius, related memory rules,
/// and potentially stale documentation for all uncommitted changes (or changes since `base_ref`).
pub fn analyze_git_diff_impact(
    project_path: &str,
    base_ref: Option<&str>,
) -> Result<GitDiffImpactReport> {
    analyze_git_diff_impact_with_options(project_path, base_ref, false)
}

/// Extended diff blast-radius analyzer supporting `--staged` pre-commit mode and targeted graph invalidation.
pub fn analyze_git_diff_impact_with_options(
    project_path: &str,
    base_ref: Option<&str>,
    staged_only: bool,
) -> Result<GitDiffImpactReport> {
    if project_path == crate::memory::GLOBAL_PROJECT_PATH {
        return Err(CageError::SafetyBlocked(
            "全局记忆没有单一 Git 仓库，请选择具体项目后再体检改动影响".into(),
        ));
    }
    let target_root = Path::new(project_path);
    if !target_root.is_dir() {
        return Err(CageError::NotFound(format!("项目目录不存在: {project_path}")));
    }
    let canon_root = std::fs::canonicalize(target_root).unwrap_or_else(|_| target_root.to_path_buf());
    let (label_ref, raw_changed) = collect_git_changed_files(&canon_root, base_ref, staged_only)?;
    if raw_changed.is_empty() {
        return Ok(empty_diff_impact_report(
            canon_root.display().to_string(),
            label_ref,
            staged_only,
        ));
    }
    // Invalidate BOTH this project's detail cache and code-graph cache so warm `MEMORY_DETAIL_CACHE`
    // never skips `analyze_code_architecture` and causes a spurious NotFound crash (FM-6).
    let target_key = cache_key_for_root(&canon_root);
    crate::memory::invalidate_project_memory_cache(&target_key);
    let detail = crate::memory::inspect_project_memory(project_path)?;
    if detail.summary.is_global {
        return Err(CageError::SafetyBlocked(
            "全局记忆没有单一 Git 仓库，请选择具体项目后再体检改动影响".into(),
        ));
    }
    analyze_git_diff_impact_with_detail(&detail, label_ref, raw_changed, staged_only)
}

fn empty_diff_impact_report(
    project_path: String,
    label_ref: String,
    staged_only: bool,
) -> GitDiffImpactReport {
    let empty_msg = if staged_only {
        "当前 Git 暂存区无改动"
    } else {
        "当前工作区无未提交改动"
    };
    GitDiffImpactReport {
        project_path,
        base_ref: label_ref,
        changed_files: vec![],
        direct_dependents: vec![],
        transitive_dependents: vec![],
        affected_communities: vec![],
        total_blast_radius: 0,
        god_nodes_touched: 0,
        overall_risk_level: "low".into(),
        risk_summary: empty_msg.into(),
        related_facts: vec![],
        stale_doc_hints: vec![],
    }
}

/// Reuse an already-built `ProjectMemoryDetail` and pre-collected git diff entries (used by `ci check`
/// so `memory` and `impact` share a single full-repo inspection and code-graph parse).
pub(crate) fn analyze_git_diff_impact_with_detail(
    detail: &ProjectMemoryDetail,
    label_ref: String,
    raw_changed: Vec<GitChangedEntry>,
    staged_only: bool,
) -> Result<GitDiffImpactReport> {
    if detail.summary.is_global {
        return Err(CageError::SafetyBlocked(
            "全局记忆没有单一 Git 仓库，请选择具体项目后再体检改动影响".into(),
        ));
    }
    if raw_changed.is_empty() {
        return Ok(empty_diff_impact_report(
            detail.summary.path.clone(),
            label_ref,
            staged_only,
        ));
    }
    let root = Path::new(&detail.summary.path);

    let key = cache_key_for_root(root);
    let base_index = CODE_GRAPH_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|g| g.get(&key).cloned())
        .ok_or_else(|| CageError::NotFound("当前项目未解析到可分析的源代码拓扑图".into()))?;

    let mut virtual_targets: HashSet<String> = HashSet::new();
    for (git_status, path, old_path) in &raw_changed {
        if git_status == "D" && is_parsable_source_file(path) && !base_index.labels.contains_key(path) {
            virtual_targets.insert(path.clone());
        }
        if let Some(op) = old_path {
            if is_parsable_source_file(op) && !base_index.labels.contains_key(op) {
                virtual_targets.insert(op.clone());
            }
        }
    }

    let (eff_arch, index) = if !virtual_targets.is_empty() {
        let mut augmented_rel: HashSet<String> = base_index.parsed_files.iter().cloned().collect();
        for cfg_f in &base_index.config_files {
            augmented_rel.insert(cfg_f.clone());
        }
        if let Some((aug_arch, aug_idx)) = analyze_code_architecture_inner(
            root,
            &augmented_rel,
            &virtual_targets,
            &detail.facts,
            false,
        ) {
            (Some(aug_arch), aug_idx)
        } else {
            (detail.architecture.clone(), base_index)
        }
    } else {
        (detail.architecture.clone(), base_index)
    };

    let god_paths: HashSet<&str> = eff_arch
        .as_ref()
        .map(|a| a.god_nodes.iter().map(|g| g.path.as_str()).collect())
        .unwrap_or_default();

    let mut changed_set: HashSet<String> = raw_changed.iter().map(|(_, p, _)| p.clone()).collect();
    for (_, _, old_path) in &raw_changed {
        if let Some(op) = old_path {
            changed_set.insert(op.clone());
        }
    }
    let mut changed_files: Vec<ChangedFileImpact> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, u8)> = VecDeque::new();
    let mut affected_comm_set: HashSet<String> = HashSet::new();
    let mut god_nodes_touched = 0usize;

    for (git_status, path, old_path) in &raw_changed {
        let mut lookup_keys: Vec<&String> = vec![path];
        if let Some(op) = old_path {
            if op != path {
                lookup_keys.push(op);
            }
        }
        let comm = lookup_keys
            .iter()
            .find_map(|k| index.labels.get(*k).cloned())
            .unwrap_or_else(|| module_seed_label(path));
        let is_god = lookup_keys.iter().any(|k| god_paths.contains(k.as_str()));
        if is_god {
            god_nodes_touched += 1;
        }
        let mut unique_direct: HashSet<&String> = HashSet::new();
        let mut any_in_graph = false;
        for k in &lookup_keys {
            if index.labels.contains_key(*k) {
                any_in_graph = true;
                if visited.insert((*k).clone()) {
                    queue.push_back(((*k).clone(), 0));
                }
            }
            if let Some(deps) = index.reverse_edges.get(*k) {
                for d in deps {
                    if !changed_set.contains(d) {
                        unique_direct.insert(d);
                    }
                }
            }
        }
        if any_in_graph {
            affected_comm_set.insert(comm.clone());
        }
        changed_files.push(ChangedFileImpact {
            path: path.clone(),
            git_status: git_status.clone(),
            community_label: comm,
            is_god_node: is_god,
            direct_dependents_count: unique_direct.len(),
        });
    }

    let mut direct_dependents: Vec<ImpactNode> = Vec::new();
    let mut transitive_dependents: Vec<ImpactNode> = Vec::new();
    while let Some((curr, hop)) = queue.pop_front() {
        if hop >= 3 {
            continue;
        }
        if let Some(importers) = index.reverse_edges.get(&curr) {
            for imp in importers {
                if !visited.insert(imp.clone()) {
                    continue;
                }
                let next_hop = hop + 1;
                let comm = index
                    .labels
                    .get(imp)
                    .cloned()
                    .unwrap_or_else(|| "root".into());
                affected_comm_set.insert(comm.clone());
                let node = ImpactNode {
                    path: imp.clone(),
                    community_label: comm,
                    hop: next_hop,
                    in_degree: index.in_deg.get(imp).copied().unwrap_or(0),
                    symbols: index
                        .file_symbols
                        .get(imp)
                        .map(|v| v.iter().take(4).cloned().collect())
                        .unwrap_or_default(),
                    via: curr.clone(),
                };
                if next_hop == 1 {
                    direct_dependents.push(node);
                } else {
                    transitive_dependents.push(node);
                }
                queue.push_back((imp.clone(), next_hop));
            }
        }
    }

    direct_dependents.sort_by(|a, b| b.in_degree.cmp(&a.in_degree).then(a.path.cmp(&b.path)));
    transitive_dependents.sort_by(|a, b| {
        a.hop
            .cmp(&b.hop)
            .then(b.in_degree.cmp(&a.in_degree))
            .then(a.path.cmp(&b.path))
    });
    changed_files.sort_by(|a, b| {
        b.is_god_node
            .cmp(&a.is_god_node)
            .then(b.direct_dependents_count.cmp(&a.direct_dependents_count))
            .then(a.path.cmp(&b.path))
    });

    let total_blast_radius = direct_dependents.len() + transitive_dependents.len();
    let (overall_risk_level, risk_summary) = if total_blast_radius >= 15 || god_nodes_touched >= 2 {
        (
            "critical".to_string(),
            format!(
                "涉及 {} 个核心枢纽文件，直接影响 {} 个文件、3 跳内波及 {} 个文件、跨 {} 个社区",
                god_nodes_touched,
                direct_dependents.len(),
                total_blast_radius,
                affected_comm_set.len()
            ),
        )
    } else if total_blast_radius >= 6 || god_nodes_touched >= 1 || direct_dependents.len() >= 4 {
        (
            "high".to_string(),
            format!(
                "高波及面变更：{} 个改动文件影响 {} 个上游文件（{} 直接 · {} 间接）",
                changed_files.len(),
                total_blast_radius,
                direct_dependents.len(),
                transitive_dependents.len()
            ),
        )
    } else if total_blast_radius >= 2 || changed_files.len() >= 4 {
        (
            "medium".to_string(),
            format!(
                "中等影响：{} 个改动文件波及 {} 个上游依赖方",
                changed_files.len(),
                total_blast_radius
            ),
        )
    } else {
        (
            "low".to_string(),
            format!("低耦合局部改动：{} 个改动文件，影响面可控", changed_files.len()),
        )
    };

    // Match related memory facts
    let mut related_facts: Vec<(u8, ImpactFactRef)> = Vec::new();
    let mut changed_lower: Vec<String> = Vec::with_capacity(changed_files.len());
    for c in &changed_files {
        changed_lower.push(c.path.to_ascii_lowercase());
    }
    for (_, _, old_path) in &raw_changed {
        if let Some(old) = old_path {
            changed_lower.push(old.to_ascii_lowercase());
        }
    }
    for fact in detail.facts.iter().filter(|f| !f.dismissed) {
        let hit_path = fact.referenced_paths.iter().any(|pc| {
            let norm = pc
                .path
                .strip_prefix("./")
                .unwrap_or(&pc.path)
                .to_ascii_lowercase();
            changed_lower
                .iter()
                .any(|c| c == &norm || c.starts_with(&format!("{norm}/")))
        });
        let text_lc = format!("{} {}", fact.title, fact.detail).to_ascii_lowercase();
        let hit_text = !hit_path
            && changed_lower.iter().take(24).any(|p| {
                p.rsplit('/')
                    .next()
                    .filter(|b| b.len() >= 6)
                    .map(|b| text_lc.contains(b))
                    .unwrap_or(false)
            });
        if hit_path || hit_text {
            let prio = match fact.status.as_str() {
                "conflict" => 0,
                "hallucinated" => 1,
                _ if fact.pinned => 2,
                "verified" => 3,
                _ => 4,
            };
            related_facts.push((
                prio,
                ImpactFactRef {
                    id: fact.id.clone(),
                    title: fact.title.clone(),
                    status: fact.status.clone(),
                    source_label: fact.source_label.clone(),
                    line_number: fact.line_number,
                },
            ));
        }
    }
    related_facts.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.source_label.cmp(&b.1.source_label)));
    let related_facts: Vec<ImpactFactRef> = related_facts
        .into_iter()
        .map(|(_, f)| f)
        .take(15)
        .collect();

    // Detect broken references when deleted/renamed files are cited in verified memory docs.
    // For renames (`R`), check the OLD path (not the new path!) so stale docs are flagged and updated docs aren't false-positived.
    let mut stale_doc_hints: Vec<DocGapHint> = Vec::new();
    let deleted_or_renamed: HashSet<String> = raw_changed
        .iter()
        .filter_map(|(st, path, old_path)| match st.as_str() {
            "D" => Some(path.to_ascii_lowercase()),
            "R" => old_path.as_ref().map(|o| o.to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    if !deleted_or_renamed.is_empty() {
        let mut seen_broken: HashSet<String> = HashSet::new();
        for fact in detail.facts.iter().filter(|f| !f.dismissed) {
            for pc in &fact.referenced_paths {
                let norm = pc
                    .path
                    .strip_prefix("./")
                    .unwrap_or(&pc.path)
                    .to_ascii_lowercase();
                if deleted_or_renamed.contains(&norm) {
                    let key = format!("{}:{}", fact.source_label, norm);
                    if seen_broken.insert(key) {
                        let line_hint = fact
                            .line_number
                            .map(|l| format!(":{l}"))
                            .unwrap_or_default();
                        stale_doc_hints.push(DocGapHint {
                            doc_path: fact.source_label.clone(),
                            reason: format!(
                                "改动删除/重命名了 `{}`，导致 {}{} 中的规则引用失效",
                                pc.path, fact.source_label, line_hint
                            ),
                        });
                    }
                }
            }
        }
    }

    // Detect potentially stale memory/doc files when high-impact code changed without doc updates
    let docs_changed = changed_files.iter().any(|c| {
        let p = c.path.as_str();
        p.ends_with(".md") || p.ends_with(".mdc")
    });
    if !docs_changed && (god_nodes_touched > 0 || total_blast_radius >= 4 || changed_files.len() >= 5) {
        for cand_doc in ["AGENTS.md", "CLAUDE.md", "GRAPH_REPORT.md", "docs/ARCHITECTURE.md"] {
            if root.join(cand_doc).is_file()
                && !stale_doc_hints.iter().any(|h| h.doc_path == cand_doc)
            {
                stale_doc_hints.push(DocGapHint {
                    doc_path: cand_doc.into(),
                    reason: format!(
                        "本次修改触及 {} 个文件 · {} 个核心枢纽，但未同步更新 {}",
                        changed_files.len(),
                        god_nodes_touched,
                        cand_doc
                    ),
                });
            }
        }
    }

    let mut affected_communities: Vec<String> = affected_comm_set.into_iter().collect();
    affected_communities.sort();
    changed_files.truncate(50);
    direct_dependents.truncate(40);
    transitive_dependents.truncate(60);

    Ok(GitDiffImpactReport {
        project_path: detail.summary.path.clone(),
        base_ref: label_ref,
        changed_files,
        direct_dependents,
        transitive_dependents,
        affected_communities,
        total_blast_radius,
        god_nodes_touched,
        overall_risk_level,
        risk_summary,
        related_facts,
        stale_doc_hints,
    })
}

