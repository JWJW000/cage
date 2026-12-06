use super::extract::{
    extract_regexes, is_parsable_source_file, load_rust_workspace_crates, load_tsconfig_aliases,
    module_seed_label, parse_single_file, ParseCodeCtx, ParsedCodeFile,
};
use super::{
    cache_key_for_root, put_cached_code_graph, ArchitectureInsights, CodeCommunity, CodeGraphIndex,
    CrossCommunityBridge, EdgeConfidenceSummary, GodNode, InlineRationale,
};
use crate::memory::MemoryFact;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;

/// Graphify-style local deterministic pipeline:
/// detect -> extract (symbols, imports, WHY/NOTE rationales) -> cluster (Label Propagation) -> analyze (God Nodes, bridges, doc blind spots).
pub fn analyze_code_architecture(
    root: &Path,
    rel_paths: &HashSet<String>,
    facts: &[MemoryFact],
) -> Option<ArchitectureInsights> {
    analyze_code_architecture_inner(root, rel_paths, &HashSet::new(), facts, true).map(|(a, _)| a)
}

pub(super) fn analyze_code_architecture_inner(
    root: &Path,
    rel_paths: &HashSet<String>,
    virtual_targets: &HashSet<String>,
    facts: &[MemoryFact],
    update_cache: bool,
) -> Option<(ArchitectureInsights, Arc<CodeGraphIndex>)> {
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let resolve_rel_owned: Option<HashSet<String>> = if virtual_targets.is_empty() {
        None
    } else {
        let mut combined = rel_paths.clone();
        for vt in virtual_targets {
            combined.insert(vt.clone());
        }
        Some(combined)
    };
    let resolve_rel_set: &HashSet<String> = resolve_rel_owned.as_ref().unwrap_or(rel_paths);

    let mut candidates: Vec<&String> = rel_paths
        .iter()
        .filter(|p| is_parsable_source_file(p))
        .collect();
    if candidates.is_empty() && virtual_targets.is_empty() {
        return None;
    }

    // Prioritize shallower core files first, deterministic alphabetical tie-break
    candidates.sort_by(|a, b| {
        let da = a.matches('/').count();
        let db = b.matches('/').count();
        da.cmp(&db).then(a.cmp(b))
    });
    candidates.truncate(1200);

    let mut go_dir_index: HashMap<String, String> = HashMap::new();
    let mut java_suffix_index: HashMap<String, String> = HashMap::new();
    for p in candidates.iter().copied().chain(virtual_targets.iter()) {
        if p.ends_with(".go") {
            if let Some((dir, _)) = p.rsplit_once('/') {
                go_dir_index.entry(dir.to_string()).or_insert_with(|| p.clone());
            }
        } else if p.ends_with(".java") || p.ends_with(".kt") {
            let no_ext = p
                .strip_suffix(".java")
                .or_else(|| p.strip_suffix(".kt"))
                .unwrap_or(p);
            for marker in ["src/main/java/", "src/main/kotlin/", "src/"] {
                if let Some(idx) = no_ext.find(marker) {
                    let suffix = &no_ext[idx + marker.len()..];
                    java_suffix_index.insert(suffix.to_string(), p.clone());
                }
            }
            java_suffix_index
                .entry(no_ext.to_string())
                .or_insert_with(|| p.clone());
        }
    }

    let config_files: Vec<String> = resolve_rel_set
        .iter()
        .filter(|p| {
            p.as_str() == "Cargo.toml"
                || p.ends_with("/Cargo.toml")
                || p.as_str() == "tsconfig.json"
                || p.ends_with("/tsconfig.json")
                || p.as_str() == "jsconfig.json"
                || p.ends_with("/jsconfig.json")
        })
        .cloned()
        .collect();
    let rust_crates = load_rust_workspace_crates(&root_canon, resolve_rel_set);
    let ts_aliases = load_tsconfig_aliases(&root_canon, resolve_rel_set);
    let regexes = extract_regexes();
    let parse_ctx = ParseCodeCtx {
        root_canon: &root_canon,
        rel_set: resolve_rel_set,
        go_dir_index: &go_dir_index,
        rust_crates: &rust_crates,
        ts_aliases: &ts_aliases,
        java_suffix_index: &java_suffix_index,
        regexes,
    };
    let mut rationales: Vec<InlineRationale> = Vec::new();
    let mut parsed_files: Vec<ParsedCodeFile> =
        Vec::with_capacity(candidates.len() + virtual_targets.len());
    if candidates.len() >= 16 {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(candidates.len());
        let chunk_size = candidates.len().div_ceil(workers);
        let ctx_ref = &parse_ctx;
        let chunk_results: Vec<(Vec<ParsedCodeFile>, Vec<InlineRationale>)> =
            std::thread::scope(|s| {
                let handles: Vec<_> = candidates
                    .chunks(chunk_size)
                    .map(|chunk| {
                        s.spawn(move || {
                            let mut local_files = Vec::with_capacity(chunk.len());
                            let mut local_rat = Vec::new();
                            for &rel in chunk {
                                if let Some(pf) = parse_single_file(rel, ctx_ref, &mut local_rat) {
                                    local_files.push(pf);
                                }
                            }
                            (local_files, local_rat)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_default())
                    .collect()
            });
        for (files, rats) in chunk_results {
            parsed_files.extend(files);
            if rationales.len() < 48 {
                let rem = 48 - rationales.len();
                rationales.extend(rats.into_iter().take(rem));
            }
        }
    } else {
        for rel in candidates {
            if let Some(pf) = parse_single_file(rel, &parse_ctx, &mut rationales) {
                parsed_files.push(pf);
            }
        }
    }
    if !virtual_targets.is_empty() {
        let existing_set: HashSet<String> =
            parsed_files.iter().map(|f| f.rel_path.clone()).collect();
        for vt in virtual_targets {
            if !existing_set.contains(vt) {
                parsed_files.push(ParsedCodeFile {
                    rel_path: vt.clone(),
                    symbols: Vec::new(),
                    imports: Vec::new(),
                });
            }
        }
    }
    if parsed_files.is_empty() {
        return None;
    }

    let parsed_set: HashSet<String> = parsed_files.iter().map(|f| f.rel_path.clone()).collect();
    let mut file_symbols: HashMap<String, Vec<String>> = HashMap::new();
    let mut total_symbols = 0usize;
    let mut directed_edges: Vec<(String, String)> = Vec::new();
    let mut in_deg: HashMap<String, usize> = HashMap::new();
    let mut out_deg: HashMap<String, usize> = HashMap::new();

    for pf in &parsed_files {
        total_symbols += pf.symbols.len();
        file_symbols.insert(pf.rel_path.clone(), pf.symbols.clone());
        for tgt in &pf.imports {
            if parsed_set.contains(tgt) {
                directed_edges.push((pf.rel_path.clone(), tgt.clone()));
                *out_deg.entry(pf.rel_path.clone()).or_insert(0) += 1;
                *in_deg.entry(tgt.clone()).or_insert(0) += 1;
            }
        }
    }

    // Build undirected weighted adjacency list for deterministic Label Propagation community detection
    let mut adj: HashMap<String, HashMap<String, usize>> = HashMap::new();
    for pf in &parsed_files {
        adj.entry(pf.rel_path.clone()).or_default();
    }
    for (u, v) in &directed_edges {
        *adj.entry(u.clone()).or_default().entry(v.clone()).or_insert(0) += 3;
        *adj.entry(v.clone()).or_default().entry(u.clone()).or_insert(0) += 3;
    }

    // Add linear chain edges within the same parent directory so co-located files cluster smoothly
    let mut by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pf in &parsed_files {
        let d = pf.rel_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("").to_string();
        by_dir.entry(d).or_default().push(pf.rel_path.clone());
    }
    for files in by_dir.values_mut() {
        files.sort();
        for win in files.windows(2) {
            *adj.entry(win[0].clone()).or_default().entry(win[1].clone()).or_insert(0) += 1;
            *adj.entry(win[1].clone()).or_default().entry(win[0].clone()).or_insert(0) += 1;
        }
    }

    // Initialize labels from structural module prefixes
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    for pf in &parsed_files {
        labels.insert(pf.rel_path.clone(), module_seed_label(&pf.rel_path));
    }

    let sorted_nodes: Vec<String> = labels.keys().cloned().collect();
    for _iter in 0..6 {
        let mut changed = 0usize;
        let mut next_labels = labels.clone();
        for node in &sorted_nodes {
            let Some(nbrs) = adj.get(node) else {
                continue;
            };
            if nbrs.is_empty() {
                continue;
            }
            let mut weights: BTreeMap<&str, usize> = BTreeMap::new();
            // Mild self-affinity keeps semantic directory identity unless strongly imported elsewhere
            if let Some(cur) = labels.get(node) {
                *weights.entry(cur.as_str()).or_insert(0) += 2;
            }
            for (nbr, w) in nbrs {
                if let Some(lbl) = labels.get(nbr) {
                    *weights.entry(lbl.as_str()).or_insert(0) += *w;
                }
            }
            if let Some((best_lbl, _)) = weights
                .into_iter()
                .max_by(|(la, wa), (lb, wb)| wa.cmp(wb).then(lb.cmp(la)))
            {
                if labels.get(node).map(|s| s.as_str()) != Some(best_lbl) {
                    next_labels.insert(node.clone(), best_lbl.to_string());
                    changed += 1;
                }
            }
        }
        labels = next_labels;
        if changed == 0 {
            break;
        }
    }

    let mut file_doc_mentions: HashMap<String, usize> = HashMap::new();
    let mut comm_doc_facts: HashMap<String, HashSet<String>> = HashMap::new();
    let unique_comm_lc: Vec<(&String, String)> = {
        let mut seen_c: HashSet<&str> = HashSet::new();
        labels
            .values()
            .filter(|c| seen_c.insert(c.as_str()))
            .map(|c| (c, c.to_ascii_lowercase()))
            .collect()
    };
    let mut sym_to_files: HashMap<&str, Vec<(&String, &String)>> = HashMap::new();
    for (p, c) in &labels {
        if let Some(syms) = file_symbols.get(p) {
            for s in syms.iter().filter(|s| s.len() >= 6) {
                sym_to_files.entry(s.as_str()).or_default().push((p, c));
            }
        }
    }
    for fact in facts.iter().filter(|f| !f.dismissed) {
        for pc in &fact.referenced_paths {
            let norm = pc.path.strip_prefix("./").unwrap_or(&pc.path).trim_end_matches('/');
            if parsed_set.contains(norm) {
                *file_doc_mentions.entry(norm.to_string()).or_insert(0) += 1;
                if let Some(c) = labels.get(norm) {
                    comm_doc_facts.entry(c.clone()).or_default().insert(fact.id.clone());
                }
            } else {
                // Directory mention covers files under that prefix
                let prefix = format!("{norm}/");
                for p in &parsed_set {
                    if p.starts_with(&prefix) {
                        *file_doc_mentions.entry(p.clone()).or_insert(0) += 1;
                        if let Some(c) = labels.get(p) {
                            comm_doc_facts.entry(c.clone()).or_default().insert(fact.id.clone());
                        }
                    }
                }
            }
        }
        let detail_lc = fact.detail.to_ascii_lowercase();
        for (c, c_lc) in &unique_comm_lc {
            if detail_lc.contains(c_lc.as_str()) {
                comm_doc_facts.entry((*c).clone()).or_default().insert(fact.id.clone());
            }
        }
        let mut matched_files_for_fact: HashSet<&str> = HashSet::new();
        for tok in fact
            .detail
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '$')
        {
            if tok.len() < 6 {
                continue;
            }
            if let Some(owners) = sym_to_files.get(tok) {
                for (p, c) in owners {
                    if matched_files_for_fact.insert(p.as_str()) {
                        *file_doc_mentions.entry((*p).clone()).or_insert(0) += 1;
                        comm_doc_facts
                            .entry((*c).clone())
                            .or_default()
                            .insert(fact.id.clone());
                    }
                }
            }
        }
    }

    // Aggregate communities
    let mut comm_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (file, lbl) in &labels {
        comm_members.entry(lbl.clone()).or_default().push(file.clone());
    }

    let mut comm_internal: HashMap<String, usize> = HashMap::new();
    let mut comm_external: HashMap<String, usize> = HashMap::new();
    let mut cross_bridges: Vec<CrossCommunityBridge> = Vec::new();
    let mut seen_bridge_pairs: HashSet<(String, String)> = HashSet::new();

    for (u, v) in &directed_edges {
        let cu = labels.get(u).cloned().unwrap_or_else(|| "root".into());
        let cv = labels.get(v).cloned().unwrap_or_else(|| "root".into());
        if cu == cv {
            *comm_internal.entry(cu).or_insert(0) += 1;
        } else {
            *comm_external.entry(cu.clone()).or_insert(0) += 1;
            *comm_external.entry(cv.clone()).or_insert(0) += 1;
            if cross_bridges.len() < 18 && seen_bridge_pairs.insert((cu.clone(), cv.clone())) {
                cross_bridges.push(CrossCommunityBridge {
                    from_file: u.clone(),
                    to_file: v.clone(),
                    from_community: cu,
                    to_community: cv,
                    relation: "imports".into(),
                    confidence: "EXTRACTED".into(),
                });
            }
        }
    }

    let mut communities: Vec<CodeCommunity> = Vec::new();
    for (lbl, mut members) in comm_members {
        members.sort_by(|a, b| {
            let da = in_deg.get(a).copied().unwrap_or(0) * 2 + out_deg.get(a).copied().unwrap_or(0);
            let db = in_deg.get(b).copied().unwrap_or(0) * 2 + out_deg.get(b).copied().unwrap_or(0);
            db.cmp(&da).then(a.cmp(b))
        });
        let symbol_count: usize = members
            .iter()
            .map(|m| file_symbols.get(m).map(|v| v.len()).unwrap_or(0))
            .sum();
        let internal = *comm_internal.get(&lbl).unwrap_or(&0);
        let external = *comm_external.get(&lbl).unwrap_or(&0);
        let cohesion = (internal * 100)
            .checked_div(internal + external)
            .map(|v| v.min(100) as u8)
            .unwrap_or(if members.len() > 1 { 85 } else { 100 });
        let mut top_symbols: Vec<String> = Vec::new();
        for m in &members {
            if let Some(syms) = file_symbols.get(m) {
                for s in syms {
                    if !top_symbols.contains(s) && top_symbols.len() < 8 {
                        top_symbols.push(s.clone());
                    }
                }
            }
        }
        let doc_fact_count = comm_doc_facts.get(&lbl).map(|s| s.len()).unwrap_or(0);
        communities.push(CodeCommunity {
            id: format!("comm-{}", crate::memory::stable_hash(&lbl)),
            label: lbl,
            file_count: members.len(),
            symbol_count,
            cohesion,
            internal_edges: internal,
            external_edges: external,
            doc_fact_count,
            top_files: members.into_iter().take(6).collect(),
            top_symbols,
        });
    }

    communities.sort_by(|a, b| {
        (b.file_count + b.internal_edges * 2)
            .cmp(&(a.file_count + a.internal_edges * 2))
            .then(a.label.cmp(&b.label))
    });
    communities.truncate(20);

    // Build God Nodes (highest structural degree hubs)
    let comm_id_by_label: HashMap<&str, &str> = communities
        .iter()
        .map(|c| (c.label.as_str(), c.id.as_str()))
        .collect();

    let mut god_nodes: Vec<GodNode> = parsed_files
        .iter()
        .filter_map(|pf| {
            let ind = *in_deg.get(&pf.rel_path).unwrap_or(&0);
            let outd = *out_deg.get(&pf.rel_path).unwrap_or(&0);
            let mentions = *file_doc_mentions.get(&pf.rel_path).unwrap_or(&0);
            if ind + outd == 0 && pf.symbols.len() < 3 {
                return None;
            }
            let clbl = labels
                .get(&pf.rel_path)
                .cloned()
                .unwrap_or_else(|| "root".into());
            let cid = comm_id_by_label
                .get(clbl.as_str())
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| format!("comm-{}", crate::memory::stable_hash(&clbl)));
            Some(GodNode {
                path: pf.rel_path.clone(),
                community_id: cid,
                community_label: clbl,
                in_degree: ind,
                out_degree: outd,
                doc_mentions: mentions,
                symbols: pf.symbols.iter().take(6).cloned().collect(),
                undocumented: ind >= 2 && mentions == 0,
            })
        })
        .collect();

    god_nodes.sort_by(|a, b| {
        let sa = a.in_degree * 3 + a.out_degree + a.symbols.len();
        let sb = b.in_degree * 3 + b.out_degree + b.symbols.len();
        sb.cmp(&sa).then(a.path.cmp(&b.path))
    });

    let undocumented_hubs: Vec<GodNode> = god_nodes
        .iter()
        .filter(|g| g.undocumented)
        .take(10)
        .cloned()
        .collect();
    god_nodes.truncate(16);

    // Cache full directed adjacency index for instant multi-hop `trace_code_impact` queries
    let mut forward_edges: HashMap<String, Vec<String>> = HashMap::new();
    let mut reverse_edges: HashMap<String, Vec<String>> = HashMap::new();
    for (u, v) in &directed_edges {
        forward_edges.entry(u.clone()).or_default().push(v.clone());
        reverse_edges.entry(v.clone()).or_default().push(u.clone());
    }
    for list in forward_edges.values_mut() {
        list.sort();
        list.dedup();
    }
    for list in reverse_edges.values_mut() {
        list.sort();
        list.dedup();
    }
    let idx_entry = Arc::new(CodeGraphIndex {
        parsed_files: parsed_files.iter().map(|f| f.rel_path.clone()).collect(),
        config_files,
        file_symbols,
        forward_edges,
        reverse_edges,
        labels,
        in_deg,
    });
    if update_cache {
        put_cached_code_graph(cache_key_for_root(root), Arc::clone(&idx_entry));
    }

    Some((
        ArchitectureInsights {
            files_parsed: parsed_files.len(),
            symbols_extracted: total_symbols,
            import_edges_count: directed_edges.len(),
            communities,
            god_nodes,
            undocumented_hubs,
            cross_bridges,
            inline_rationales: rationales,
            confidence_summary: EdgeConfidenceSummary::default(),
        },
        idx_entry,
    ))
}

