use super::graph::build_memory_graph;
use super::sources::batch_check_gitignored;
use super::verify::{
    check_path_exists, describes_expected_absent_path, detect_cross_doc_conflicts,
    extract_facts_from_doc, FactExtractCtx,
};
use super::{
    confidence_for_fact, llm_cache_path, load_user_state, project_docs_fingerprint, stable_hash,
    CachedLlmDistill, MemoryFact, MemoryGraph, MemorySourceItem, MemoryTimelineEvent,
    ProjectMemoryDetail, ProjectMemorySummary, ProjectTruthAnchor, RawSourceDoc, RepoTruth,
    SourceBucketCount,
};
use crate::memory_fix::{is_command_negated_in_line, load_undo_history_for_project};
use chrono::{DateTime, Utc};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub(super) fn collect_doc_expected_absent_paths(doc: &RawSourceDoc, path_re: &Regex) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut in_code_fence = false;
    for raw_line in doc.content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || trimmed.is_empty() {
            continue;
        }
        if describes_expected_absent_path(trimmed) {
            for cap in path_re.captures_iter(trimmed) {
                let cand = cap
                    .get(1)
                    .or_else(|| cap.get(2))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                let norm = cand.strip_prefix("./").unwrap_or(cand).trim();
                if !norm.is_empty() {
                    out.insert(norm.to_string());
                    out.insert(norm.trim_end_matches('/').to_string());
                }
            }
        }
    }
    out
}

pub(super) struct AssembleProjectInput<'a> {
    pub(super) project_path: &'a str,
    pub(super) project_name: &'a str,
    pub(super) is_global: bool,
    pub(super) is_git: bool,
    pub(super) include_architecture: bool,
    pub(super) summary_only: bool,
    pub(super) raw_docs: Vec<RawSourceDoc>,
    pub(super) truth: RepoTruth,
    pub(super) timeline: Vec<MemoryTimelineEvent>,
}

pub(super) fn assemble_project_detail(input: AssembleProjectInput<'_>) -> ProjectMemoryDetail {
    let AssembleProjectInput {
        project_path,
        project_name,
        is_global,
        is_git,
        include_architecture,
        summary_only,
        raw_docs,
        truth,
        mut timeline,
    } = input;
    let project_id = stable_hash(project_path);
    let user_state = load_user_state();

    static PATH_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static SCRIPT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let path_re = PATH_RE.get_or_init(|| {
        Regex::new(
            r"`([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-/]+(?:\.[A-Za-z0-9_]+)?)`|`([A-Za-z0-9_.\-]+\.(?:rs|ts|tsx|js|jsx|py|go|vue|svelte|toml|json|yaml|yml|md|sh|sql|css|html))`",
        )
        .expect("valid path regex")
    });
    let script_re = SCRIPT_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(npm|pnpm|yarn|bun)\s+run\s+([a-zA-Z][a-zA-Z0-9:_\-]*)")
            .expect("valid script regex")
    });

    let mut sources = Vec::new();
    let mut facts = Vec::new();

    for doc in &raw_docs {
        let stale = is_doc_stale(doc.updated_at, truth.last_commit_dt, &truth.hot_dirs, &doc.content);
        let doc_exempt_paths = collect_doc_expected_absent_paths(doc, path_re);
        let ctx = FactExtractCtx {
            truth: &truth,
            is_global,
            doc_stale: stale,
            doc_exempt_paths: &doc_exempt_paths,
            path_re,
            script_re,
            user_state: &user_state,
            include_suggested_fix: !summary_only,
        };
        let extracted = extract_facts_from_doc(doc, &ctx);
        let line_count = doc.content.lines().count();
        sources.push(MemorySourceItem {
            id: doc.id.clone(),
            kind: doc.kind.clone(),
            agent_label: doc.agent_label.clone(),
            title: doc.title.clone(),
            path: doc.path.clone(),
            size_bytes: doc.size_bytes,
            updated_at: doc.updated_at.map(|d| d.to_rfc3339()),
            line_count,
            fact_count: extracted.len(),
            drift_count: 0,
            stale,
        });
        facts.extend(extracted);
    }

    // Batch `.gitignore` verification (single git check-ignore call) so codegen/local-ignored paths never false-flag!
    if is_git && !is_global {
        if let Some(ref root) = truth.root {
            let missing_paths: Vec<String> = facts
                .iter()
                .flat_map(|f| f.referenced_paths.iter())
                .filter(|pc| !pc.exists)
                .map(|pc| pc.path.clone())
                .collect();
            let ignored = batch_check_gitignored(root, &missing_paths);
            if !ignored.is_empty() {
                for f in &mut facts {
                    if f.status != "hallucinated" && f.status != "stale" {
                        continue;
                    }
                    let mut ignored_hits: Vec<String> = Vec::new();
                    for pc in &mut f.referenced_paths {
                        if !pc.exists {
                            let norm = pc.path.strip_prefix("./").unwrap_or(&pc.path);
                            if ignored.contains(norm)
                                || ignored.contains(norm.trim_end_matches('/'))
                            {
                                pc.exists = true;
                                ignored_hits.push(pc.path.clone());
                            }
                        }
                    }
                    if !ignored_hits.is_empty() && f.referenced_paths.iter().all(|pc| pc.exists) {
                        f.status = "verified".into();
                        f.confidence = "EXTRACTED".into();
                        f.evidence = format!(
                            "路径 `{}` 命中 .gitignore（本地构建/代码生成或私有目录，未入库属正常）",
                            ignored_hits.join(", ")
                        );
                        f.fix_prompt = None;
                        f.suggested_fix = None;
                    }
                }
            }
        }
    }

    // Merge cached LLM distilled facts if present (with source fingerprint & source-existence guard — FM-6)
    let mut llm_distilled_at = None;
    let mut llm_summary = None;
    let current_fp = truth.root.as_deref().map(project_docs_fingerprint);
    if let Some(cache_path) = llm_cache_path(&project_id) {
        if let Some(txt) = crate::system::read_file_capped_nofollow(&cache_path, 4 * 1024 * 1024) {
            if let Ok(cached) = serde_json::from_str::<CachedLlmDistill>(&txt) {
                let fp_stale = match (&cached.source_fingerprint, &current_fp) {
                    (Some(saved), Some(curr)) => saved != curr,
                    _ => false,
                };
                llm_distilled_at = Some(cached.distilled_at.clone());
                llm_summary = Some(if fp_stale {
                    format!("{}（注：文档自上次 AI 提炼后已有变更，建议重新提炼）", cached.summary)
                } else {
                    cached.summary.clone()
                });
                timeline.push(MemoryTimelineEvent {
                    timestamp: cached.distilled_at,
                    kind: "llm_distill".into(),
                    title: format!("AI 深度提炼完成（{}）", cached.model),
                    actor: cached.model,
                    files: vec!["本地缓存快照".into()],
                    commit_hash: None,
                });
                for mut f in cached.facts {
                    // Drop cached LLM facts whose source file was deleted from disk (FM-6).
                    if !is_global
                        && !f.source_path.is_empty()
                        && f.source_path != project_path
                        && !Path::new(&f.source_path).exists()
                    {
                        continue;
                    }
                    // When underlying docs changed since LLM distill, stale LLM hallucination/conflict alerts are no longer authoritative.
                    if fp_stale && matches!(f.status.as_str(), "hallucinated" | "conflict") {
                        continue;
                    }
                    f.pinned = user_state.pinned_ids.contains(&f.id);
                    f.dismissed = user_state.dismissed_ids.contains(&f.id);
                    if !is_global && !f.referenced_paths.is_empty() {
                        for pc in &mut f.referenced_paths {
                            pc.exists = check_path_exists(&pc.path, &truth);
                        }
                        if f.referenced_paths.iter().any(|pc| !pc.exists) && f.status == "verified" {
                            f.status = "hallucinated".into();
                            f.confidence = "AMBIGUOUS".into();
                            f.evidence = format!("{}（经本地仓库二次验真：存在失效路径）", f.evidence);
                        }
                    }
                    f.confidence = confidence_for_fact(&f.status, &f.origin, &f.evidence);
                    facts.push(f);
                }
            }
        }
    }

    let archive_source_ids: HashSet<String> = raw_docs
        .iter()
        .filter(|d| d.is_historical_archive)
        .map(|d| d.id.clone())
        .collect();
    let conflicts = detect_cross_doc_conflicts(&mut facts, &truth.package_managers, &archive_source_ids);

    let mut architecture = if !summary_only && include_architecture && !is_global {
        truth
            .root
            .as_deref()
            .and_then(|root| crate::memory_graph::analyze_code_architecture(root, &truth.rel_paths, &facts))
    } else {
        None
    };

    if !summary_only && !is_global {
        if let Some(root) = truth.root.as_deref() {
            verify_fact_code_symbols(&mut facts, root);
        }
    }

    // Sort: pinned -> active -> hallucinated/conflict -> LLM -> high-importance active rules -> stale archives
    facts.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then(a.dismissed.cmp(&b.dismissed))
            .then(board_priority(a).cmp(&board_priority(b)))
            .then(b.importance.cmp(&a.importance))
    });

    let mut kept = Vec::new();
    let mut normal_budget = 64usize;
    let mut dismissed_budget = 32usize;
    for f in facts {
        if f.dismissed {
            // Dismissed facts never consume the active normal_budget (FM-1) while remaining inspectable/restorable!
            if dismissed_budget > 0 {
                dismissed_budget -= 1;
                kept.push(f);
            }
        } else if f.pinned
            || f.origin == "llm"
            || matches!(f.status.as_str(), "hallucinated" | "conflict")
        {
            kept.push(f);
        } else if normal_budget > 0 {
            normal_budget -= 1;
            kept.push(f);
        }
    }
    let facts = kept;

    // Recompute per-source drift_count accurately after .gitignore exemption, conflict detection & symbol verification
    let mut drift_by_source: HashMap<&str, usize> = HashMap::new();
    for f in facts.iter().filter(|f| !f.dismissed) {
        if matches!(f.status.as_str(), "hallucinated" | "conflict" | "stale") {
            *drift_by_source.entry(f.source_id.as_str()).or_insert(0) += 1;
        }
    }
    for s in &mut sources {
        s.drift_count = *drift_by_source.get(s.id.as_str()).unwrap_or(&0);
    }

    timeline.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    timeline.truncate(24);

    let active_facts: Vec<&MemoryFact> = facts.iter().filter(|f| !f.dismissed).collect();
    let verified_count = active_facts.iter().filter(|f| f.status == "verified").count();
    let stale_count = active_facts.iter().filter(|f| f.status == "stale").count();
    let hallucinated_count = active_facts.iter().filter(|f| f.status == "hallucinated").count();
    let conflict_count = conflicts.len();
    let pinned_count = active_facts.iter().filter(|f| f.pinned).count();

    // Proportional calibrated trust score:
    // strict on small repos (<=10 facts: ~12pt/hallucination), smoothly scaled on large repos so
    // isolated issues flag clearly without unfairly trashing a 50-fact well-documented repository.
    let denom = (active_facts.len().max(10)) as f64;
    let scale = (10.0 / denom).min(1.0);
    let hall_penalty = (hallucinated_count as f64) * (4.0 + 8.0 * scale);
    let conf_penalty = (conflict_count as f64) * (4.0 + 6.0 * scale);
    let stale_penalty = ((stale_count as f64) * (1.2 + 1.8 * scale)).min(18.0);
    let penalty = (hall_penalty + conf_penalty + stale_penalty).round() as i32;
    let trust_score = (100 - penalty).clamp(15, 100) as u8;

    let mut bucket_map: HashMap<&str, usize> = HashMap::new();
    for s in &sources {
        *bucket_map.entry(s.kind.as_str()).or_insert(0) += 1;
    }
    let bucket_defs = [
        ("instruction", "核心指令"),
        ("doc", "项目文档"),
        ("claude_memory", "Claude 记忆"),
        ("codex_memory", "Codex 会话/记忆"),
        ("antigravity", "Antigravity"),
        ("agent_memory", "其他 Agent"),
    ];
    let source_buckets = bucket_defs
        .into_iter()
        .filter_map(|(k, label)| {
            let c = *bucket_map.get(k).unwrap_or(&0);
            if c > 0 {
                Some(SourceBucketCount {
                    kind: k.into(),
                    label: label.into(),
                    count: c,
                })
            } else {
                None
            }
        })
        .collect();

    let graph = if summary_only {
        MemoryGraph {
            nodes: vec![],
            edges: vec![],
        }
    } else {
        build_memory_graph(
            project_name,
            &truth.anchor,
            &sources,
            &facts,
            &conflicts,
            architecture.as_ref(),
        )
    };

    if let Some(ref mut arch) = architecture {
        let mut cs = crate::memory_graph::EdgeConfidenceSummary::default();
        for e in &graph.edges {
            match e.confidence.as_str() {
                "EXTRACTED" => cs.extracted += 1,
                "AMBIGUOUS" => cs.ambiguous += 1,
                _ => cs.inferred += 1,
            }
        }
        arch.confidence_summary = cs;
    }

    let summary = ProjectMemorySummary {
        id: project_id,
        name: project_name.to_string(),
        path: project_path.to_string(),
        is_git,
        is_global,
        last_code_commit: truth.anchor.last_commit_at.clone(),
        total_sources: sources.len(),
        total_facts: active_facts.len(),
        verified_count,
        stale_count,
        hallucinated_count,
        conflict_count,
        pinned_count,
        trust_score,
        llm_distilled_at,
        source_buckets,
    };

    if summary_only {
        return ProjectMemoryDetail {
            summary,
            truth_anchor: truth.anchor,
            sources: vec![],
            facts: vec![],
            conflicts: vec![],
            timeline: vec![],
            graph,
            llm_summary,
            undo_history: vec![],
            auto_fixable_count: 0,
            topics: vec![],
            architecture: None,
            scanned_at: Some(Utc::now().to_rfc3339()),
            from_cache: false,
        };
    }

    let auto_fixable_count = facts
        .iter()
        .filter(|f| {
            !f.dismissed
                && f.editable
                && f.suggested_fix
                    .as_ref()
                    .map(|sf| sf.confidence == "high")
                    .unwrap_or(false)
        })
        .count();
    let undo_history = load_undo_history_for_project(project_path);
    let topics = crate::memory_qa::extract_project_topics(&raw_docs);

    ProjectMemoryDetail {
        summary,
        truth_anchor: truth.anchor,
        sources,
        facts,
        conflicts,
        timeline,
        graph,
        llm_summary,
        undo_history,
        auto_fixable_count,
        topics,
        architecture,
        scanned_at: Some(Utc::now().to_rfc3339()),
        from_cache: false,
    }
}

/// Symbol-level grounding (FM-8 / Rule 10):
/// For active `verified` facts citing a real parsed source file (`.rs`/`.ts`/`.tsx`/`.py`/`.go`/`.js`),
/// verify backticked code identifiers (`foo_bar()`, `MyStruct`, `do_thing`) against BOTH the code graph's
/// `file_symbols` and the cited file's raw contents (zero false positives on private/local helpers).
pub(super) fn verify_fact_code_symbols(facts: &mut [MemoryFact], root: &Path) {
    let Some(file_symbols) = crate::memory_graph::lookup_cached_file_symbols(root) else {
        return;
    };
    if file_symbols.is_empty() {
        return;
    }
    static BACKTICK_SYM_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let sym_re = BACKTICK_SYM_RE.get_or_init(|| {
        Regex::new(r"`([A-Za-z_][A-Za-z0-9_]{3,48})(?:\(\))?`").expect("valid symbol regex")
    });

    let all_repo_symbols: HashSet<&str> = file_symbols
        .values()
        .flat_map(|v| v.iter().map(|s| s.as_str()))
        .collect();
    let mut file_text_cache: HashMap<String, Option<String>> = HashMap::new();

    for fact in facts.iter_mut() {
        if fact.dismissed || fact.status != "verified" || fact.origin == "llm" {
            continue;
        }
        let line_text = fact.raw_line.as_deref().unwrap_or(&fact.detail);
        if describes_expected_absent_path(line_text) {
            continue;
        }
        // Only check facts explicitly anchored to at least one existing parsed source code file.
        let code_files: Vec<String> = fact
            .referenced_paths
            .iter()
            .filter(|pc| pc.exists)
            .filter_map(|pc| {
                let norm = pc.path.strip_prefix("./").unwrap_or(&pc.path);
                let matched_rel = if file_symbols.contains_key(norm) {
                    Some(norm.to_string())
                } else {
                    let slash_norm = format!("/{norm}");
                    let mut suffix_matches: Vec<&String> = file_symbols
                        .keys()
                        .filter(|k| k.ends_with(&slash_norm))
                        .collect();
                    if suffix_matches.len() == 1 {
                        Some(suffix_matches.remove(0).clone())
                    } else {
                        None
                    }
                }?;
                // Require the file to have at least 1 parsed symbol so non-code/unparsed files are skipped.
                file_symbols
                    .get(&matched_rel)
                    .filter(|v| !v.is_empty())
                    .map(|_| matched_rel)
            })
            .collect();
        if code_files.is_empty() {
            continue;
        }

        let mut missing_syms: Vec<String> = Vec::new();
        for cap in sym_re.captures_iter(line_text) {
            let Some(m0) = cap.get(0) else { continue };
            let Some(sym_m) = cap.get(1) else { continue };
            let raw_span = m0.as_str();
            let sym = sym_m.as_str();
            let is_call_syntax = raw_span.ends_with("()`");
            let is_snake_code = sym.contains('_') && sym.chars().any(|c| c.is_ascii_lowercase());
            let is_camel_type = sym.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && sym.chars().any(|c| c.is_ascii_lowercase())
                && sym.chars().skip(1).any(|c| c.is_ascii_uppercase());
            if !(is_call_syntax || is_snake_code || is_camel_type) {
                continue;
            }
            if sym.len() < 5 || is_command_negated_in_line(line_text, m0.start(), m0.end()) {
                continue;
            }
            // Skip well-known framework/stdlib/protocol names
            if matches!(
                sym,
                "HashMap" | "HashSet" | "BTreeMap" | "PathBuf" | "DateTime" | "Option" | "Result"
                    | "String" | "VecDeque" | "OnceLock" | "TypeScript" | "JavaScript" | "GraphQL"
                    | "PostgreSQL" | "SQLite" | "GitHub" | "GitLab" | "OpenAI" | "Anthropic"
                    | "ClaudeCode" | "TailWind" | "TailwindCSS" | "WebSocket" | "LocalStorage"
                    | "useState" | "useEffect" | "useMemo" | "useCallback" | "useRef"
            ) {
                continue;
            }
            // 1. Check symbol graph first (fast path)
            if all_repo_symbols.contains(sym) {
                continue;
            }
            // 2. Confirm against actual raw text of every cited code file (zero false positives on private fns/fields!)
            let found_in_cited_files = code_files.iter().any(|rel| {
                let text_opt = file_text_cache.entry(rel.clone()).or_insert_with(|| {
                    crate::system::confined_non_symlink_under(root, &root.join(rel), false)
                        .and_then(|safe| crate::system::read_file_capped_nofollow(&safe, 512 * 1024))
                });
                match text_opt {
                    Some(text) => text.contains(sym),
                    None => true,
                }
            });
            if !found_in_cited_files && !missing_syms.iter().any(|s| s == sym) {
                missing_syms.push(sym.to_string());
            }
        }

        if !missing_syms.is_empty() {
            let syms_joined = missing_syms.join("`, `");
            let files_joined = code_files.join(", ");
            fact.status = "hallucinated".into();
            fact.confidence = "AMBIGUOUS".into();
            fact.evidence = format!(
                "符号级漂移告警：文件 `{files_joined}` 存在，但引用的代码符号 `{syms_joined}` 在对应源码与符号图中均未找到（可能已重命名或删除）"
            );
            let ln = fact.line_number.unwrap_or(1);
            fact.fix_prompt = Some(format!(
                "请核对 `{}` 第 {ln} 行：引用的符号 `{syms_joined}` 在 `{files_joined}` 中已不存在，请更新为最新符号名或移除过时说明。",
                fact.source_label
            ));
        }
    }
}

pub(super) fn empty_project_detail(path: &str, name: &str, is_global: bool) -> ProjectMemoryDetail {
    ProjectMemoryDetail {
        summary: ProjectMemorySummary {
            id: stable_hash(path),
            name: name.into(),
            path: path.into(),
            is_git: false,
            is_global,
            last_code_commit: None,
            total_sources: 0,
            total_facts: 0,
            verified_count: 0,
            stale_count: 0,
            hallucinated_count: 0,
            conflict_count: 0,
            pinned_count: 0,
            trust_score: 100,
            llm_distilled_at: None,
            source_buckets: vec![],
        },
        truth_anchor: ProjectTruthAnchor {
            package_manager: None,
            tech_stack: vec![],
            declared_deps_count: 0,
            real_files_count: 0,
            top_dirs: vec![],
            recent_hot_dirs: vec![],
            git_branch: None,
            last_commit_at: None,
        },
        sources: vec![],
        facts: vec![],
        conflicts: vec![],
        timeline: vec![],
        graph: MemoryGraph {
            nodes: vec![],
            edges: vec![],
        },
        llm_summary: None,
        undo_history: vec![],
        auto_fixable_count: 0,
        topics: vec![],
        architecture: None,
        scanned_at: Some(Utc::now().to_rfc3339()),
        from_cache: false,
    }
}

pub(super) fn status_priority(status: &str) -> u8 {
    match status {
        "hallucinated" => 0,
        "conflict" => 1,
        "stale" => 2,
        "verified" => 3,
        _ => 4,
    }
}

pub(super) fn board_priority(f: &MemoryFact) -> u8 {
    if f.status == "hallucinated" {
        return 0;
    }
    if f.status == "conflict" {
        return 1;
    }
    if f.origin == "llm" {
        return 2;
    }
    if f.source_kind == "instruction" && f.status != "stale" {
        return 3;
    }
    if f.status == "verified" {
        return 4;
    }
    if f.status == "stale" {
        return 5;
    }
    6
}

pub(super) fn is_doc_stale(
    doc_mtime: Option<DateTime<Utc>>,
    last_commit: Option<DateTime<Utc>>,
    hot_dirs: &HashSet<String>,
    content: &str,
) -> bool {
    let (Some(dm), Some(lc)) = (doc_mtime, last_commit) else {
        return false;
    };
    let lag_days = (lc - dm).num_days();
    if lag_days < 14 {
        return false;
    }
    if hot_dirs.is_empty() {
        return lag_days >= 30;
    }
    hot_dirs.iter().any(|d| content.contains(d))
}

