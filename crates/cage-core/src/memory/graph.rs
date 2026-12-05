use super::{
    GraphEdge, GraphNode, MemoryConflict, MemoryFact, MemoryGraph, MemorySourceItem,
    ProjectTruthAnchor,
};
use std::collections::{HashMap, HashSet};

pub(super) fn build_memory_graph(
    project_name: &str,
    truth_anchor: &ProjectTruthAnchor,
    sources: &[MemorySourceItem],
    facts: &[MemoryFact],
    conflicts: &[MemoryConflict],
    architecture: Option<&crate::memory_graph::ArchitectureInsights>,
) -> MemoryGraph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut edge_dedup: HashSet<(String, String, String)> = HashSet::new();

    let mut push_edge = |from: String, to: String, kind: &str, label: Option<String>, confidence: &str| {
        let key = (from.clone(), to.clone(), kind.to_string());
        if edge_dedup.insert(key) {
            edges.push(GraphEdge {
                from,
                to,
                kind: kind.to_string(),
                label,
                confidence: confidence.to_string(),
            });
        }
    };

    let active_facts: Vec<&MemoryFact> = facts.iter().filter(|f| !f.dismissed).collect();
    let total_issues = active_facts
        .iter()
        .filter(|f| matches!(f.status.as_str(), "hallucinated" | "conflict"))
        .count();

    nodes.push(GraphNode {
        id: "root".into(),
        kind: "project".into(),
        label: project_name.into(),
        status: if total_issues > 0 { "hallucinated" } else { "verified" }.into(),
        category: "project".into(),
        ref_id: None,
        subtitle: Some(
            if truth_anchor.tech_stack.is_empty() {
                format!("{} 份记忆源", sources.len())
            } else {
                truth_anchor.tech_stack.join(" · ")
            },
        ),
        count: active_facts.len(),
        fixable: false,
        pinned: false,
    });

    // Count active facts per source so every source with active facts is included
    let mut active_by_source: HashMap<&str, Vec<&MemoryFact>> = HashMap::new();
    for f in &active_facts {
        active_by_source.entry(f.source_id.as_str()).or_default().push(f);
    }

    let mut sorted_sources: Vec<&MemorySourceItem> = sources.iter().collect();
    sorted_sources.sort_by(|a, b| {
        b.drift_count
            .cmp(&a.drift_count)
            .then((b.kind == "instruction").cmp(&(a.kind == "instruction")))
            .then(
                active_by_source
                    .get(b.id.as_str())
                    .map(|v| v.len())
                    .unwrap_or(0)
                    .cmp(&active_by_source.get(a.id.as_str()).map(|v| v.len()).unwrap_or(0)),
            )
            .then(a.title.cmp(&b.title))
    });

    let mut chosen_sources: Vec<&MemorySourceItem> = Vec::new();
    let mut chosen_src_ids: HashSet<String> = HashSet::new();
    for s in sorted_sources {
        let has_active = active_by_source.contains_key(s.id.as_str());
        if has_active || chosen_sources.len() < 16 {
            chosen_src_ids.insert(s.id.clone());
            chosen_sources.push(s);
        }
    }

    // Layer 1: Source Ecosystem Groups (`group:<kind>`)
    let group_labels: HashMap<&str, &str> = HashMap::from([
        ("instruction", "核心指令"),
        ("doc", "项目文档"),
        ("claude_memory", "Claude 记忆"),
        ("codex_memory", "Codex 会话"),
        ("antigravity", "Antigravity"),
        ("agent_memory", "其他 Agent"),
    ]);
    let mut group_counts: HashMap<String, (usize, usize)> = HashMap::new();
    for s in &chosen_sources {
        let ent = group_counts.entry(s.kind.clone()).or_insert((0, 0));
        ent.0 += 1;
        ent.1 += s.drift_count;
    }
    let group_order = [
        "instruction",
        "doc",
        "claude_memory",
        "codex_memory",
        "antigravity",
        "agent_memory",
    ];
    for kind in group_order {
        if let Some(&(cnt, drift)) = group_counts.get(kind) {
            let gid = format!("group:{kind}");
            let label = group_labels.get(kind).copied().unwrap_or(kind);
            nodes.push(GraphNode {
                id: gid.clone(),
                kind: "group".into(),
                label: label.into(),
                status: if drift > 0 { "hallucinated" } else { "verified" }.into(),
                category: kind.into(),
                ref_id: Some(kind.into()),
                subtitle: Some(if drift > 0 {
                    format!("{cnt} 份 · 异常 {drift}")
                } else {
                    format!("{cnt} 份")
                }),
                count: cnt,
                fixable: false,
                pinned: false,
            });
            push_edge("root".into(), gid, "contains", None, "EXTRACTED");
        }
    }

    // Layer 2: ALL relevant Memory Sources
    for s in &chosen_sources {
        let fact_cnt = active_by_source.get(s.id.as_str()).map(|v| v.len()).unwrap_or(0);
        let has_conflict = active_by_source
            .get(s.id.as_str())
            .map(|v| v.iter().any(|f| f.status == "conflict"))
            .unwrap_or(false);
        let st = if s.drift_count > 0 {
            if has_conflict
                && !active_by_source
                    .get(s.id.as_str())
                    .map(|v| v.iter().any(|f| f.status == "hallucinated"))
                    .unwrap_or(false)
            {
                "conflict"
            } else {
                "hallucinated"
            }
        } else if s.stale {
            "stale"
        } else {
            "verified"
        };
        let sub = if s.drift_count > 0 {
            format!("{} · {} 条 · 异常 {}", s.agent_label, fact_cnt, s.drift_count)
        } else if s.stale {
            format!("{} · {} 条 · 长期未更新", s.agent_label, fact_cnt)
        } else {
            format!("{} · {} 条", s.agent_label, fact_cnt)
        };
        nodes.push(GraphNode {
            id: s.id.clone(),
            kind: "source".into(),
            label: truncate_chars(&s.title, 48),
            status: st.into(),
            category: s.kind.clone(),
            ref_id: Some(s.id.clone()),
            subtitle: Some(sub),
            count: fact_cnt,
            fixable: false,
            pinned: false,
        });
        let parent_group = format!("group:{}", s.kind);
        if group_counts.contains_key(&s.kind) {
            push_edge(parent_group, s.id.clone(), "contains", None, "EXTRACTED");
        } else {
            push_edge("root".into(), s.id.clone(), "contains", None, "EXTRACTED");
        }
    }

    // Layer 3: ALL Active Memory Facts + Layer 4: Code Anchors (Real Files, God Nodes, Ghost Paths, Rename Targets, Modules/Toolchain)
    let mut added_fact_ids: HashSet<String> = HashSet::new();
    let mut code_nodes_map: HashMap<String, GraphNode> = HashMap::new();
    let mut code_order: Vec<String> = Vec::new();

    let god_map: HashMap<&str, &crate::memory_graph::GodNode> = architecture
        .map(|a| a.god_nodes.iter().map(|g| (g.path.as_str(), g)).collect())
        .unwrap_or_default();

    let mut ensure_code_node = |code_id: String,
                                label: String,
                                status: &str,
                                category: &str,
                                ref_path: String|
     -> bool {
        if let Some(existing) = code_nodes_map.get_mut(&code_id) {
            existing.count += 1;
            if status == "hallucinated" {
                existing.status = "hallucinated".into();
            }
            if category == "god_node" {
                existing.category = "god_node".into();
            }
            true
        } else {
            code_order.push(code_id.clone());
            code_nodes_map.insert(
                code_id.clone(),
                GraphNode {
                    id: code_id,
                    kind: "code".into(),
                    label,
                    status: status.into(),
                    category: category.into(),
                    ref_id: Some(ref_path),
                    subtitle: None,
                    count: 1,
                    fixable: false,
                    pinned: false,
                },
            );
            false
        }
    };

    for f in &active_facts {
        if !chosen_src_ids.contains(&f.source_id) {
            continue;
        }
        added_fact_ids.insert(f.id.clone());
        let line_hint = f
            .line_number
            .map(|n| format!("{} · 第 {n} 行", f.source_label))
            .unwrap_or_else(|| f.source_label.clone());
        nodes.push(GraphNode {
            id: f.id.clone(),
            kind: "fact".into(),
            label: truncate_chars(&f.title, 54),
            status: f.status.clone(),
            category: f.category.clone(),
            ref_id: Some(f.id.clone()),
            subtitle: Some(truncate_chars(&line_hint, 44)),
            count: f.referenced_paths.len(),
            fixable: f.suggested_fix.is_some(),
            pinned: f.pinned,
        });
        push_edge(
            f.source_id.clone(),
            f.id.clone(),
            "extracts",
            None,
            if f.origin == "llm" { "INFERRED" } else { "EXTRACTED" },
        );

        // Code anchors from explicit referenced paths
        let mut linked_any_code = false;
        for pc in &f.referenced_paths {
            let norm = pc.path.trim_start_matches("./").trim_end_matches('/');
            if norm.is_empty() {
                continue;
            }
            linked_any_code = true;
            let cid = format!("code:{norm}");
            let is_broken = !pc.exists && f.status != "verified";
            let st = if !is_broken { "verified" } else { "hallucinated" };
            let cat = if god_map.contains_key(norm) {
                "god_node"
            } else if norm.contains('.') {
                "file"
            } else {
                "dir"
            };
            ensure_code_node(cid.clone(), norm.to_string(), st, cat, norm.to_string());
            push_edge(
                f.id.clone(),
                cid.clone(),
                if !is_broken { "references" } else { "broken_ref" },
                None,
                if !is_broken { "EXTRACTED" } else { "AMBIGUOUS" },
            );

            // If this ghost path has a deterministic rename/fuzzy suggestion, connect ghost -> real target!
            if is_broken {
                if let Some(ref sf) = f.suggested_fix {
                    if matches!(sf.kind.as_str(), "path_rename" | "path_fuzzy") {
                        let old_norm = sf.old_token.trim_start_matches("./").trim_end_matches('/');
                        let new_norm = sf.new_token.trim_start_matches("./").trim_end_matches('/');
                        if old_norm == norm && !new_norm.is_empty() {
                            let target_cid = format!("code:{new_norm}");
                            ensure_code_node(
                                target_cid.clone(),
                                new_norm.to_string(),
                                "verified",
                                "rename_target",
                                new_norm.to_string(),
                            );
                            push_edge(
                                cid,
                                target_cid,
                                "rename_hint",
                                Some(sf.label.clone()),
                                if sf.kind == "path_rename" { "EXTRACTED" } else { "INFERRED" },
                            );
                        }
                    }
                }
            }
        }

        // Toolchain anchor when package manager drift or command fact mentions pm
        if let Some(ref pm) = truth_anchor.package_manager {
            let text_lc = format!("{} {}", f.title, f.detail).to_ascii_lowercase();
            let mentions_pm = ["pnpm", "npm ", "yarn ", "bun ", "cargo "]
                .iter()
                .any(|k| text_lc.contains(k));
            if mentions_pm {
                let cid = format!("code:toolchain:{pm}");
                let is_drift = f
                    .suggested_fix
                    .as_ref()
                    .map(|sf| sf.kind == "command_pm")
                    .unwrap_or(false)
                    || (f.status == "hallucinated" && f.evidence.contains(pm));
                ensure_code_node(
                    cid.clone(),
                    format!("包管理器 · {pm}"),
                    "verified",
                    "toolchain",
                    pm.clone(),
                );
                push_edge(
                    f.id.clone(),
                    cid,
                    if is_drift { "broken_ref" } else { "references" },
                    None,
                    if is_drift { "AMBIGUOUS" } else { "EXTRACTED" },
                );
                linked_any_code = true;
            }
        }

        // Top-level directory module anchor when a fact mentions a real repo directory
        if !linked_any_code {
            let combined = format!("{} {}", f.title, f.detail);
            for dir in &truth_anchor.top_dirs {
                if dir.len() >= 3
                    && (combined.contains(&format!("{dir}/")) || combined.contains(&format!("`{dir}`")))
                {
                    let cid = format!("code:dir:{dir}");
                    ensure_code_node(
                        cid.clone(),
                        format!("{dir}/"),
                        "verified",
                        "dir",
                        dir.clone(),
                    );
                    push_edge(f.id.clone(), cid, "references", None, "INFERRED");
                    break;
                }
            }
        }
    }

    // Graphify Fusion: surface top God Nodes (architectural hubs, including undocumented blind spots)
    // and deterministic cross-hub `imports` edges directly inside the Layer 4 code anchor column!
    if let Some(arch) = architecture {
        for g in arch.god_nodes.iter().take(6) {
            let cid = format!("code:{}", g.path);
            let st = if g.undocumented { "stale" } else { "verified" };
            let already_linked =
                ensure_code_node(cid.clone(), g.path.clone(), st, "god_node", g.path.clone());
            // Connect to root when no fact references this God Node so hubs are always reachable in topology
            if !already_linked {
                push_edge(
                    "root".into(),
                    cid,
                    "community_member",
                    Some(g.community_label.clone()),
                    "EXTRACTED",
                );
            }
        }
        for b in arch.cross_bridges.iter().take(10) {
            let from_cid = format!("code:{}", b.from_file);
            let to_cid = format!("code:{}", b.to_file);
            if code_nodes_map.contains_key(&from_cid) && code_nodes_map.contains_key(&to_cid) {
                push_edge(
                    from_cid,
                    to_cid,
                    "imports",
                    Some(format!("{} → {}", b.from_community, b.to_community)),
                    &b.confidence,
                );
            }
        }
    }

    // Finalize code anchor subtitles & append in deterministic order (ghost paths -> God Nodes -> rename targets -> ref count)
    code_order.sort_by(|a, b| {
        let na = &code_nodes_map[a];
        let nb = &code_nodes_map[b];
        (nb.status == "hallucinated")
            .cmp(&(na.status == "hallucinated"))
            .then((nb.category == "god_node").cmp(&(na.category == "god_node")))
            .then((nb.category == "rename_target").cmp(&(na.category == "rename_target")))
            .then(nb.count.cmp(&na.count))
            .then(na.label.cmp(&nb.label))
    });
    for cid in code_order {
        if let Some(mut cn) = code_nodes_map.remove(&cid) {
            if cn.category == "god_node" {
                if let Some(g) = god_map.get(cn.label.as_str()) {
                    let blind = if g.undocumented { " · 无文档覆盖" } else { "" };
                    cn.subtitle = Some(format!(
                        "核心枢纽 · 被依赖 {} · {}{}",
                        g.in_degree, g.community_label, blind
                    ));
                } else {
                    cn.subtitle = Some(format!("核心枢纽 · {} 处关联", cn.count));
                }
            } else {
                let state_txt = if cn.status == "hallucinated" {
                    "不存在"
                } else if cn.category == "rename_target" {
                    "建议迁移目标"
                } else if cn.category == "toolchain" {
                    "仓库锁文件锚点"
                } else {
                    "真实存在"
                };
                cn.subtitle = Some(format!("{state_txt} · {} 处关联", cn.count));
            }
            nodes.push(cn);
        }
    }

    for c in conflicts {
        if added_fact_ids.contains(&c.left_fact_id) && added_fact_ids.contains(&c.right_fact_id) {
            push_edge(
                c.left_fact_id.clone(),
                c.right_fact_id.clone(),
                "conflict",
                Some(c.topic.clone()),
                "AMBIGUOUS",
            );
        }
    }

    MemoryGraph { nodes, edges }
}

pub(super) fn has_rule_keyword(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    [
        "必须", "禁止", "严禁", "不要", "切勿", "默认", "优先", "决定", "采用", "架构", "注意", "避坑",
        "约定", "规范", "铁律", "绝不允许", "教训", "must ", "never ", "do not ", "always ", "avoid ",
        "critical", "important", "rule",
    ]
    .iter()
    .any(|k| lc.contains(k))
}

pub(super) fn classify_fact_category(heading: &str, text: &str) -> String {
    let combined = format!("{heading} {text}").to_ascii_lowercase();
    if [
        "禁止", "严禁", "不得", "切勿", "不要", "红线", "铁律", "安全", "规范", "约束", "绝不允许",
        "never", "must not", "do not", "forbid", "always ",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "constraint".into();
    }
    if [
        "坑", "故障", "事故", "复盘", "避坑", "陷阱", "教训", "lessons", "workaround", "gotcha", "bug",
        "报错", "失败", "兼容",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "gotcha".into();
    }
    if [
        "pnpm ", "npm ", "yarn ", "cargo ", "pytest", "docker ", "make ", "uvicorn ", "git ",
        "tauri build", "tauri dev", "验证命令", "常用命令", "build command",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "command".into();
    }
    if [
        "决策", "决定", "选型", "方案", "路线", "切换", "迁移", "放弃", "phase", "adr", "decided",
        "chosen", "route",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "decision".into();
    }
    "architecture".into()
}

pub(super) fn strip_markdown_prefix(s: &str) -> String {
    let mut t = s.trim();
    for p in ["- ", "* ", "> ", "• "] {
        if let Some(rest) = t.strip_prefix(p) {
            t = rest.trim();
        }
    }
    let bytes = t.as_bytes();
    if bytes.len() > 2 && bytes[0].is_ascii_digit() {
        if let Some(idx) = t.find(". ") {
            if idx <= 3 {
                t = t[idx + 2..].trim();
            }
        } else if let Some(idx) = t.find('、') {
            if idx <= 3 {
                t = t[idx + '、'.len_utf8()..].trim();
            }
        }
    }
    t.replace("**", "").trim().to_string()
}

pub(super) fn make_concise_title(cleaned: &str, heading: &str) -> String {
    if let Some((head, _)) = cleaned.split_once('：') {
        if head.chars().count() >= 4 && head.chars().count() <= 32 {
            return truncate_chars(cleaned, 56);
        }
    }
    let base = truncate_chars(cleaned, 58);
    if base.chars().count() < 16 && !heading.is_empty() {
        truncate_chars(&format!("{heading} · {base}"), 62)
    } else {
        base
    }
}

pub(super) fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
