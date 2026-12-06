use super::GitDiffImpactReport;
use crate::guard::redact_secrets_in_text;
use crate::memory::{MemoryFact, ProjectMemoryDetail};

fn md_code(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '`' => out.push('\''),
            '|' => out.push_str("\\|"),
            _ => out.push(ch),
        }
    }
    out
}

fn md_prose(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '|' => out.push_str("\\|"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a `GitDiffImpactReport` as a clean Markdown summary suitable for PR comments or CI logs.
pub fn render_diff_impact_markdown(report: &GitDiffImpactReport) -> String {
    let shown_deps = report.direct_dependents.len() + report.transitive_dependents.len();
    let trunc_note = if report.total_blast_radius > shown_deps {
        format!("，已展示前 {shown_deps}")
    } else {
        String::new()
    };
    let mut md = format!(
        "### Cage Git 改动爆炸半径体检 · `{}`\n\n- 风险等级：**{}** · {}\n- 改动文件：**{}** · 触及核心枢纽：**{}** · 波及范围：**{}**（直接 {} · 传递 {}{trunc_note}）\n",
        md_code(&report.base_ref),
        md_prose(&report.overall_risk_level.to_ascii_uppercase()),
        md_prose(&report.risk_summary),
        report.changed_files.len(),
        report.god_nodes_touched,
        report.total_blast_radius,
        report.direct_dependents.len(),
        report.transitive_dependents.len(),
    );
    if !report.changed_files.is_empty() {
        md.push_str("\n#### 改动文件\n");
        for cf in report.changed_files.iter().take(15) {
            let hub = if cf.is_god_node { " · 核心枢纽" } else { "" };
            md.push_str(&format!(
                "- `[{}]` `{}` (直接依赖 {}){hub}\n",
                md_code(&cf.git_status),
                md_code(&cf.path),
                cf.direct_dependents_count
            ));
        }
    }
    if !report.direct_dependents.is_empty() {
        md.push_str("\n#### 1 跳直接波及文件\n");
        for d in report.direct_dependents.iter().take(15) {
            md.push_str(&format!("- `{}`\n", md_code(&d.path)));
        }
    }
    if !report.stale_doc_hints.is_empty() {
        md.push_str("\n#### 文档与记忆同步提示\n");
        for h in &report.stale_doc_hints {
            md.push_str(&format!(
                "- `{}` · {}\n",
                md_code(&h.doc_path),
                md_prose(&h.reason)
            ));
        }
    }
    redact_secrets_in_text(&md)
}

/// Render a Graphify-inspired `GRAPH_REPORT.md` snapshot usable by both humans and coding agents.
pub fn render_graph_report_markdown(detail: &ProjectMemoryDetail) -> String {
    render_graph_report_markdown_inner(detail, true)
}

/// QA-safe Graph report renderer: omits `## 待核验漂移与冲突` so hallucinated/conflicting lines
/// are never re-ingested into QA search hits as authoritative architecture knowledge (FM-3).
pub(crate) fn render_graph_report_markdown_for_qa(detail: &ProjectMemoryDetail) -> String {
    render_graph_report_markdown_inner(detail, false)
}

fn render_graph_report_markdown_inner(detail: &ProjectMemoryDetail, include_drift: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {} · 项目知识图谱报告\n\n", md_prose(&detail.summary.name)));
    out.push_str(&format!(
        "- 仓库路径：`{}`\n- 可信度评分：**{} / 100**（已核验 {} · 疑似幻觉 {} · 冲突 {} · 疑似过期 {}）\n",
        md_code(&detail.summary.path),
        detail.summary.trust_score,
        detail.summary.verified_count,
        detail.summary.hallucinated_count,
        detail.summary.conflict_count,
        detail.summary.stale_count,
    ));
    if !detail.truth_anchor.tech_stack.is_empty() {
        let stack = detail
            .truth_anchor
            .tech_stack
            .iter()
            .map(|s| md_prose(s))
            .collect::<Vec<_>>()
            .join(" / ");
        out.push_str(&format!("- 技术栈：{stack}\n"));
    }
    if let Some(ref pm) = detail.truth_anchor.package_manager {
        out.push_str(&format!("- 包管理器：`{}`\n", md_code(pm)));
    }

    if let Some(ref arch) = detail.architecture {
        out.push_str(&format!(
            "- 代码拓扑：解析 **{}** 个源文件 · 提取 **{}** 个公开符号 · **{}** 条确定性依赖边\n",
            arch.files_parsed, arch.symbols_extracted, arch.import_edges_count
        ));
        out.push_str(&format!(
            "- 图谱边置信分布：`EXTRACTED` {} · `INFERRED` {} · `AMBIGUOUS` {}\n\n",
            arch.confidence_summary.extracted,
            arch.confidence_summary.inferred,
            arch.confidence_summary.ambiguous,
        ));

        if !arch.god_nodes.is_empty() {
            out.push_str("## 核心枢纽节点（God Nodes）\n\n");
            out.push_str("| 文件路径 | 所属社区 | 被依赖 (In) | 依赖 (Out) | 文档提及 | 关键符号 |\n");
            out.push_str("| --- | --- | ---: | ---: | ---: | --- |\n");
            for g in &arch.god_nodes {
                let syms = if g.symbols.is_empty() {
                    "—".to_string()
                } else {
                    g.symbols
                        .iter()
                        .take(4)
                        .map(|s| md_code(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out.push_str(&format!(
                    "| `{}` | `{}` | {} | {} | {} | `{}` |\n",
                    md_code(&g.path),
                    md_code(&g.community_label),
                    g.in_degree,
                    g.out_degree,
                    g.doc_mentions,
                    syms
                ));
            }
            out.push('\n');
        }

        if !arch.undocumented_hubs.is_empty() {
            out.push_str("## 记忆盲区（高依赖但零文档覆盖）\n\n");
            for g in &arch.undocumented_hubs {
                out.push_str(&format!(
                    "- `{}`（所属 `{}`，被 {} 个模块依赖，但当前记忆文档零提及）\n",
                    md_code(&g.path),
                    md_code(&g.community_label),
                    g.in_degree
                ));
            }
            out.push('\n');
        }

        if !arch.communities.is_empty() {
            out.push_str("## 架构社区聚类（Communities）\n\n");
            out.push_str("| 社区模块 | 文件数 | 符号数 | 内聚度 | 文档记忆 | 核心文件 |\n");
            out.push_str("| --- | ---: | ---: | ---: | ---: | --- |\n");
            for c in &arch.communities {
                let topf = c
                    .top_files
                    .iter()
                    .take(3)
                    .map(|f| format!("`{}`", md_code(f)))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "| `{}` | {} | {} | {}% | {} | {} |\n",
                    md_code(&c.label),
                    c.file_count,
                    c.symbol_count,
                    c.cohesion,
                    c.doc_fact_count,
                    topf
                ));
            }
            out.push('\n');
        }

        if !arch.cross_bridges.is_empty() {
            out.push_str("## 跨社区桥接依赖\n\n");
            for b in &arch.cross_bridges {
                out.push_str(&format!(
                    "- `{}` (`{}`) → `{}` (`{}`) `[{}]`\n",
                    md_code(&b.from_file),
                    md_code(&b.from_community),
                    md_code(&b.to_file),
                    md_code(&b.to_community),
                    md_code(&b.confidence)
                ));
            }
            out.push('\n');
        }

        if !arch.inline_rationales.is_empty() {
            out.push_str("## 代码内联设计注释（WHY / NOTE）\n\n");
            for r in arch.inline_rationales.iter().take(16) {
                out.push_str(&format!(
                    "- `[{}]` `{}` L{}：{}\n",
                    md_code(&r.tag),
                    md_code(&r.path),
                    r.line_number,
                    md_prose(&redact_secrets_in_text(&r.text))
                ));
            }
            out.push('\n');
        }
    }

    let verified_facts: Vec<&MemoryFact> = detail
        .facts
        .iter()
        .filter(|f| !f.dismissed && f.status == "verified")
        .take(20)
        .collect();
    if !verified_facts.is_empty() {
        out.push_str("## 已核验核心记忆\n\n");
        for f in verified_facts {
            let ln = f.line_number.map(|l| format!(":L{l}")).unwrap_or_default();
            out.push_str(&format!(
                "- **[{}]** {}（`{}{}`）\n",
                md_prose(&f.confidence),
                md_prose(&redact_secrets_in_text(&f.title)),
                md_code(&f.source_label),
                ln
            ));
        }
        out.push('\n');
    }

    if include_drift {
        let drift_facts: Vec<&MemoryFact> = detail
            .facts
            .iter()
            .filter(|f| !f.dismissed && matches!(f.status.as_str(), "hallucinated" | "conflict"))
            .collect();
        if !drift_facts.is_empty() {
            out.push_str("## 待核验漂移与冲突\n\n");
            for f in drift_facts {
                let ln = f.line_number.map(|l| format!(":L{l}")).unwrap_or_default();
                out.push_str(&format!(
                    "- **[{}]** `{}{}` — {}\n",
                    md_prose(&f.status),
                    md_code(&f.source_label),
                    ln,
                    md_prose(&redact_secrets_in_text(&f.evidence))
                ));
            }
            out.push('\n');
        }
    }

    redact_secrets_in_text(&out)
}

