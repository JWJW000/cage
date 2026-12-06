use super::retrieval::{fnv1a, split_doc_into_sections, truncate_chars};
use super::{DocChunk, MemoryTopicDigest};
use crate::memory::RawSourceDoc;
use std::collections::HashSet;

// ---------------------------------------------------------------------------
// 1. Automatic Business / Domain Topic Digests (Replaces Flat .md File Walls)
// ---------------------------------------------------------------------------

pub(crate) fn extract_project_topics(raw_docs: &[RawSourceDoc]) -> Vec<MemoryTopicDigest> {
    let mut ranked_docs: Vec<&RawSourceDoc> = raw_docs.iter().collect();
    ranked_docs.sort_by(|a, b| {
        doc_topic_priority(b)
            .cmp(&doc_topic_priority(a))
            .then(b.updated_at.cmp(&a.updated_at))
            .then(b.size_bytes.cmp(&a.size_bytes))
    });

    let mut topics = Vec::new();
    let mut seen_titles = HashSet::new();

    for doc in ranked_docs {
        if doc.is_historical_archive && topics.len() >= 8 {
            continue;
        }
        let sections = split_doc_into_sections(doc);
        let has_subheadings = sections
            .iter()
            .any(|s| s.text.lines().next().map(|l| l.trim().starts_with("##")).unwrap_or(false));
        let per_doc_limit = if is_core_memory_doc(doc) { 8 } else { 2 };

        // Rank sections within doc so major business/delivery/architecture sections across the
        // ENTIRE document surface instead of getting cut off by early repetitive sub-bullets!
        let mut scored_secs: Vec<(i32, DocChunk)> = Vec::new();
        for sec in sections {
            let first_line = sec.text.lines().next().unwrap_or("").trim();
            let heading_level = first_line.chars().take_while(|&c| c == '#').count();
            if has_subheadings && heading_level <= 1 {
                continue;
            }
            let clean_title = clean_heading_title(&sec.heading);
            let t_chars = clean_title.chars().count();
            if !(3..=44).contains(&t_chars) || is_boilerplate_heading(&clean_title) {
                continue;
            }
            if sec.text.chars().count() < 60 {
                continue;
            }
            let mut s_score: i32 = if heading_level == 2 { 30 } else { 18 };
            let lc = clean_title.to_ascii_lowercase();
            // Boost high-signal business, delivery, data, ops, and architecture domains
            if [
                "交付", "对账", "需求", "清单", "补量", "追新", "调度", "数据", "模型", "存储",
                "通道", "出版", "事故", "复盘", "攻坚", "排期", "架构", "运维", "安全", "核心",
                "delivery", "architecture", "model", "pipeline", "security", "workflow",
            ]
            .iter()
            .any(|k| lc.contains(k))
            {
                s_score += 24;
            }
            // Mildly demote repetitive numbered rule/date items so one group doesn't monopolize all slots
            if clean_title.starts_with("红线 ") || clean_title.starts_with("202") {
                s_score -= 14;
            }
            scored_secs.push((s_score, sec));
        }
        scored_secs.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.line_start.cmp(&b.1.line_start)));

        let mut taken = 0usize;
        for (_, sec) in scored_secs {
            let clean_title = clean_heading_title(&sec.heading);
            let dedup_key = clean_title.to_ascii_lowercase();
            if !seen_titles.insert(dedup_key) {
                continue;
            }
            let snippet = build_section_preview(&sec.text, 128);
            if snippet.is_empty() {
                continue;
            }
            let sample_query = format!("「{clean_title}」的具体口径、关联清单与核心结论是什么？");
            topics.push(MemoryTopicDigest {
                id: format!(
                    "topic-{:016x}",
                    fnv1a(&format!("{}:{}:{}", doc.path, sec.line_start, clean_title))
                ),
                title: clean_title,
                source_label: doc.title.clone(),
                source_path: doc.path.clone(),
                line_start: sec.line_start,
                line_end: sec.line_end,
                snippet,
                sample_query,
                char_count: sec.text.chars().count(),
            });
            taken += 1;
            if taken >= per_doc_limit || topics.len() >= 12 {
                break;
            }
        }
        if topics.len() >= 12 {
            break;
        }
    }

    topics
}

pub(super) fn is_core_memory_doc(doc: &RawSourceDoc) -> bool {
    let tl = doc.title.to_ascii_lowercase();
    tl.ends_with("project_memory.md")
        || tl.ends_with("memory.md")
        || tl.ends_with("agents.md")
        || tl.ends_with("claude.md")
        || tl.ends_with("knowledge.md")
        || tl.ends_with("delivery.md")
        || tl.ends_with("runbook.md")
}

fn doc_topic_priority(doc: &RawSourceDoc) -> u8 {
    let tl = doc.title.to_ascii_lowercase();
    if tl.ends_with("project_memory.md") || tl.ends_with("memory.md") || tl.ends_with("delivery.md") {
        5
    } else if doc.kind == "instruction" {
        4
    } else if doc.kind == "claude_memory" || doc.kind == "codex_memory" {
        3
    } else if !doc.is_readme_like && !doc.is_historical_archive {
        2
    } else {
        1
    }
}

pub(super) fn clean_heading_title(raw: &str) -> String {
    let mut s = raw.trim().replace("**", "").replace('`', "");
    for open in ['（', '('] {
        if let Some(idx) = s.find(open) {
            if idx >= 6 {
                s = s[..idx].trim().to_string();
            }
        }
    }
    let mut cur = s.trim();
    // Strip exact YYYY-MM-DD date prefix (without eating numbers like "75w" or "446"!)
    let bytes = cur.as_bytes();
    if bytes.len() >= 10
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        cur = cur[10..].trim_start_matches([' ', '·', '-', ':', '：']);
    }
    // Strip Chinese chapter prefix like "一、" / "六、"
    if let Some((prefix, rest)) = cur.split_once('、') {
        if prefix.chars().count() <= 2
            && prefix.chars().all(|c| {
                matches!(
                    c,
                    '一' | '二' | '三' | '四' | '五' | '六' | '七' | '八' | '九' | '十'
                )
            })
        {
            cur = rest.trim();
        }
    }
    // Strip numeric section prefix like "6.3 " or "1.2.1 " (must end with space!)
    if let Some((prefix, rest)) = cur.split_once(' ') {
        if !prefix.is_empty()
            && prefix.chars().all(|c| c.is_ascii_digit() || c == '.')
            && prefix.contains('.')
        {
            cur = rest.trim();
        }
    }
    cur = cur
        .trim_start_matches(['🛑', '✅', '⚠', '🔥', '📌', '🧭', '🚀', ' '])
        .trim();
    let final_s = if cur.chars().count() >= 3 {
        cur.to_string()
    } else {
        s.trim().to_string()
    };
    truncate_chars(&final_s, 36)
}

fn is_boilerplate_heading(title: &str) -> bool {
    let lc = title.to_ascii_lowercase();
    [
        "table of contents",
        "license",
        "contributing",
        "acknowledgements",
        "installation",
        "quick start",
        "getting started",
        "changelog",
        "agents.md",
        "claude.md",
        "readme.md",
        "memory.md",
        "project_memory.md",
        "目录",
        "许可证",
        "致谢",
        "快速开始",
        "安装说明",
        "项目简介",
    ]
    .iter()
    .any(|k| lc == *k || lc.starts_with(k))
}

fn build_section_preview(section_text: &str, max_chars: usize) -> String {
    let mut parts = Vec::new();
    for line in section_text.lines() {
        let t = line.trim();
        if t.is_empty()
            || t.starts_with('#')
            || t.starts_with("```")
            || t.starts_with("---")
            || t.starts_with("<!--")
            || t.starts_with("$$")
            || (t.starts_with('|') && t.contains(":---"))
        {
            continue;
        }
        let clean = t
            .trim_start_matches(['-', '*', '>', ' '])
            .replace("**", "")
            .trim()
            .to_string();
        if clean.chars().count() >= 8 {
            parts.push(clean);
            if parts.len() >= 2 {
                break;
            }
        }
    }
    truncate_chars(&parts.join(" "), max_chars)
}

// ---------------------------------------------------------------------------
// 2. Bilingual Full-Project Section Chunking & Precision Recall
// ---------------------------------------------------------------------------

