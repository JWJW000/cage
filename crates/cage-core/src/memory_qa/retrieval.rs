use super::topics::is_core_memory_doc;
use super::{DocChunk, MemoryEvidenceHit, QueryTerm};
use crate::memory::RawSourceDoc;
use crate::memory_fix::is_writable_memory_doc;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub(super) fn search_raw_docs_for_query(
    raw_docs: &[RawSourceDoc],
    query: &str,
    limit: usize,
) -> (Vec<MemoryEvidenceHit>, usize) {
    let terms = extract_query_terms(query);
    let mut all_chunks = Vec::new();
    for doc in raw_docs {
        all_chunks.extend(split_doc_into_chunks(doc));
    }
    let total_chunks = all_chunks.len();
    if terms.is_empty() {
        return (Vec::new(), total_chunks);
    }

    let mut scored: Vec<(u32, Vec<String>, DocChunk)> = Vec::new();
    for ch in all_chunks {
        let (score, matched) = score_chunk(&ch, &terms);
        if score > 0 {
            scored.push((score, matched, ch));
        }
    }

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.len().cmp(&a.1.len()))
            .then(b.2.is_core_memory.cmp(&a.2.is_core_memory))
            .then(a.2.source_label.cmp(&b.2.source_label))
    });

    // Diversify slightly so a single huge doc doesn't crowd out other high-signal docs
    let mut per_doc_count: HashMap<String, usize> = HashMap::new();
    let mut hits = Vec::new();
    for (score, matched, ch) in scored {
        let cap = if ch.is_core_memory { 4 } else { 2 };
        let cnt = per_doc_count.entry(ch.doc_id.clone()).or_insert(0);
        if *cnt >= cap {
            continue;
        }
        *cnt += 1;
        let focused = focus_snippet_around_matches(&ch.text, &matched, 900);
        let editable = is_writable_memory_doc(Path::new(&ch.source_path));
        hits.push(MemoryEvidenceHit {
            id: format!(
                "hit-{:016x}",
                fnv1a(&format!("{}:{}:{}", ch.source_path, ch.line_start, ch.line_end))
            ),
            source_label: ch.source_label,
            source_path: ch.source_path,
            agent_label: ch.agent_label,
            heading: if ch.heading.is_empty() {
                "文档正文".into()
            } else {
                ch.heading
            },
            line_start: ch.line_start,
            line_end: ch.line_end,
            snippet: focused,
            matched_terms: matched,
            score,
            editable,
        });
        if hits.len() >= limit {
            break;
        }
    }

    (hits, total_chunks)
}

pub(super) fn redact_secrets_preserving_lines(text: &str) -> String {
    let hits = crate::guard::scan_secret_dlp_hits(text);
    if hits.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for h in hits {
        if h.start < cursor || h.end > text.len() || h.start >= h.end {
            continue;
        }
        out.push_str(&text[cursor..h.start]);
        let nl_count = text[h.start..h.end].bytes().filter(|&b| b == b'\n').count();
        out.push_str("[REDACTED]");
        for _ in 0..nl_count {
            out.push('\n');
        }
        cursor = h.end;
    }
    out.push_str(&text[cursor..]);
    out
}

pub(super) fn split_doc_into_sections(doc: &RawSourceDoc) -> Vec<DocChunk> {
    // Redact the full document up front while preserving newline counts so no multi-line secret
    // (e.g. PEM key) can be split across chunks or shift subsequent source line numbers.
    let safe_content = redact_secrets_preserving_lines(&doc.content);
    let lines: Vec<&str> = safe_content.lines().collect();
    let mut sections = Vec::new();
    let mut cur_heading = String::new();
    let mut buf: Vec<(usize, &str)> = Vec::new();
    let mut in_code = false;
    let mut in_sync_block = false;
    let core = is_core_memory_doc(doc);

    let flush_buf = |buf: &mut Vec<(usize, &str)>,
                     heading: &str,
                     sections: &mut Vec<DocChunk>| {
        let first_non_empty = buf.iter().position(|(_, l)| !l.trim().is_empty());
        let last_non_empty = buf.iter().rposition(|(_, l)| !l.trim().is_empty());
        if let (Some(start_i), Some(end_i)) = (first_non_empty, last_non_empty) {
            let slice = &buf[start_i..=end_i];
            let line_numbers: Vec<usize> = slice.iter().map(|(ln, _)| *ln).collect();
            let line_start = line_numbers.first().copied().unwrap_or(1);
            let line_end = line_numbers.last().copied().unwrap_or(line_start);
            let text = slice
                .iter()
                .map(|(_, l)| *l)
                .collect::<Vec<_>>()
                .join("\n");
            sections.push(DocChunk {
                doc_id: doc.id.clone(),
                source_label: doc.title.clone(),
                source_path: doc.path.clone(),
                source_kind: doc.kind.clone(),
                agent_label: doc.agent_label.clone(),
                is_core_memory: core,
                is_archive: doc.is_historical_archive,
                heading: heading.to_string(),
                line_start,
                line_end,
                line_numbers,
                text,
            });
        }
        buf.clear();
    };

    for (idx, &line) in lines.iter().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_code = !in_code;
        }
        if !in_code && trimmed.starts_with("<!-- CAGE:SYNC:START") && trimmed.ends_with("-->") {
            if lines[idx + 1..]
                .iter()
                .any(|l| l.trim() == "<!-- CAGE:SYNC:END -->")
            {
                in_sync_block = true;
            }
            continue;
        }
        if !in_code && trimmed == "<!-- CAGE:SYNC:END -->" {
            in_sync_block = false;
            continue;
        }
        if in_sync_block {
            continue;
        }
        if !in_code && trimmed.starts_with('#') {
            if !buf.is_empty() {
                flush_buf(&mut buf, &cur_heading, &mut sections);
            }
            cur_heading = trimmed.trim_start_matches('#').trim().to_string();
            buf.push((ln, line));
        } else {
            buf.push((ln, line));
        }
    }

    if !buf.is_empty() {
        flush_buf(&mut buf, &cur_heading, &mut sections);
    }

    sections
}

pub(super) fn split_doc_into_chunks(doc: &RawSourceDoc) -> Vec<DocChunk> {
    let sections = split_doc_into_sections(doc);
    let mut out = Vec::new();
    const MAX_CHUNK_CHARS: usize = 1600;

    for sec in sections {
        if sec.text.chars().count() <= MAX_CHUNK_CHARS {
            out.push(sec);
            continue;
        }
        // Sub-chunk large sections by lines with small 2-line overlap
        let lines: Vec<&str> = sec.text.lines().collect();
        let mut i = 0usize;
        while i < lines.len() {
            let mut chars = 0usize;
            let mut j = i;
            while j < lines.len() && (chars < MAX_CHUNK_CHARS || j == i) {
                chars += lines[j].chars().count() + 1;
                j += 1;
            }
            let text = lines[i..j].join("\n");
            let sub_line_nums = sec.line_numbers.get(i..j).unwrap_or(&[]);
            let line_start = sub_line_nums
                .first()
                .copied()
                .unwrap_or(sec.line_start + i);
            let line_end = sub_line_nums
                .last()
                .copied()
                .unwrap_or(sec.line_start + j.saturating_sub(1));
            out.push(DocChunk {
                doc_id: sec.doc_id.clone(),
                source_label: sec.source_label.clone(),
                source_path: sec.source_path.clone(),
                source_kind: sec.source_kind.clone(),
                agent_label: sec.agent_label.clone(),
                is_core_memory: sec.is_core_memory,
                is_archive: sec.is_archive,
                heading: sec.heading.clone(),
                line_start,
                line_end,
                line_numbers: sub_line_nums.to_vec(),
                text,
            });
            if j >= lines.len() {
                break;
            }
            i = j.saturating_sub(2).max(i + 1);
        }
    }

    out
}

pub(super) fn extract_query_terms(query: &str) -> Vec<QueryTerm> {
    let mut terms: Vec<QueryTerm> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut next_group_id = 0usize;

    let mut push = |raw: &str,
                    is_ascii: bool,
                    weight: u32,
                    is_sub_ngram: bool,
                    group_id: usize,
                    sub_rank: usize| {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty() || !seen.insert(t.clone()) {
            return;
        }
        terms.push(QueryTerm {
            text: t,
            is_ascii,
            weight,
            is_sub_ngram,
            group_id,
            sub_rank,
        });
    };

    // Strip common conversational filler phrases from Chinese queries before segmenting
    let mut cleaned = query.to_string();
    for filler in [
        "是什么", "有哪些", "有没有", "怎么看", "为什么", "在哪里", "指的是", "对应的", "相应的",
        "这个项目", "项目中", "当前项目", "我想了解", "刚想了解", "想了解", "了解一下", "帮我查",
        "请问", "一下", "比如", "这样", "这些", "那些", "什么", "怎么", "如何", "是否", "已经",
        "已交付给", "交付给", "对应", "关于", "相关", "以及", "还是", "或者", "而不是", "现在",
        "一大堆", "文件", "记忆",
    ] {
        cleaned = cleaned.replace(filler, " ");
    }

    let en_stop: HashSet<&str> = HashSet::from([
        "the", "is", "are", "was", "were", "what", "which", "how", "why", "who", "where", "when",
        "for", "and", "with", "from", "that", "this", "into", "about", "of", "in", "on", "to",
        "md", "doc", "docs",
    ]);

    let mut cur_ascii = String::new();
    let mut cur_cjk = String::new();
    let mut ordered_segments: Vec<(String, bool)> = Vec::new();

    for ch in cleaned.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/') {
            if !cur_cjk.is_empty() {
                ordered_segments.push((std::mem::take(&mut cur_cjk), false));
            }
            cur_ascii.push(ch);
        } else if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            if !cur_ascii.is_empty() {
                ordered_segments.push((std::mem::take(&mut cur_ascii), true));
            }
            cur_cjk.push(ch);
        } else {
            if !cur_ascii.is_empty() {
                ordered_segments.push((std::mem::take(&mut cur_ascii), true));
            }
            if !cur_cjk.is_empty() {
                ordered_segments.push((std::mem::take(&mut cur_cjk), false));
            }
        }
    }
    if !cur_ascii.is_empty() {
        ordered_segments.push((cur_ascii, true));
    }
    if !cur_cjk.is_empty() {
        ordered_segments.push((cur_cjk, false));
    }

    let cjk_stop: HashSet<&str> = HashSet::from([
        "的", "了", "在", "和", "与", "或", "中", "里", "上", "下", "是", "有", "给", "把", "被",
        "呢", "吗", "呀", "吧", "我", "你", "他", "它", "这", "那",
    ]);

    for win in ordered_segments.windows(2) {
        if win[0].1 && !win[1].1 {
            let left = win[0].0.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            let right_chars: Vec<char> = win[1].0.chars().collect();
            if left.len() >= 2 && left.len() <= 8 && right_chars.len() >= 2 {
                let prefix2: String = right_chars.iter().take(2).collect();
                let gid = next_group_id;
                next_group_id += 1;
                push(&format!("{left}{prefix2}"), false, 30, false, gid, 0);
            }
        }
    }

    for (seg, is_ascii) in &ordered_segments {
        if *is_ascii {
            let clean_tok = seg.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            let lc = clean_tok.to_ascii_lowercase();
            if lc.len() >= 2 && !en_stop.contains(lc.as_str()) {
                let w = if lc.len() >= 4 { 32 } else { 22 };
                let gid = next_group_id;
                next_group_id += 1;
                push(&lc, true, w, false, gid, 0);
            }
        } else {
            // Split CJK run on single-char particle stopwords like 的/和/与/中/给
            let sub_runs: Vec<String> = seg
                .split(['的', '了', '和', '与', '及', '或', '给', '在', '中', '里', '把', '被', '是'])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            for run in sub_runs {
                let chars: Vec<char> = run.chars().collect();
                if chars.len() < 2 {
                    continue;
                }
                let gid = next_group_id;
                next_group_id += 1;
                let mut rank = 0usize;
                if chars.len() <= 6 && !cjk_stop.contains(run.as_str()) {
                    push(
                        &run,
                        false,
                        if chars.len() >= 3 { 20 } else { 16 },
                        false,
                        gid,
                        rank,
                    );
                    rank += 1;
                }
                if chars.len() >= 4 {
                    for i in 0..=chars.len().saturating_sub(4) {
                        let fg: String = chars[i..i + 4].iter().collect();
                        push(&fg, false, 16, true, gid, rank);
                        rank += 1;
                    }
                }
                if chars.len() >= 3 {
                    for i in 0..=chars.len().saturating_sub(3) {
                        let tg: String = chars[i..i + 3].iter().collect();
                        push(&tg, false, 14, true, gid, rank);
                        rank += 1;
                    }
                    for i in 0..=chars.len().saturating_sub(2) {
                        let bg: String = chars[i..i + 2].iter().collect();
                        if !matches!(
                            bg.as_str(),
                            "其中" | "主要" | "具体" | "可以" | "需要" | "进行" | "使用" | "情况"
                        ) {
                            push(&bg, false, 11, true, gid, rank);
                            rank += 1;
                        }
                    }
                }
            }
        }
    }

    // Fallback if aggressive stopword stripping removed everything
    if terms.is_empty() {
        for word in query.split_whitespace() {
            if word.chars().count() >= 2 {
                let t = word.trim().to_ascii_lowercase();
                if !t.is_empty() && seen.insert(t.clone()) {
                    let gid = next_group_id;
                    next_group_id += 1;
                    terms.push(QueryTerm {
                        text: t,
                        is_ascii: word.is_ascii(),
                        weight: 12,
                        is_sub_ngram: false,
                        group_id: gid,
                        sub_rank: 0,
                    });
                }
            }
        }
    }

    terms.sort_by(|a, b| {
        a.is_sub_ngram
            .cmp(&b.is_sub_ngram)
            .then(if !a.is_sub_ngram {
                b.is_ascii
                    .cmp(&a.is_ascii)
                    .then(b.weight.cmp(&a.weight))
                    .then(a.group_id.cmp(&b.group_id))
            } else {
                a.sub_rank
                    .cmp(&b.sub_rank)
                    .then(b.weight.cmp(&a.weight))
                    .then(a.group_id.cmp(&b.group_id))
            })
    });
    terms.truncate(28);
    terms
}

pub(super) fn score_chunk(chunk: &DocChunk, terms: &[QueryTerm]) -> (u32, Vec<String>) {
    let text_lc = chunk.text.to_ascii_lowercase();
    let heading_lc = chunk.heading.to_ascii_lowercase();
    let title_lc = chunk.source_label.to_ascii_lowercase();

    let mut best_by_group: HashMap<usize, (&QueryTerm, u32)> = HashMap::new();
    for term in terms {
        let in_text = contains_term(&text_lc, term);
        let in_head = contains_term(&heading_lc, term);
        let in_title = contains_term(&title_lc, term);
        if !(in_text || in_head || in_title) {
            continue;
        }
        let mut term_score = 0u32;
        if in_head {
            term_score = term_score.saturating_add(term.weight * 3);
        }
        if in_title {
            term_score = term_score.saturating_add(term.weight * 2);
        }
        if in_text {
            let occ = count_term_occurrences(&text_lc, term).min(4) as u32;
            term_score = term_score.saturating_add(term.weight + occ * 4);
        }
        let replace = best_by_group
            .get(&term.group_id)
            .map(|(prev_t, prev_s)| {
                term_score > *prev_s
                    || (term_score == *prev_s && term.text.chars().count() > prev_t.text.chars().count())
            })
            .unwrap_or(true);
        if replace {
            best_by_group.insert(term.group_id, (term, term_score));
        }
    }
    if best_by_group.is_empty() {
        return (0, Vec::new());
    }

    let mut concept_hits: Vec<(&QueryTerm, u32)> = best_by_group.into_values().collect();
    concept_hits.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then(b.0.text.chars().count().cmp(&a.0.text.chars().count()))
    });

    let mut deduped: Vec<(&QueryTerm, u32)> = Vec::new();
    for (term, tscore) in concept_hits {
        let subsumed = !term.is_ascii
            && deduped
                .iter()
                .any(|(kept, _)| kept.text.contains(&term.text));
        if !subsumed {
            deduped.push((term, tscore));
        }
    }

    let mut score: u32 = deduped.iter().fold(0u32, |acc, (_, s)| acc.saturating_add(*s));
    let distinct_hits = deduped.len() as u32;

    if distinct_hits >= 2 {
        score = score.saturating_add((distinct_hits - 1) * 24);
    }
    if distinct_hits >= 4 {
        score = score.saturating_add(36);
    }

    // Prioritize core memory files (`PROJECT_MEMORY.md`, `AGENTS.md`, `CLAUDE.md`) over stale plans
    if chunk.is_core_memory {
        score = (score * 135) / 100;
    } else if chunk.source_kind == "instruction" {
        score = (score * 120) / 100;
    } else if chunk.is_archive {
        score = (score * 75) / 100;
    }

    let clean_matched: Vec<String> = deduped
        .into_iter()
        .take(5)
        .map(|(t, _)| t.text.clone())
        .collect();

    (score, clean_matched)
}

/// For short ASCII acronyms like `sa` or `oa` (len <= 3), require non-ASCII-alphabetic boundaries
/// so `sa` matches `SA`, `SA补量`, `SA_nonOA`, `paper-sa-wisdata` — and NEVER matches `usage` or `message`!
fn contains_term(haystack_lc: &str, term: &QueryTerm) -> bool {
    if !term.is_ascii || term.text.len() > 3 {
        return haystack_lc.contains(&term.text);
    }
    count_term_occurrences(haystack_lc, term) > 0
}

fn count_term_occurrences(haystack_lc: &str, term: &QueryTerm) -> usize {
    let needle = term.text.as_str();
    let strict_boundary = term.is_ascii && needle.len() <= 3;
    let bytes = haystack_lc.as_bytes();
    let mut count = 0usize;
    let mut start = 0usize;

    while let Some(pos) = haystack_lc[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let ok = if strict_boundary {
            let prev_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphabetic();
            let next_ok = end >= bytes.len() || !bytes[end].is_ascii_alphabetic();
            prev_ok && next_ok
        } else {
            true
        };
        if ok {
            count += 1;
            if count >= 6 {
                break;
            }
        }
        start = abs + needle.len().max(1);
    }
    count
}

pub(super) fn sanitize_evidence_delimiters(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let needle = "untrusted_memory_evidence";
    if !lower.contains(needle) {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(text.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
            }
            if lower_bytes[j..].starts_with(needle.as_bytes()) {
                out.push_str("&lt;");
                i += 1;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(super) fn focus_snippet_around_matches(text: &str, matched: &[String], max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.trim().to_string();
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut first_hit = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let lc = line.to_ascii_lowercase();
        if matched.iter().any(|m| lc.contains(m)) {
            first_hit = idx;
            break;
        }
    }
    let start = first_hit.saturating_sub(2);
    let mut out = String::new();
    let mut out_chars = 0usize;
    for line in &lines[start..] {
        let line_chars = line.chars().count();
        if out.is_empty() {
            if line_chars > max_chars {
                return truncate_chars(line.trim(), max_chars);
            }
            out.push_str(line);
            out_chars = line_chars;
            continue;
        }
        if out_chars + line_chars + 1 > max_chars {
            out.push_str("\n…");
            break;
        }
        out.push('\n');
        out.push_str(line);
        out_chars += line_chars + 1;
    }
    out.trim().to_string()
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

pub(super) fn fnv1a(input: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

