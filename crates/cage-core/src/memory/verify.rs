use super::assemble::status_priority;
use super::graph::{
    classify_fact_category, has_rule_keyword, make_concise_title, strip_markdown_prefix,
    truncate_chars,
};
use super::{
    confidence_for_fact, stable_hash, ContextLine, MemoryConflict, MemoryFact, MemoryUserState,
    PathCheck, RawSourceDoc, RepoTruth,
};
use crate::memory_fix::{
    compute_suggested_fix, is_command_negated_in_line, is_writable_memory_doc, sha256_text,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub(super) struct FactExtractCtx<'a> {
    pub(super) truth: &'a RepoTruth,
    pub(super) is_global: bool,
    pub(super) doc_stale: bool,
    pub(super) doc_exempt_paths: &'a HashSet<String>,
    pub(super) path_re: &'a Regex,
    pub(super) script_re: &'a Regex,
    pub(super) user_state: &'a MemoryUserState,
    pub(super) include_suggested_fix: bool,
}

pub(super) fn extract_facts_from_doc(
    doc: &RawSourceDoc,
    ctx: &FactExtractCtx<'_>,
) -> Vec<MemoryFact> {
    let truth = ctx.truth;
    let is_global = ctx.is_global;
    let path_re = ctx.path_re;
    let script_re = ctx.script_re;
    let user_state = ctx.user_state;
    let all_lines: Vec<&str> = doc.content.lines().collect();
    let doc_sha256 = doc
        .full_sha256
        .clone()
        .unwrap_or_else(|| sha256_text(&doc.content));
    let mut out = Vec::new();
    let mut in_code_fence = false;
    let mut in_injected_block = false;
    let mut current_heading = String::new();
    let mut seen_contents: HashSet<String> = HashSet::new();
    let mut content_occurrences: HashMap<String, usize> = HashMap::new();

    for (idx, raw_line) in all_lines.iter().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        // Skip third-party auto-injected boilerplate blocks ONLY when properly closed by `:END` (FM-2).
        if trimmed.starts_with("<!--") && trimmed.contains(":START") {
            if !trimmed.contains(":END")
                && all_lines[idx + 1..]
                    .iter()
                    .any(|l| l.trim().starts_with("<!--") && l.contains(":END"))
            {
                in_injected_block = true;
            }
            continue;
        }
        if trimmed.starts_with("<!--") && trimmed.contains(":END") {
            in_injected_block = false;
            continue;
        }
        if in_code_fence
            || in_injected_block
            || trimmed.is_empty()
            || trimmed.starts_with('|')
            || trimmed.starts_with("---")
            || trimmed.starts_with("<!--")
            || trimmed.starts_with("[![")
            || trimmed.starts_with("![")
        {
            continue;
        }
        if let Some(h) = trimmed.strip_prefix('#') {
            current_heading = h.trim_start_matches('#').trim().to_string();
            continue;
        }

        // Skip TOC links (`- [Section](#section)`)
        if (trimmed.starts_with("- [") || trimmed.starts_with("* [")) && trimmed.contains("](#") {
            continue;
        }

        let is_bullet = trimmed.starts_with("- ")
            || trimmed.starts_with("* ")
            || trimmed.starts_with("> ")
            || (trimmed.len() > 3
                && trimmed.as_bytes()[0].is_ascii_digit()
                && (trimmed.contains(". ") || trimmed.contains("、")));
        let has_strong_signal = has_rule_keyword(trimmed);
        if !is_bullet && !has_strong_signal {
            continue;
        }

        let cleaned = strip_markdown_prefix(trimmed);
        let char_len = cleaned.chars().count();
        if !(12..=360).contains(&char_len) {
            continue;
        }

        let category = classify_fact_category(&current_heading, &cleaned);
        let title = make_concise_title(&cleaned, &current_heading);
        // Key dedup by full normalized line content (NOT 56-char truncated title!) to prevent prefix collisions (FM-2).
        let content_norm = cleaned.to_ascii_lowercase();
        if !seen_contents.insert(content_norm.clone()) {
            continue;
        }

        let importance = compute_fact_importance(doc, &current_heading, &category, &cleaned);

        let mut ref_paths: Vec<PathCheck> = Vec::new();
        let mut seen_ref = HashSet::new();
        let line_is_external_context = cleaned.contains("file:///Volumes/")
            || cleaned.contains("ssh ")
            || cleaned.contains("http://")
            || cleaned.contains("https://");
        if !is_global && !line_is_external_context {
            for cap in path_re.captures_iter(&cleaned) {
                let candidate = cap
                    .get(1)
                    .or_else(|| cap.get(2))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if !is_verifiable_repo_path(candidate, truth, doc.is_readme_like) {
                    continue;
                }
                if seen_ref.insert(candidate.to_string()) {
                    let exists = check_path_exists(candidate, truth);
                    ref_paths.push(PathCheck {
                        path: candidate.to_string(),
                        exists,
                    });
                }
            }
        }

        let (status, evidence, fix_prompt) = evaluate_fact_grounding(
            &cleaned,
            &doc.title,
            line_num,
            &ref_paths,
            doc.is_historical_archive,
            ctx,
        );

        // Content-anchored deterministic ID (immune to line shifts above! — FM-5).
        // Also check legacy line-based ID so previously pinned/dismissed user state stays honored.
        let occ_key = format!("{}:{}:{}", doc.path, current_heading, content_norm);
        let occ_seq = {
            let c = content_occurrences.entry(occ_key.clone()).or_insert(0);
            let cur = *c;
            *c += 1;
            cur
        };
        let id = format!(
            "fact-{}",
            stable_hash(&format!("{occ_key}:{occ_seq}"))
        );
        let legacy_id = format!(
            "fact-{}",
            stable_hash(&format!("{}:{}:{}", doc.path, line_num, title))
        );
        let pinned = user_state.pinned_ids.contains(&id) || user_state.pinned_ids.contains(&legacy_id);
        let dismissed =
            user_state.dismissed_ids.contains(&id) || user_state.dismissed_ids.contains(&legacy_id);

        // Build ±2 line surrounding context snippet for instant drawer verification
        let start = idx.saturating_sub(2);
        let end = (idx + 3).min(all_lines.len());
        let context_lines: Vec<ContextLine> = (start..end)
            .map(|li| ContextLine {
                line_number: li + 1,
                text: truncate_chars(all_lines[li], 140),
                is_match: li == idx,
            })
            .collect();

        let editable = is_writable_memory_doc(Path::new(&doc.path));
        let suggested_fix =
            if ctx.include_suggested_fix && editable && (status == "hallucinated" || status == "stale")
            {
                compute_suggested_fix(
                    all_lines[idx],
                    &ref_paths,
                    &truth.rel_paths,
                    &truth.renamed_paths,
                    &truth.package_managers,
                    &truth.scripts,
                    script_re,
                )
            } else {
                None
            };

        let confidence = confidence_for_fact(&status, "deterministic", &evidence);

        out.push(MemoryFact {
            id,
            category,
            title,
            detail: truncate_chars(&cleaned, 220),
            source_id: doc.id.clone(),
            source_kind: doc.kind.clone(),
            source_label: doc.title.clone(),
            source_path: doc.path.clone(),
            line_number: Some(line_num),
            updated_at: doc.updated_at.map(|d| d.to_rfc3339()),
            status,
            confidence,
            evidence,
            referenced_paths: ref_paths,
            context_lines,
            pinned,
            dismissed,
            origin: "deterministic".into(),
            fix_prompt,
            importance,
            editable,
            suggested_fix,
            raw_line: Some(all_lines[idx].to_string()),
            file_sha256: Some(doc_sha256.clone()),
        });
    }

    // Separate active vs dismissed BEFORE applying per_doc_cap so dismissed alerts NEVER starve active rules (FM-1)!
    let (mut active, mut dismissed_list): (Vec<MemoryFact>, Vec<MemoryFact>) =
        out.into_iter().partition(|f| !f.dismissed);

    active.sort_by(|a, b| {
        status_priority(&a.status)
            .cmp(&status_priority(&b.status))
            .then(b.importance.cmp(&a.importance))
    });
    let per_doc_cap = if is_global {
        if doc.is_historical_archive { 2 } else { 8 }
    } else if doc.kind == "instruction" {
        20
    } else if doc.is_historical_archive {
        4
    } else {
        10
    };
    active.truncate(per_doc_cap);
    dismissed_list.truncate(12);
    active.extend(dismissed_list);
    active
}

pub(super) fn compute_fact_importance(doc: &RawSourceDoc, heading: &str, category: &str, text: &str) -> u8 {
    let mut score: u8 = 50;
    if doc.kind == "instruction" {
        score = score.saturating_add(25);
    } else if doc.is_readme_like || doc.is_historical_archive {
        score = score.saturating_sub(20);
    }
    let hl = heading.to_ascii_lowercase();
    if [
        "铁律", "红线", "规范", "约束", "项目事实", "架构", "决策", "验证命令", "教训", "避坑",
        "rules", "constraints", "architecture", "decisions", "lessons", "workflow", "invariants",
    ]
    .iter()
    .any(|k| hl.contains(k))
    {
        score = score.saturating_add(15);
    }
    if category == "constraint" || category == "gotcha" {
        score = score.saturating_add(8);
    }
    if has_rule_keyword(text) {
        score = score.saturating_add(6);
    }
    score
}

pub(crate) fn describes_expected_absent_path(text: &str) -> bool {
    // Strip backticked code spans so filenames like `deleted_ghost.tsx` or `legacy_dispatcher.py` never trigger this!
    let mut prose = String::with_capacity(text.len());
    let mut in_tick = false;
    for ch in text.chars() {
        if ch == '`' {
            in_tick = !in_tick;
            prose.push(' ');
        } else if !in_tick {
            prose.push(ch);
        }
    }
    let lc = prose.to_ascii_lowercase();
    [
        "删除", "移除", "清理", "废除", "遗留", "已删", "已下线", "抽离", "旧版", "死代码", "残留",
        "备份", "快照", "自动生成", "编译生成", "构建产物", "未入库", "不在本仓", "忽略文件",
        "create:", "delete:", "removed", "deleted", "legacy", "deprecated", "replaced", "obsolete",
        "gitignored", "gitignore", "codegen", "regenerated", "auto-generated", "generated by",
        "not present in this repo", "not committed", "not tracked", "maintainer's local",
        "local tree", "build artifact", "build output", "generated at build",
    ]
    .iter()
    .any(|k| lc.contains(k))
}

pub(super) fn evaluate_fact_grounding(
    text: &str,
    source_label: &str,
    line_num: usize,
    ref_paths: &[PathCheck],
    doc_is_archive: bool,
    ctx: &FactExtractCtx<'_>,
) -> (String, String, Option<String>) {
    let doc_exempt_paths = ctx.doc_exempt_paths;
    let truth = ctx.truth;
    let is_global = ctx.is_global;
    let doc_stale = ctx.doc_stale;
    let script_re = ctx.script_re;
    if is_global {
        return (
            "verified".into(),
            "全局 Agent 规则文件（跨项目生效）".into(),
            None,
        );
    }

    let missing: Vec<&str> = ref_paths
        .iter()
        .filter(|p| !p.exists)
        .map(|p| p.path.as_str())
        .collect();
    if !missing.is_empty() {
        let joined = missing.join(", ");
        // If the sentence explicitly documents removing/deprecating/gitignoring/codegen-ing a file, absence is expected!
        if describes_expected_absent_path(text) {
            return (
                "verified".into(),
                format!("文档明确说明 `{joined}` 为忽略/生成/已演进路径，当前未入库符合预期"),
                None,
            );
        }
        // If an earlier/sibling sentence in the same document declared every missing path as gitignored/local/deleted:
        let all_doc_exempt = missing.iter().all(|m| {
            let norm = m.strip_prefix("./").unwrap_or(m);
            doc_exempt_paths.contains(norm)
                || doc_exempt_paths.contains(norm.trim_end_matches('/'))
        });
        if all_doc_exempt {
            return (
                "verified".into(),
                format!("文档上下文已声明 `{joined}` 为未入库/忽略或构建生成路径"),
                None,
            );
        }
        if doc_is_archive {
            return (
                "stale".into(),
                format!("历史归档方案提及的路径 `{joined}` 已随迭代重构或迁移"),
                Some(format!(
                    "历史文档 `{source_label}` 第 {line_num} 行引用的 `{joined}` 已不存在，如已过时请标注归档或清理。"
                )),
            );
        }
        let prompt = format!(
            "请核对并修正项目记忆文档 `{source_label}` 第 {line_num} 行：该条记忆引用的路径 `{joined}` 在当前仓库中已不存在，请根据最新代码结构更新或删除这条过时/幻觉描述。"
        );
        return (
            "hallucinated".into(),
            format!("路径失效告警：文档引用的 `{joined}` 在当前仓库不存在（可能已删除或为 AI 幻觉）"),
            Some(prompt),
        );
    }

    for cap in script_re.captures_iter(text) {
        let Some(m0) = cap.get(0) else { continue };
        // Never flag or invert negated/prohibition commands like "禁止运行 npm run build" (FM-2).
        if is_command_negated_in_line(text, m0.start(), m0.end()) {
            continue;
        }
        let mentioned_pm = cap
            .get(1)
            .map(|m| m.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        let script_name = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        // Only flag package-manager drift when the repo strictly locks a single PM family (not hybrid monorepos!)
        if truth.package_managers.len() == 1 && !truth.package_managers.contains(&mentioned_pm) {
            if let Some(real_pm) = truth.package_managers.iter().next() {
                if matches!(mentioned_pm.as_str(), "npm" | "yarn" | "pnpm" | "bun") {
                    let prompt = format!(
                        "请修正 `{source_label}` 第 {line_num} 行：当前仓库锁文件使用的是 `{real_pm}`，而非 `{mentioned_pm}`，请将命令改为 `{real_pm} run {script_name}`。"
                    );
                    return (
                        "hallucinated".into(),
                        format!("包管理器漂移：文档写了 `{mentioned_pm} run {script_name}`，但仓库实际锁定使用 `{real_pm}`"),
                        Some(prompt),
                    );
                }
            }
        }
        if !truth.scripts.is_empty() && !truth.scripts.contains(script_name) {
            let prompt = format!(
                "请核对 `{source_label}` 第 {line_num} 行：文档提及脚本 `{script_name}` 在当前 package.json 的 scripts 中不存在，请更新为有效命令。"
            );
            return (
                "hallucinated".into(),
                format!("脚本失效：package.json 中未定义 `{script_name}` 脚本"),
                Some(prompt),
            );
        }
    }

    if !ref_paths.is_empty() {
        let found: Vec<&str> = ref_paths.iter().map(|p| p.path.as_str()).collect();
        if doc_stale {
            return (
                "stale".into(),
                format!(
                    "引用路径 `{}` 仍存在，但文档已超过 14 天未随近期提交同步更新",
                    found.join(", ")
                ),
                Some(format!("请复查 `{source_label}` 第 {line_num} 行描述是否仍符合近期代码改动。")),
            );
        }
        return (
            "verified".into(),
            format!("已对照仓库核验：引用路径 `{}` 真实存在", found.join(", ")),
            None,
        );
    }

    if doc_stale {
        return (
            "stale".into(),
            "来源文档长期未更新，但关联核心目录近期存在代码提交，建议复核".into(),
            Some(format!("请检查 `{source_label}` 第 {line_num} 行是否已过期。")),
        );
    }

    let lc = text.to_ascii_lowercase();
    if let Some(dep) = truth
        .deps
        .iter()
        .find(|d| d.len() >= 4 && lc.contains(d.as_str()))
    {
        return (
            "verified".into(),
            format!("与仓库真实依赖包（{dep}）一致"),
            None,
        );
    }
    if let Some(tech) = truth
        .anchor
        .tech_stack
        .iter()
        .find(|t| lc.contains(&t.to_ascii_lowercase()))
    {
        return (
            "verified".into(),
            format!("与仓库真实技术栈（{tech}）一致"),
            None,
        );
    }

    ("unverified".into(), "纯文字语义记忆（可点击「AI 深度提炼」做语义验真）".into(), None)
}

pub(super) fn check_path_exists(candidate: &str, truth: &RepoTruth) -> bool {
    let norm = candidate
        .strip_prefix("./")
        .unwrap_or(candidate)
        .trim_end_matches('/');
    if norm.is_empty()
        || Path::new(norm)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
    {
        return false;
    }
    if truth.rel_paths.contains(norm) || truth.basenames.contains(norm) {
        return true;
    }
    let slash_norm = format!("/{norm}");
    if truth
        .rel_paths
        .iter()
        .any(|p| p.ends_with(&slash_norm) || p == norm)
    {
        return true;
    }
    let suffixes = ["", ".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".rs", ".vue", "/index.ts", "/index.js"];
    for sfx in suffixes {
        let cand_rel = format!("{norm}{sfx}");
        if !sfx.is_empty() {
            let slash_cand = format!("/{cand_rel}");
            if truth.rel_paths.contains(&cand_rel)
                || truth.rel_paths.iter().any(|p| p.ends_with(&slash_cand))
            {
                return true;
            }
        }
        if let Some(ref root) = truth.root {
            if let Ok(canon_root) = std::fs::canonicalize(root) {
                let check_confined = |p: std::path::PathBuf| {
                    std::fs::canonicalize(&p)
                        .map(|c| c.starts_with(&canon_root))
                        .unwrap_or(false)
                };
                if check_confined(root.join(&cand_rel)) {
                    return true;
                }
                for sub in ["frontend", "backend", "apps/desktop", "apps/web", "apps/admin", "apps/site", "src-tauri", "core"] {
                    if check_confined(root.join(sub).join(&cand_rel)) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub(super) fn is_verifiable_repo_path(s: &str, truth: &RepoTruth, _is_readme_like: bool) -> bool {
    let t = s.trim();
    if !t.contains('/')
        || t.is_empty()
        || t.len() > 120
        || t.contains('*')
        || t.contains('<')
        || t.contains('>')
        || t.contains('{')
        || t.contains('$')
        || t.contains("...")
        || t.contains("//")
        || t.contains("X.Y")
        || t.contains("YYYY")
        || t.contains("__pycache__")
        || t.starts_with("http://")
        || t.starts_with("https://")
        || t.starts_with('/')
        || t.starts_with('~')
        || t.contains("example")
        || t.contains("foo/")
        || t.contains("path/to")
        || Path::new(t)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }

    let lower = t.to_ascii_lowercase();

    // Reject pure numeric ratios (`180/180`, `51/51`, `10/0/0`)
    if t.split('/')
        .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
    {
        return false;
    }

    // Reject build output, hashed Vite bundles, release artifacts, MIME types, API routes, GitHub/Reddit refs
    if lower.starts_with('@')
        || lower.starts_with("application/")
        || lower.starts_with("text/")
        || lower.starts_with("image/")
        || lower.starts_with("audio/")
        || lower.starts_with("video/")
        || lower.starts_with("multipart/")
        || lower.starts_with("api/")
        || lower.starts_with("v1/")
        || lower.starts_with("v2/")
        || lower.starts_with("origin/")
        || lower.starts_with("feat/")
        || lower.starts_with("fix/")
        || lower.starts_with("http/")
        || lower.starts_with("r/")
        || lower.starts_with("releases/")
        || lower.starts_with("assets/")
        || lower.starts_with(".tauri/")
        || lower.starts_with("dist/")
        || lower.contains("/dist/")
        || lower.starts_with("build/")
        || lower.contains("/build/")
        || lower.starts_with("target/")
        || lower.contains("/target/")
        || lower.starts_with("node_modules/")
        || lower.contains("/node_modules/")
        || lower.starts_with(".next/")
    {
        return false;
    }

    const CODE_EXTS: &[&str] = &[
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".vue", ".svelte",
        ".md", ".json", ".toml", ".yaml", ".yml", ".sql", ".sh", ".css", ".html", ".swift", ".kt",
    ];
    let has_code_ext = CODE_EXTS.iter().any(|ext| lower.ends_with(ext));

    let norm = t.strip_prefix("./").unwrap_or(t);
    let first_seg = norm.split('/').next().unwrap_or("").to_ascii_lowercase();
    let is_real_top_dir = truth.top_dirs_all.contains(&first_seg);
    let is_known_code_dir = matches!(
        first_seg.as_str(),
        "src" | "apps" | "crates" | "docs" | "packages" | "frontend" | "backend" | "scripts"
            | "core" | "tests" | "test" | "lib" | "config" | "cmd" | "internal" | "services"
            | "components" | "pages" | "routes" | "migrations" | "public" | "deploy"
            | "src-tauri" | ".github" | ".cursor"
    );
    // Dot-folders without an explicit code/config extension (e.g. `.omp/agents`, `.github/copilot`) are usually runtime dirs
    if first_seg.starts_with('.') && !has_code_ext {
        return false;
    }
    if !is_real_top_dir && !is_known_code_dir {
        return false;
    }
    if let Some(last_seg) = lower.rsplit('/').next() {
        if matches!(last_seg, "latest.json" | "update.json" | "manifest.json")
            || last_seg.contains(".bak")
            || last_seg.ends_with(".orig")
            || last_seg.ends_with(".tmp")
            || last_seg.ends_with(".swp")
            || last_seg.ends_with(".log")
        {
            return false;
        }
    }

    // Reject 2-segment slash-separated language/tech/option pairs (`python/js`, `ts/js`, `mac/linux`, `read/write`)
    // unless they have a real code extension, trailing slash, or already exist in the repo.
    if !has_code_ext && !t.ends_with('/') {
        let segs: Vec<&str> = norm.split('/').collect();
        if segs.len() == 2 && !check_path_exists(t, truth) {
            let second_lc = segs[1].to_ascii_lowercase();
            const OPTION_PAIR_WORDS: &[&str] = &[
                "js", "ts", "tsx", "jsx", "py", "python", "go", "rs", "rust", "css", "html",
                "json", "yaml", "yml", "toml", "sql", "sh", "bash", "zsh", "mac", "macos",
                "linux", "win", "windows", "ios", "android", "web", "cli", "gui", "tui", "ui",
                "api", "sdk", "mcp", "llm", "ai", "dev", "prod", "read", "write", "get", "post",
                "true", "false", "on", "off", "yes", "no", "dark", "light", "cpu", "gpu", "dest",
            ];
            if OPTION_PAIR_WORDS.contains(&second_lc.as_str()) {
                return false;
            }
        }
    }

    has_code_ext || is_real_top_dir
}

pub(super) fn contains_keyword_bounded(haystack_lc: &str, kw: &str) -> bool {
    let kw_trim = kw.trim_end();
    if kw_trim.is_empty() {
        return false;
    }
    let bytes = haystack_lc.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack_lc[start..].find(kw) {
        let pos = start + rel;
        let end = pos + kw_bytes.len();
        let is_word_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/');
        let left_ok = if kw_bytes[0].is_ascii_alphanumeric() {
            pos == 0 || !is_word_byte(bytes[pos - 1])
        } else {
            true
        };
        let right_ok = if kw_bytes[kw_bytes.len() - 1].is_ascii_alphanumeric() {
            end >= bytes.len() || !is_word_byte(bytes[end])
        } else {
            true
        };
        if left_ok && right_ok {
            // Check BOTH local prefix AND suffix for negation ("禁止 npm run", "SQLite 已废弃", "deprecated") (FM-2).
            if !is_command_negated_in_line(haystack_lc, pos, end) {
                return true;
            }
        }
        start = haystack_lc[pos..]
            .chars()
            .next()
            .map(|c| pos + c.len_utf8())
            .unwrap_or(haystack_lc.len());
    }
    false
}

pub(super) fn is_authoritative_conflict_source(f: &MemoryFact, archive_source_ids: &HashSet<String>) -> bool {
    if f.dismissed || archive_source_ids.contains(&f.source_id) {
        return false;
    }
    // Exclude passive/ephemeral chat session logs from overriding curated instruction/project docs (FM-2/FM-3).
    matches!(f.source_kind.as_str(), "instruction" | "doc" | "claude_memory")
        && !f.source_label.starts_with("会话 ·")
        && !f.source_label.starts_with("Claude 会话 ·")
}

pub(super) fn detect_cross_doc_conflicts(
    facts: &mut [MemoryFact],
    package_managers: &HashSet<String>,
    archive_source_ids: &HashSet<String>,
) -> Vec<MemoryConflict> {
    let mut conflicts = Vec::new();
    let is_hybrid_pm = package_managers.len() > 1;
    let topic_pairs: &[(&str, &[&str], &[&str], &str)] = &[
        ("包管理器约定", &["pnpm"], &["npm install", "npm run", "yarn "], "一份记忆指定 pnpm，另一份提及 npm/yarn"),
        ("数据库选型", &["postgresql", "postgres"], &["sqlite", "sqlite3", "mongodb"], "不同记忆文档对主数据库选型描述不一致"),
        ("代理网络策略", &["直连优先", "不使用代理", "noproxy"], &["全局代理", "强制走代理", "开启 tun"], "不同文档对直连与代理策略存在冲突"),
    ];

    for (topic, left_kw, right_kw, explanation) in topic_pairs {
        if *topic == "包管理器约定" && is_hybrid_pm {
            continue;
        }
        let matches_side = |text_lc: &str, kws: &[&str]| kws.iter().any(|k| contains_keyword_bounded(text_lc, k));
        let mut left_indices: Vec<usize> = Vec::new();
        let mut right_indices: Vec<usize> = Vec::new();
        let mut seen_left_src: HashSet<&str> = HashSet::new();
        let mut seen_right_src: HashSet<&str> = HashSet::new();

        for (i, f) in facts.iter().enumerate() {
            if !is_authoritative_conflict_source(f, archive_source_ids) {
                continue;
            }
            // Match against untruncated `raw_line` (fallback `detail`) so suffix negations past 220 chars aren't clipped.
            let lc = f
                .raw_line
                .as_deref()
                .unwrap_or(&f.detail)
                .to_ascii_lowercase();
            let has_left = matches_side(&lc, left_kw);
            let has_right = matches_side(&lc, right_kw);
            if has_left && !has_right && seen_left_src.insert(f.source_id.as_str()) {
                left_indices.push(i);
            } else if has_right && !has_left && seen_right_src.insert(f.source_id.as_str()) {
                right_indices.push(i);
            }
        }

        // Report ALL distinct conflicting source pairs per topic (up to 6) rather than stopping at the first pair (FM-1).
        let mut topic_pairs_found = 0usize;
        'pairs: for &li in &left_indices {
            for &ri in &right_indices {
                if li == ri || facts[li].source_id == facts[ri].source_id {
                    continue;
                }
                facts[li].status = "conflict".into();
                facts[ri].status = "conflict".into();
                facts[li].confidence = "AMBIGUOUS".into();
                facts[ri].confidence = "AMBIGUOUS".into();
                facts[li].evidence = format!("跨文档冲突（{topic}）：{explanation}");
                facts[ri].evidence = format!("跨文档冲突（{topic}）：{explanation}");
                let left = &facts[li];
                let right = &facts[ri];
                conflicts.push(MemoryConflict {
                    id: format!("conf-{}", stable_hash(&format!("{topic}:{}:{}", left.id, right.id))),
                    topic: (*topic).into(),
                    left_fact_id: left.id.clone(),
                    left_label: left.source_label.clone(),
                    left_claim: left.title.clone(),
                    right_fact_id: right.id.clone(),
                    right_label: right.source_label.clone(),
                    right_claim: right.title.clone(),
                    explanation: (*explanation).into(),
                });
                topic_pairs_found += 1;
                if topic_pairs_found >= 6 {
                    break 'pairs;
                }
            }
        }
    }

    conflicts
}
