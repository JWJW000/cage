use super::*;

// ---------------------------------------------------------------------------
// Git Rename Tracking & Deterministic Zero-Token Fix Proposals
// ---------------------------------------------------------------------------

/// Scan recent Git history for file renames (`old -> new`) and resolve transitive chains.
pub fn sample_git_renames(root: &Path) -> HashMap<String, String> {
    let mut direct: Vec<(String, String)> = Vec::new();
    let Ok(out) = crate::system::safe_git_cmd(root)
        .args([
            "log",
            "-n",
            "80",
            "--diff-filter=R",
            "--name-status",
            "--pretty=format:",
        ])
        .output()
    else {
        return HashMap::new();
    };
    if !out.status.success() {
        return HashMap::new();
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split('\t');
        let Some(status) = parts.next() else {
            continue;
        };
        if !status.starts_with('R') {
            continue;
        }
        if let (Some(old_p), Some(new_p)) = (parts.next(), parts.next()) {
            let o = old_p.trim().replace('\\', "/");
            let n = new_p.trim().replace('\\', "/");
            if !o.is_empty() && !n.is_empty() && o != n {
                direct.push((o, n));
            }
        }
    }

    // `git log` returns newest commits first; build latest destination mapping.
    let mut map: HashMap<String, String> = HashMap::new();
    for (old_p, new_p) in direct {
        let final_dest = map.get(&new_p).cloned().unwrap_or(new_p);
        map.entry(old_p).or_insert(final_dest);
    }
    map
}

pub fn compute_suggested_fix(
    raw_line: &str,
    ref_paths: &[PathCheck],
    rel_paths: &HashSet<String>,
    renamed_paths: &HashMap<String, String>,
    package_managers: &HashSet<String>,
    scripts: &HashSet<String>,
    script_re: &Regex,
) -> Option<MemorySuggestedFix> {
    // 1. Missing path -> Git rename first, then fuzzy filename/path similarity
    if let Some(missing) = ref_paths.iter().find(|p| !p.exists) {
        let old_raw = missing.path.as_str();
        let norm = old_raw.strip_prefix("./").unwrap_or(old_raw).trim_end_matches('/');

        // 1a. Git rename exact or suffix match
        if let Some(dest) = find_git_rename_target(norm, renamed_paths, rel_paths) {
            let new_tok = preserve_dot_slash(old_raw, &dest);
            if let Some(repl) = replace_first_token(raw_line, old_raw, &new_tok) {
                return Some(MemorySuggestedFix {
                    kind: "path_rename".into(),
                    confidence: "high".into(),
                    label: format!("替换为 {new_tok}"),
                    old_token: old_raw.to_string(),
                    new_token: new_tok,
                    original_line: raw_line.to_string(),
                    replacement_line: repl,
                    alternatives: Vec::new(),
                });
            }
        }

        // 1b. Fuzzy match against real file tree
        let candidates = find_fuzzy_path_candidates(norm, rel_paths);
        if let Some((best, score)) = candidates.first() {
            let new_tok = preserve_dot_slash(old_raw, best);
            let unique_exact_base = *score >= 95
                && candidates.get(1).map(|(_, s2)| *s2 < 85).unwrap_or(true);
            let confidence = if unique_exact_base { "high" } else { "medium" };
            let alts: Vec<String> = candidates
                .iter()
                .skip(1)
                .take(3)
                .map(|(p, _)| preserve_dot_slash(old_raw, p))
                .collect();
            if let Some(repl) = replace_first_token(raw_line, old_raw, &new_tok) {
                return Some(MemorySuggestedFix {
                    kind: "path_fuzzy".into(),
                    confidence: confidence.into(),
                    label: format!("替换为 {new_tok}"),
                    old_token: old_raw.to_string(),
                    new_token: new_tok,
                    original_line: raw_line.to_string(),
                    replacement_line: repl,
                    alternatives: alts,
                });
            }
        }
    }

    // 2. Package manager / script drift (skip negated/prohibition commands like "禁止运行 npm run build")
    for cap in script_re.captures_iter(raw_line) {
        let Some(m0) = cap.get(0) else { continue };
        if is_command_negated_in_line(raw_line, m0.start(), m0.end()) {
            continue;
        }
        let full_match = m0.as_str();
        let mentioned_pm = cap.get(1)?.as_str();
        let pm_lc = mentioned_pm.to_ascii_lowercase();
        let script_name = cap.get(2)?.as_str();

        if package_managers.len() == 1 && !package_managers.contains(&pm_lc) {
            if let Some(real_pm) = package_managers.iter().next() {
                if matches!(pm_lc.as_str(), "npm" | "yarn" | "pnpm" | "bun") {
                    let new_cmd = full_match.replacen(mentioned_pm, real_pm, 1);
                    if let Some(repl) = replace_token_at_span(raw_line, m0.start(), m0.end(), &new_cmd) {
                        return Some(MemorySuggestedFix {
                            kind: "command_pm".into(),
                            confidence: "high".into(),
                            label: format!("替换为 {new_cmd}"),
                            old_token: full_match.to_string(),
                            new_token: new_cmd,
                            original_line: raw_line.to_string(),
                            replacement_line: repl,
                            alternatives: Vec::new(),
                        });
                    }
                }
            }
        }

        if !scripts.is_empty() && !scripts.contains(script_name) {
            let mut scored: Vec<(String, usize)> = scripts
                .iter()
                .filter_map(|s| {
                    let sim = normalized_similarity(
                        &script_name.to_ascii_lowercase(),
                        &s.to_ascii_lowercase(),
                    );
                    if sim >= 55 {
                        Some((s.clone(), sim))
                    } else {
                        None
                    }
                })
                .collect();
            scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            let m2 = cap.get(2)?;
            let rel_s2 = m2.start().saturating_sub(m0.start());
            let rel_e2 = m2.end().saturating_sub(m0.start());
            let replace_script_in_cmd = |replacement: &str| -> String {
                if rel_e2 <= full_match.len() && rel_s2 <= rel_e2 {
                    format!("{}{}{}", &full_match[..rel_s2], replacement, &full_match[rel_e2..])
                } else {
                    full_match.replacen(script_name, replacement, 1)
                }
            };
            if let Some((best_script, _)) = scored.first() {
                let new_cmd = replace_script_in_cmd(best_script);
                let alts: Vec<String> = scored
                    .iter()
                    .skip(1)
                    .take(3)
                    .map(|(s, _)| replace_script_in_cmd(s))
                    .collect();
                if let Some(repl) = replace_token_at_span(raw_line, m0.start(), m0.end(), &new_cmd) {
                    return Some(MemorySuggestedFix {
                        kind: "script_fuzzy".into(),
                        confidence: "medium".into(),
                        label: format!("替换为 {new_cmd}"),
                        old_token: full_match.to_string(),
                        new_token: new_cmd,
                        original_line: raw_line.to_string(),
                        replacement_line: repl,
                        alternatives: alts,
                    });
                }
            }
        }
    }

    None
}

/// Checks whether a matched token/command span is locally negated or prohibited
/// (e.g., "禁止运行 `npm run build`", "never use `npm run dev`", "`npm run build` 已废弃").
pub(crate) fn is_command_negated_in_line(line: &str, start: usize, end: usize) -> bool {
    let mut pre_start = start.saturating_sub(42);
    while pre_start > 0 && !line.is_char_boundary(pre_start) {
        pre_start -= 1;
    }
    // Limit prefix to the current clause (after last comma/semicolon/period) so a prior positive clause isn't misread
    let raw_prefix = &line[pre_start..start.min(line.len())];
    let clause_prefix = raw_prefix
        .rsplit(['；', ';', '。', '，', ','])
        .next()
        .unwrap_or(raw_prefix)
        .to_ascii_lowercase();

    let mut suf_end = (end + 28).min(line.len());
    while suf_end < line.len() && !line.is_char_boundary(suf_end) {
        suf_end += 1;
    }
    let raw_suffix = &line[end.min(line.len())..suf_end];
    let clause_suffix = raw_suffix
        .split(['；', ';', '。', '，', ','])
        .next()
        .unwrap_or(raw_suffix)
        .to_ascii_lowercase();

    const PREFIX_NEGS: &[&str] = &[
        "禁止", "不要", "别用", "勿用", "严禁", "避免", "不用", "不得", "切忌", "而非", "不要再",
        "不可", "废弃", "弃用", "never ", "avoid ", "don't ", "do not ", "forbidden",
        "instead of ", "rather than ", "not ", "no longer ", "deprecated",
    ];
    const SUFFIX_NEGS: &[&str] = &[
        "已废弃", "已弃用", "已淘汰", "已移除", "不再使用", "不要用", "禁止", "是错的",
        "deprecated", "obsolete", "removed", "forbidden", "no longer",
    ];

    PREFIX_NEGS.iter().any(|k| clause_prefix.contains(k))
        || SUFFIX_NEGS.iter().any(|k| clause_suffix.contains(k))
}

fn replace_token_at_span(line: &str, start: usize, end: usize, new_tok: &str) -> Option<String> {
    if start > end || end > line.len() || &line[start..end] == new_tok {
        return None;
    }
    let mut out = String::with_capacity(line.len() + new_tok.len());
    out.push_str(&line[..start]);
    out.push_str(new_tok);
    out.push_str(&line[end..]);
    Some(out)
}

fn find_git_rename_target(
    norm: &str,
    renamed: &HashMap<String, String>,
    rel_paths: &HashSet<String>,
) -> Option<String> {
    if let Some(dest) = renamed.get(norm) {
        if rel_paths.contains(dest) {
            return Some(dest.clone());
        }
    }
    let suffix = format!("/{norm}");
    for (old_p, dest) in renamed {
        if old_p.ends_with(&suffix) && rel_paths.contains(dest) {
            return Some(dest.clone());
        }
    }
    None
}

fn is_generic_basename(base: &str) -> bool {
    matches!(
        base,
        "src"
            | "lib"
            | "app"
            | "bin"
            | "pkg"
            | "cmd"
            | "internal"
            | "common"
            | "utils"
            | "util"
            | "docs"
            | "doc"
            | "test"
            | "tests"
            | "config"
            | "components"
            | "views"
            | "pages"
            | "api"
            | "core"
            | "mod.rs"
            | "lib.rs"
            | "main.rs"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "index.jsx"
            | "__init__.py"
            | "package.json"
            | "cargo.toml"
            | "readme.md"
    )
}

fn find_fuzzy_path_candidates(norm: &str, rel_paths: &HashSet<String>) -> Vec<(String, usize)> {
    let clean_norm = norm.trim_end_matches('/');
    let target_base = clean_norm
        .rsplit('/')
        .next()
        .unwrap_or(clean_norm)
        .to_ascii_lowercase();
    let generic_base = is_generic_basename(&target_base);
    let target_ext = Path::new(&target_base)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let target_stem = Path::new(&target_base)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&target_base)
        .to_string();
    let target_parent = clean_norm
        .rsplit_once('/')
        .map(|(p, _)| p)
        .unwrap_or("");
    let target_segs: HashSet<&str> = clean_norm.split('/').filter(|s| !s.is_empty()).collect();

    let mut scored: Vec<(String, usize)> = Vec::new();
    for cand in rel_paths {
        let clean_cand = cand.trim_end_matches('/');
        // Prefer actual files (having extension) when target has an extension
        let c_base = clean_cand
            .rsplit('/')
            .next()
            .unwrap_or(clean_cand)
            .to_ascii_lowercase();
        let c_ext = Path::new(&c_base)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !target_ext.is_empty() && c_ext.is_empty() {
            continue;
        }

        if generic_base {
            // Generic basenames like `src`, `index.ts`, `mod.rs` must never match unrelated subtrees!
            if c_base != target_base {
                continue;
            }
            let c_parent = clean_cand
                .rsplit_once('/')
                .map(|(p, _)| p)
                .unwrap_or("");
            let parent_sim = normalized_similarity(target_parent, c_parent);
            if parent_sim < 76 {
                continue;
            }
            scored.push((cand.clone(), parent_sim));
            continue;
        }

        let mut score: usize = if c_base == target_base {
            96
        } else {
            let c_stem = Path::new(&c_base)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&c_base);
            if !target_stem.is_empty() && c_stem == target_stem {
                84
            } else {
                let stem_sim = normalized_similarity(&target_stem, c_stem);
                if stem_sim < 62 {
                    continue;
                }
                stem_sim
            }
        };

        if !target_ext.is_empty() && c_ext == target_ext {
            score = score.saturating_add(4);
        }
        let overlap = clean_cand
            .split('/')
            .filter(|s| target_segs.contains(s))
            .count();
        score = score.saturating_add((overlap * 4).min(12));

        if score >= 68 {
            scored.push((cand.clone(), score));
        }
    }

    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.len().cmp(&b.0.len())).then(a.0.cmp(&b.0)));
    scored.truncate(4);
    scored
}

fn preserve_dot_slash(old_raw: &str, new_rel: &str) -> String {
    if old_raw.starts_with("./") && !new_rel.starts_with("./") {
        format!("./{new_rel}")
    } else {
        new_rel.to_string()
    }
}

fn replace_first_token(line: &str, old_tok: &str, new_tok: &str) -> Option<String> {
    if old_tok.is_empty() || old_tok == new_tok || !line.contains(old_tok) {
        return None;
    }
    Some(line.replacen(old_tok, new_tok, 1))
}

fn normalized_similarity(a: &str, b: &str) -> usize {
    if a == b {
        return 100;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let max_len = a_chars.len().max(b_chars.len());
    if max_len == 0 {
        return 100;
    }
    let dist = levenshtein(&a_chars, &b_chars);
    ((max_len.saturating_sub(dist)) * 100) / max_len
}

fn levenshtein(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

// ---------------------------------------------------------------------------
// Cross-File Sync Discovery (Sibling Agent Docs)
// ---------------------------------------------------------------------------

fn is_boundary_char(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
}

/// Replaces occurrences of `old_tok` in `line` ONLY at strict token boundaries and skips negated spans.
pub(super) fn replace_token_bounded(line: &str, old_tok: &str, new_tok: &str) -> Option<String> {
    if old_tok.is_empty() || old_tok == new_tok {
        return None;
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let mut replaced = false;

    while let Some(rel) = line[cursor..].find(old_tok) {
        let start = cursor + rel;
        let end = start + old_tok.len();
        let left_ok = start == 0 || is_boundary_char(bytes[start - 1]);
        let right_ok = end >= bytes.len() || is_boundary_char(bytes[end]);
        if left_ok && right_ok && !is_command_negated_in_line(line, start, end) {
            out.push_str(&line[cursor..start]);
            out.push_str(new_tok);
            cursor = end;
            replaced = true;
        } else {
            let next_char_end = line[start..]
                .chars()
                .next()
                .map(|c| start + c.len_utf8())
                .unwrap_or(start + 1);
            out.push_str(&line[cursor..next_char_end]);
            cursor = next_char_end;
        }
    }
    if !replaced {
        return None;
    }
    out.push_str(&line[cursor..]);
    Some(out)
}

pub fn find_cross_file_occurrences(
    project_path: &str,
    exclude_path: &str,
    old_token: &str,
    new_token: &str,
) -> Vec<CrossFileSyncCandidate> {
    let old_tok = old_token.trim();
    let new_tok = new_token.trim();
    if old_tok.len() < 3 || old_tok == new_tok {
        return Vec::new();
    }
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Vec::new();
    }
    let excl_canon = fs::canonicalize(exclude_path).unwrap_or_else(|_| PathBuf::from(exclude_path));

    let mut files = collect_project_writable_docs(&root);
    files.sort();
    let mut out = Vec::new();

    for f in files {
        let f_canon = fs::canonicalize(&f).unwrap_or_else(|_| f.clone());
        if f_canon == excl_canon {
            continue;
        }
        let label = f
            .strip_prefix(&root)
            .map(|r| r.display().to_string())
            .unwrap_or_else(|_| f.display().to_string());
        let label_lc = label.to_ascii_lowercase();
        if label_lc.contains("/plans/")
            || label_lc.contains("/specs/")
            || label_lc.contains("/releases/")
            || label_lc.contains("changelog")
        {
            continue;
        }
        let Some(content) = crate::system::read_file_capped_nofollow(&f, 2 * 1024 * 1024) else {
            continue;
        };
        let mut in_code_fence = false;
        for (idx, line) in content.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_code_fence = !in_code_fence;
                continue;
            }
            if in_code_fence {
                continue;
            }
            if let Some(new_line) = replace_token_bounded(line, old_tok, new_tok) {
                out.push(CrossFileSyncCandidate {
                    path: f.display().to_string(),
                    label: label.clone(),
                    line_number: idx + 1,
                    old_line: line.to_string(),
                    new_line,
                });
                if out.len() >= 32 {
                    return out;
                }
            }
        }
    }
    out
}

pub(super) fn collect_project_writable_docs(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    let walker = WalkDir::new(root)
        .max_depth(4)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git" | "node_modules" | "target" | "dist" | "build" | ".next" | ".venv" | "venv"
            )
        });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if !is_writable_memory_doc(p) {
            continue;
        }
        let rel = p.strip_prefix(root).unwrap_or(p);
        let rel_str = rel.to_string_lossy();
        let depth = rel.components().count();
        let in_docs_or_rules = rel_str.starts_with("docs/")
            || rel_str.starts_with(".cursor/")
            || rel_str.starts_with(".claude/")
            || rel_str.starts_with(".agent/")
            || rel_str.starts_with(".agents/")
            || rel_str.starts_with(".github/");
        if depth <= 2 || in_docs_or_rules {
            if let Ok(meta) = entry.metadata() {
                if meta.len() <= 512_000 && seen.insert(p.to_path_buf()) {
                    files.push(p.to_path_buf());
                }
            }
        }
    }
    files
}

