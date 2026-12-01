use crate::memory::{
    inspect_project_memory, invalidate_memory_cache, toggle_dismiss_memory_fact, PathCheck,
};
use crate::{CageError, Result};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySuggestedFix {
    /// "path_rename" | "path_fuzzy" | "command_pm" | "script_fuzzy"
    pub kind: String,
    /// "high" | "medium"
    pub confidence: String,
    pub label: String,
    pub old_token: String,
    pub new_token: String,
    pub original_line: String,
    pub replacement_line: String,
    pub alternatives: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryLineDiff {
    pub path: String,
    pub label: String,
    pub line_number: usize,
    pub old_line: String,
    pub new_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossFileSyncCandidate {
    pub path: String,
    pub label: String,
    pub line_number: usize,
    pub old_line: String,
    pub new_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossFileSyncItem {
    pub path: String,
    pub line_number: usize,
    pub new_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchFixItem {
    pub source_path: String,
    pub line_number: usize,
    pub new_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryUndoFileRecord {
    pub target_path: String,
    pub backup_path: String,
    pub existed_before: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryUndoEntry {
    pub id: String,
    pub project_path: String,
    pub timestamp: String,
    /// "replace" | "delete" | "conflict" | "batch" | "promote"
    pub action_kind: String,
    pub summary: String,
    pub files: Vec<MemoryUndoFileRecord>,
    pub undone: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMutationResult {
    pub ok: bool,
    pub dry_run: bool,
    pub undo_id: Option<String>,
    pub changed_files: Vec<String>,
    pub diffs: Vec<MemoryLineDiff>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryFactAnalysis {
    pub fact_id: String,
    pub original_line: String,
    /// "en" | "zh" | "mixed"
    pub detected_lang: String,
    pub zh_translation: String,
    /// "accurate" | "outdated" | "incorrect" | "ambiguous"
    pub verdict: String,
    pub analysis: String,
    /// "keep" | "rewrite" | "delete" | "promote"
    pub recommended_action: String,
    pub recommended_direction: String,
    pub model_used: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRewriteDraft {
    pub fact_id: String,
    pub original_line: String,
    pub suggested_line: String,
    #[serde(default)]
    pub zh_preview: Option<String>,
    pub reason: String,
    pub model_used: String,
    pub latency_ms: u64,
}

// ---------------------------------------------------------------------------
// Writable Document Guard & Undo Ledger
// ---------------------------------------------------------------------------

pub fn is_writable_memory_doc(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(ext.as_str(), "md" | "mdc" | "txt")
        || matches!(fname.as_str(), ".cursorrules" | ".windsurfrules" | ".clinerules")
}

fn validate_writable_doc(path: &Path) -> Result<()> {
    if !is_writable_memory_doc(path) {
        return Err(CageError::SafetyBlocked(
            "安全护栏：仅允许修改 Markdown 或 Agent 规则记忆文档，禁止直接修改源码或数据库。".into(),
        ));
    }
    Ok(())
}

pub(crate) fn backup_base_dir() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    Ok(home.join(".config").join("cage").join("backups").join("memory"))
}

fn history_file_in(bak_dir: &Path) -> PathBuf {
    bak_dir.join("history.json")
}

fn load_all_history_in(bak_dir: &Path) -> Vec<MemoryUndoEntry> {
    let p = history_file_in(bak_dir);
    if !p.exists() {
        return Vec::new();
    }
    fs::read_to_string(&p)
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<MemoryUndoEntry>>(&t).ok())
        .unwrap_or_default()
}

fn save_all_history_in(bak_dir: &Path, entries: &[MemoryUndoEntry]) -> Result<()> {
    fs::create_dir_all(bak_dir)?;
    let p = history_file_in(bak_dir);
    let trimmed = if entries.len() > 50 {
        &entries[entries.len() - 50..]
    } else {
        entries
    };
    let tmp = p.with_extension("json.tmp");
    fs::write(&tmp, format!("{}\n", serde_json::to_string_pretty(trimmed)?))?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

pub fn load_undo_history_for_project(project_path: &str) -> Vec<MemoryUndoEntry> {
    let Ok(bak_dir) = backup_base_dir() else {
        return Vec::new();
    };
    load_undo_history_in(&bak_dir, project_path)
}

fn load_undo_history_in(bak_dir: &Path, project_path: &str) -> Vec<MemoryUndoEntry> {
    let norm = normalize_proj_key(project_path);
    let mut list: Vec<MemoryUndoEntry> = load_all_history_in(bak_dir)
        .into_iter()
        .filter(|e| normalize_proj_key(&e.project_path) == norm)
        .collect();
    list.reverse();
    list.truncate(12);
    list
}

fn normalize_proj_key(p: &str) -> String {
    p.trim_end_matches('/').to_string()
}

pub(crate) fn record_undo_entry_in(
    bak_dir: &Path,
    project_path: &str,
    action_kind: &str,
    summary: String,
    files: Vec<MemoryUndoFileRecord>,
) -> Result<String> {
    let stamp = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let id = format!("undo-{:016x}", fnv1a(&format!("{project_path}:{action_kind}:{stamp}")));
    let mut history = load_all_history_in(bak_dir);
    history.push(MemoryUndoEntry {
        id: id.clone(),
        project_path: project_path.to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_kind: action_kind.to_string(),
        summary,
        files,
        undone: false,
    });
    save_all_history_in(bak_dir, &history)?;
    Ok(id)
}

pub(crate) fn create_file_backup(
    bak_dir: &Path,
    target: &Path,
    seq: usize,
) -> Result<MemoryUndoFileRecord> {
    fs::create_dir_all(bak_dir)?;
    if !target.exists() {
        return Ok(MemoryUndoFileRecord {
            target_path: target.display().to_string(),
            backup_path: String::new(),
            existed_before: false,
        });
    }
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("doc.md")
        .replace(['/', '\\', ' '], "_");
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let nanos = Utc::now().timestamp_subsec_nanos() % 100_000;
    let bak = bak_dir.join(format!("{fname}.{stamp}.{nanos}.{seq}.bak"));
    fs::copy(target, &bak)?;
    Ok(MemoryUndoFileRecord {
        target_path: target.display().to_string(),
        backup_path: bak.display().to_string(),
        existed_before: true,
    })
}

pub(crate) fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "cage.{}.tmp",
        Utc::now().timestamp_subsec_nanos() % 1_000_000
    ));
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn undo_memory_edit(undo_id: &str) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    undo_memory_edit_in(&bak_dir, undo_id)
}

pub(crate) fn undo_memory_edit_in(bak_dir: &Path, undo_id: &str) -> Result<MemoryMutationResult> {
    let mut history = load_all_history_in(bak_dir);
    let Some(pos) = history.iter().position(|e| e.id == undo_id) else {
        return Err(CageError::NotFound("未找到对应的撤销记录".into()));
    };
    if history[pos].undone {
        return Err(CageError::Command("该条修改已撤销过".into()));
    }

    let entry = history[pos].clone();
    let mut restored_files = Vec::new();
    for rec in &entry.files {
        let target = PathBuf::from(&rec.target_path);
        validate_writable_doc(&target)?;
        if rec.existed_before {
            let bak = PathBuf::from(&rec.backup_path);
            if !bak.is_file() {
                return Err(CageError::NotFound(format!(
                    "备份文件缺失，无法撤销: {}",
                    bak.display()
                )));
            }
            let content = fs::read_to_string(&bak)?;
            atomic_write_text(&target, &content)?;
        } else if target.exists() {
            let _ = fs::remove_file(&target);
        }
        restored_files.push(rec.target_path.clone());
    }

    history[pos].undone = true;
    save_all_history_in(bak_dir, &history)?;
    invalidate_memory_cache();

    Ok(MemoryMutationResult {
        ok: true,
        dry_run: false,
        undo_id: Some(entry.id),
        changed_files: restored_files.clone(),
        diffs: Vec::new(),
        message: format!("已撤销「{}」，恢复 {} 个文件", entry.summary, restored_files.len()),
    })
}

// ---------------------------------------------------------------------------
// Git Rename Tracking & Deterministic Zero-Token Fix Proposals
// ---------------------------------------------------------------------------

/// Scan recent Git history for file renames (`old -> new`) and resolve transitive chains.
pub fn sample_git_renames(root: &Path) -> HashMap<String, String> {
    let mut direct: Vec<(String, String)> = Vec::new();
    let Ok(out) = Command::new("git")
        .current_dir(root)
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

#[allow(clippy::too_many_arguments)]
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

    // 2. Package manager / script drift
    if let Some(cap) = script_re.captures(raw_line) {
        let full_match = cap.get(0)?.as_str();
        let mentioned_pm = cap.get(1)?.as_str();
        let pm_lc = mentioned_pm.to_ascii_lowercase();
        let script_name = cap.get(2)?.as_str();

        if package_managers.len() == 1 && !package_managers.contains(&pm_lc) {
            if let Some(real_pm) = package_managers.iter().next() {
                if matches!(pm_lc.as_str(), "npm" | "yarn" | "pnpm" | "bun") {
                    let new_cmd = full_match.replacen(mentioned_pm, real_pm, 1);
                    if let Some(repl) = replace_first_token(raw_line, full_match, &new_cmd) {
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
            if let Some((best_script, _)) = scored.first() {
                let new_cmd = full_match.replacen(script_name, best_script, 1);
                let alts: Vec<String> = scored
                    .iter()
                    .skip(1)
                    .take(3)
                    .map(|(s, _)| full_match.replacen(script_name, s, 1))
                    .collect();
                if let Some(repl) = replace_first_token(raw_line, full_match, &new_cmd) {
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
        let Ok(content) = fs::read_to_string(&f) else {
            continue;
        };
        let label = f
            .strip_prefix(&root)
            .map(|r| r.display().to_string())
            .unwrap_or_else(|_| f.display().to_string());
        for (idx, line) in content.lines().enumerate() {
            if line.contains(old_tok) {
                let new_line = line.replace(old_tok, new_tok);
                out.push(CrossFileSyncCandidate {
                    path: f.display().to_string(),
                    label: label.clone(),
                    line_number: idx + 1,
                    old_line: line.to_string(),
                    new_line,
                });
                if out.len() >= 20 {
                    return out;
                }
            }
        }
    }
    out
}

fn collect_project_writable_docs(root: &Path) -> Vec<PathBuf> {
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
            || rel_str.starts_with(".agents/");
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

// ---------------------------------------------------------------------------
// 1. In-Place Line Rewrite (+ Optional Cross-File Sync + Atomic Undo)
// ---------------------------------------------------------------------------

pub fn replace_memory_line(
    project_path: &str,
    source_path: &str,
    line_number: usize,
    new_line: &str,
    sync_items: &[CrossFileSyncItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    replace_memory_line_in(
        &bak_dir,
        project_path,
        source_path,
        line_number,
        new_line,
        sync_items,
        dry_run,
    )
}

fn replace_memory_line_in(
    bak_dir: &Path,
    project_path: &str,
    source_path: &str,
    line_number: usize,
    new_line: &str,
    sync_items: &[CrossFileSyncItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let mut batch = vec![BatchFixItem {
        source_path: source_path.to_string(),
        line_number,
        new_line: new_line.to_string(),
    }];
    for s in sync_items {
        batch.push(BatchFixItem {
            source_path: s.path.clone(),
            line_number: s.line_number,
            new_line: s.new_line.clone(),
        });
    }
    let summary = if sync_items.is_empty() {
        format!(
            "改写 {} 第 {} 行",
            short_label(project_path, source_path),
            line_number
        )
    } else {
        format!(
            "改写 {} 并同步 {} 处引用",
            short_label(project_path, source_path),
            sync_items.len()
        )
    };
    apply_line_replacements_in(bak_dir, project_path, "replace", &summary, &batch, dry_run)
}

// ---------------------------------------------------------------------------
// 2. Batch Deterministic Fixes (Single Atomic Undo Transaction)
// ---------------------------------------------------------------------------

pub fn batch_apply_memory_fixes(
    project_path: &str,
    items: &[BatchFixItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    let summary = format!("批量修复 {} 处记忆漂移", items.len());
    apply_line_replacements_in(&bak_dir, project_path, "batch", &summary, items, dry_run)
}

fn apply_line_replacements_in(
    bak_dir: &Path,
    project_path: &str,
    action_kind: &str,
    summary: &str,
    items: &[BatchFixItem],
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    if items.is_empty() {
        return Err(CageError::Command("未选择需要应用的修改项".into()));
    }

    // Group edits by target file path
    let mut grouped: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    for it in items {
        let p = PathBuf::from(&it.source_path);
        if !p.is_file() {
            return Err(CageError::NotFound(format!("文件不存在: {}", it.source_path)));
        }
        validate_writable_doc(&p)?;
        if it.new_line.contains('\n') || it.new_line.contains('\r') {
            return Err(CageError::SafetyBlocked(
                "单行替换内容不可包含换行符".into(),
            ));
        }
        grouped
            .entry(it.source_path.clone())
            .or_default()
            .push((it.line_number, it.new_line.clone()));
    }

    let mut diffs = Vec::new();
    let mut staged_writes: Vec<(PathBuf, String)> = Vec::new();

    for (path_str, edits) in &grouped {
        let path = PathBuf::from(path_str);
        let raw = fs::read_to_string(&path)?;
        let mut lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
        let label = short_label(project_path, path_str);

        for (ln, next_line) in edits {
            if *ln == 0 || *ln > lines.len() {
                return Err(CageError::NotFound(format!(
                    "行号越界: {label} 共 {} 行，请求第 {ln} 行",
                    lines.len()
                )));
            }
            let old_line = lines[*ln - 1].clone();
            if old_line != *next_line {
                diffs.push(MemoryLineDiff {
                    path: path_str.clone(),
                    label: label.clone(),
                    line_number: *ln,
                    old_line,
                    new_line: next_line.clone(),
                });
                lines[*ln - 1] = next_line.clone();
            }
        }

        let mut next_content = lines.join("\n");
        if raw.ends_with('\n') {
            next_content.push('\n');
        }
        staged_writes.push((path, next_content));
    }

    if diffs.is_empty() {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run,
            undo_id: None,
            changed_files: Vec::new(),
            diffs,
            message: "内容未发生变化".into(),
        });
    }

    if dry_run {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run: true,
            undo_id: None,
            changed_files: grouped.keys().cloned().collect(),
            diffs: diffs.clone(),
            message: format!("预览：将更新 {} 个文件共 {} 行", grouped.len(), diffs.len()),
        });
    }

    let mut undo_files = Vec::new();
    let mut changed_files = Vec::new();
    for (idx, (path, next_content)) in staged_writes.iter().enumerate() {
        let bak_rec = create_file_backup(bak_dir, path, idx)?;
        atomic_write_text(path, next_content)?;
        undo_files.push(bak_rec);
        changed_files.push(path.display().to_string());
    }

    let undo_id = record_undo_entry_in(bak_dir, project_path, action_kind, summary.into(), undo_files)?;
    invalidate_memory_cache();

    Ok(MemoryMutationResult {
        ok: true,
        dry_run: false,
        undo_id: Some(undo_id),
        changed_files: changed_files.clone(),
        diffs: diffs.clone(),
        message: format!("已更新 {} 个文件共 {} 处记忆", changed_files.len(), diffs.len()),
    })
}

// ---------------------------------------------------------------------------
// 3. Cross-Document Conflict Resolution ("Keep Left / Keep Right")
// ---------------------------------------------------------------------------

pub fn resolve_memory_conflict(
    project_path: &str,
    winner_fact_id: &str,
    loser_fact_id: &str,
    custom_replacement: Option<&str>,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    resolve_memory_conflict_in(
        &bak_dir,
        project_path,
        winner_fact_id,
        loser_fact_id,
        custom_replacement,
        dry_run,
    )
}

fn resolve_memory_conflict_in(
    bak_dir: &Path,
    project_path: &str,
    winner_fact_id: &str,
    loser_fact_id: &str,
    custom_replacement: Option<&str>,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let detail = inspect_project_memory(project_path)?;
    let winner = detail
        .facts
        .iter()
        .find(|f| f.id == winner_fact_id)
        .ok_or_else(|| CageError::NotFound("未找到胜出方记忆".into()))?;
    let loser = detail
        .facts
        .iter()
        .find(|f| f.id == loser_fact_id)
        .ok_or_else(|| CageError::NotFound("未找到待修正方记忆".into()))?;

    let loser_line_num = loser.line_number.ok_or_else(|| {
        CageError::SafetyBlocked("该冲突条目来自只读来源，请直接忽略或手动编辑原文档".into())
    })?;
    let loser_path = PathBuf::from(&loser.source_path);
    validate_writable_doc(&loser_path)?;
    let loser_raw = fs::read_to_string(&loser_path)?;
    let loser_lines: Vec<&str> = loser_raw.lines().collect();
    if loser_line_num == 0 || loser_line_num > loser_lines.len() {
        return Err(CageError::NotFound("待修正行号已失效，请刷新后重试".into()));
    }
    let old_line = loser_lines[loser_line_num - 1];

    let replacement = if let Some(custom) = custom_replacement.filter(|s| !s.trim().is_empty()) {
        custom.trim_end_matches(['\r', '\n']).to_string()
    } else {
        synthesize_conflict_replacement(old_line, &winner.detail)
    };

    let summary = format!(
        "冲突裁决：以 {} 为准更新 {}",
        winner.source_label, loser.source_label
    );
    let res = apply_line_replacements_in(
        bak_dir,
        project_path,
        "conflict",
        &summary,
        &[BatchFixItem {
            source_path: loser.source_path.clone(),
            line_number: loser_line_num,
            new_line: replacement,
        }],
        dry_run,
    )?;

    #[cfg(not(test))]
    if !dry_run {
        let _ = crate::memory::toggle_pin_memory_fact(&winner.id, true);
    }
    Ok(res)
}

fn synthesize_conflict_replacement(loser_old_line: &str, winner_detail: &str) -> String {
    let w_lc = winner_detail.to_ascii_lowercase();
    let l_lc = loser_old_line.to_ascii_lowercase();

    // Package manager smart replacement preserves full sentence structure!
    if w_lc.contains("pnpm") && (l_lc.contains("npm ") || l_lc.contains("yarn ")) {
        let mut s = loser_old_line
            .replace("npm install", "pnpm install")
            .replace("npm run", "pnpm run")
            .replace("yarn install", "pnpm install")
            .replace("yarn ", "pnpm ");
        if s == loser_old_line {
            s = loser_old_line.replace("npm", "pnpm").replace("yarn", "pnpm");
        }
        return s;
    }
    if (w_lc.contains("npm run") || w_lc.contains("npm install")) && l_lc.contains("pnpm") {
        return loser_old_line.replace("pnpm", "npm");
    }

    // Preserve markdown list prefix/indentation from loser line
    let prefix = extract_line_prefix(loser_old_line);
    let clean_winner = winner_detail
        .trim()
        .trim_start_matches(['-', '*', '>', ' '])
        .trim();
    format!("{prefix}{clean_winner}")
}

fn extract_line_prefix(line: &str) -> String {
    let leading_ws: String = line.chars().take_while(|c| c.is_whitespace()).collect();
    let rest = &line[leading_ws.len()..];
    for marker in ["- ", "* ", "> "] {
        if rest.starts_with(marker) {
            return format!("{leading_ws}{marker}");
        }
    }
    leading_ws
}

// ---------------------------------------------------------------------------
// 4. AI Fact Analysis + Feedback-Guided Rewrite Draft (Human-in-the-Loop)
// ---------------------------------------------------------------------------

fn detect_text_lang(text: &str) -> &'static str {
    let mut cjk = 0usize;
    let mut ascii_alpha = 0usize;
    for ch in text.chars() {
        if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            cjk += 1;
        } else if ch.is_ascii_alphabetic() {
            ascii_alpha += 1;
        }
    }
    if cjk == 0 && ascii_alpha >= 6 {
        "en"
    } else if cjk > 0 && ascii_alpha > cjk * 4 {
        "mixed"
    } else {
        "zh"
    }
}

fn load_fact_original_line(fact: &crate::memory::MemoryFact) -> String {
    if let Some(ln) = fact.line_number {
        fs::read_to_string(&fact.source_path)
            .ok()
            .and_then(|s| s.lines().nth(ln.saturating_sub(1)).map(|l| l.to_string()))
            .unwrap_or_else(|| fact.detail.clone())
    } else {
        fact.detail.clone()
    }
}

fn build_fact_context_summary(
    detail: &crate::memory::ProjectMemoryDetail,
    fact: &crate::memory::MemoryFact,
    original_line: &str,
) -> String {
    let ctx_block: String = fact
        .context_lines
        .iter()
        .map(|c| {
            format!(
                "{:>4}{} {}",
                c.line_number,
                if c.is_match { " >" } else { "  " },
                c.text
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let ref_paths_str = if fact.referenced_paths.is_empty() {
        "无显式路径引用".to_string()
    } else {
        fact.referenced_paths
            .iter()
            .map(|p| format!("`{}`({})", p.path, if p.exists { "存在" } else { "不存在" }))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let missing_hint = fact
        .suggested_fix
        .as_ref()
        .map(|sf| {
            format!(
                "确定性候选替换: `{}` -> `{}` (其他候选: {:?})",
                sf.old_token, sf.new_token, sf.alternatives
            )
        })
        .unwrap_or_else(|| "无自动路径候选".into());

    format!(
        "项目: {}\n技术栈: {:?}\n真实包管理器: {:?}\n顶层目录: {:?}\n近期活跃目录: {:?}\n\n来源文档: {} (可写: {})\n当前状态: {}\n告警依据: {}\n路径核验: {}\n{}\n\n原文档上下文:\n{}\n\n目标原文行:\n{}",
        detail.summary.name,
        detail.truth_anchor.tech_stack,
        detail.truth_anchor.package_manager,
        detail.truth_anchor.top_dirs,
        detail.truth_anchor.recent_hot_dirs,
        fact.source_label,
        fact.editable,
        fact.status,
        fact.evidence,
        ref_paths_str,
        missing_hint,
        ctx_block,
        original_line
    )
}

/// Analyze a single project memory fact with LLM: translate English to clear Chinese,
/// cross-check against repo truth anchors, and advise the user on how to handle it.
pub fn analyze_memory_fact_with_llm(
    project_path: &str,
    fact_id: &str,
) -> Result<MemoryFactAnalysis> {
    let detail = inspect_project_memory(project_path)?;
    let fact = detail
        .facts
        .iter()
        .find(|f| f.id == fact_id)
        .ok_or_else(|| CageError::NotFound("未找到目标记忆条目".into()))?;

    let original_line = load_fact_original_line(fact);
    let detected_lang = detect_text_lang(&original_line).to_string();
    let user_prompt = build_fact_context_summary(&detail, fact, &original_line);

    let system_prompt = r#"你是资深架构师与代码库文档审校专家。请针对指定的单条【项目记忆】，结合【仓库真实锚点】、【路径核验】与【上下文】，用清晰简洁的中文向开发者做深度解析，帮助其决定如何修正。
要求：
1. 若原文包含英文，zh_translation 必须给出准确、地道的中文翻译（保留代码路径、命令、变量名原文不翻译）；若原文已是中文，zh_translation 用一句话提炼其核心含义。
2. analysis 用 2~3 句中文客观说明：这条记忆在约束/描述什么、与当前代码事实是否存在冲突或过期、影响范围是什么。
3. recommended_direction 用 1 句具体建议告诉开发者可以如何修改（开发者稍后会结合你的解析输入自己的正式修改意见）。
4. 严格输出合法 JSON（不要 markdown 代码块，不要额外文字）：
{"zh_translation":"中文翻译或核心意译","verdict":"accurate|outdated|incorrect|ambiguous","analysis":"结合仓库锚点的客观研判","recommended_action":"keep|rewrite|delete|promote","recommended_direction":"一句话修改方向建议"}"#;

    let completion = crate::llm::chat_complete_for_role("audit", system_prompt, &user_prompt)?;
    parse_fact_analysis_json(
        &fact.id,
        original_line,
        detected_lang,
        &completion.content,
        format!("{} / {}", completion.provider_name, completion.model_id),
        completion.latency_ms,
    )
}

fn parse_fact_analysis_json(
    fact_id: &str,
    original_line: String,
    detected_lang: String,
    raw_content: &str,
    model_used: String,
    latency_ms: u64,
) -> Result<MemoryFactAnalysis> {
    let parsed = parse_json_object(raw_content)?;
    let zh_translation = parsed
        .get("zh_translation")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CageError::Command("模型未返回有效中文解读，请重试".into()))?;
    let verdict_raw = parsed
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or("ambiguous")
        .trim()
        .to_ascii_lowercase();
    let verdict = match verdict_raw.as_str() {
        "accurate" | "outdated" | "incorrect" | "ambiguous" => verdict_raw,
        _ => "ambiguous".into(),
    };
    let analysis = parsed
        .get("analysis")
        .and_then(|v| v.as_str())
        .unwrap_or("已结合仓库上下文完成分析。")
        .trim()
        .to_string();
    let action_raw = parsed
        .get("recommended_action")
        .and_then(|v| v.as_str())
        .unwrap_or("rewrite")
        .trim()
        .to_ascii_lowercase();
    let recommended_action = match action_raw.as_str() {
        "keep" | "rewrite" | "delete" | "promote" => action_raw,
        _ => "rewrite".into(),
    };
    let recommended_direction = parsed
        .get("recommended_direction")
        .and_then(|v| v.as_str())
        .unwrap_or("请结合实际代码输入修改意见。")
        .trim()
        .to_string();

    Ok(MemoryFactAnalysis {
        fact_id: fact_id.to_string(),
        original_line,
        detected_lang,
        zh_translation,
        verdict,
        analysis,
        recommended_action,
        recommended_direction,
        model_used,
        latency_ms,
    })
}

/// Generate or iteratively refine a single-line rewrite draft using the configured LLM Hub.
/// Supports explicit user instructions and multi-round revision; never writes to disk automatically.
pub fn draft_memory_rewrite_with_llm(
    project_path: &str,
    fact_id: &str,
    user_instruction: Option<&str>,
    current_draft: Option<&str>,
    previous_analysis: Option<&str>,
) -> Result<MemoryRewriteDraft> {
    let detail = inspect_project_memory(project_path)?;
    let fact = detail
        .facts
        .iter()
        .find(|f| f.id == fact_id)
        .ok_or_else(|| CageError::NotFound("未找到目标记忆条目".into()))?;

    let original_line = load_fact_original_line(fact);
    let base_ctx = build_fact_context_summary(&detail, fact, &original_line);

    let mut extra = String::new();
    if let Some(an) = previous_analysis.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        extra.push_str(&format!("\n\n前置 AI 分析结论:\n{an}"));
    }
    if let Some(draft) = current_draft.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        extra.push_str(&format!("\n\n上一轮改写草稿:\n{draft}"));
    }
    if let Some(instr) = user_instruction.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        extra.push_str(&format!("\n\n【用户明确修改意见（最高优先级，必须严格落实）】:\n{instr}"));
    }

    let system_prompt = r#"你是严谨的代码库文档纠偏助手。请根据【仓库真实锚点】、【上下文】以及【用户明确修改意见】（若提供），精准改写目标那一行记忆，供用户评估确认。
要求：
1. 若用户给出了修改意见，必须以用户意见为最高优先级准确落实；若有上一轮草稿，则在上一轮草稿基础上继续迭代优化。
2. 严格保留目标行原有的缩进与 Markdown 列表前缀（如 `- `），且 replacement_line 必须是**单行文本**（不含换行符）。
3. 语言策略：除非用户明确要求翻译或改用中文/英文，否则严格保持原文档所在语言（英文文档保持地道英文，中文文档保持中文）。
4. zh_preview：用清晰中文解释改写后的完整语义（尤其是当 replacement_line 为英文时，提供准确中文对照方便用户快速评估）。
5. 严格输出合法 JSON（不要 markdown 代码块）：
{"replacement_line": "改写后的完整单行文本", "zh_preview": "改写结果的中文对照语义", "reason": "不超过40字的改动说明"}"#;

    let user_prompt = format!("{base_ctx}{extra}");
    let completion = crate::llm::chat_complete_for_role("default", system_prompt, &user_prompt)?;
    parse_rewrite_draft_json(
        &fact.id,
        original_line,
        &completion.content,
        format!("{} / {}", completion.provider_name, completion.model_id),
        completion.latency_ms,
    )
}

fn parse_rewrite_draft_json(
    fact_id: &str,
    original_line: String,
    raw_content: &str,
    model_used: String,
    latency_ms: u64,
) -> Result<MemoryRewriteDraft> {
    let parsed = parse_json_object(raw_content)?;
    let suggested_line = parsed
        .get("replacement_line")
        .and_then(|v| v.as_str())
        .map(|s| s.replace(['\r', '\n'], " ").trim_end().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CageError::Command("模型未返回有效改写文本，请重试".into()))?;
    let zh_preview = parsed
        .get("zh_preview")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let reason = parsed
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("已按修改意见完成改写")
        .trim()
        .to_string();

    Ok(MemoryRewriteDraft {
        fact_id: fact_id.to_string(),
        original_line,
        suggested_line,
        zh_preview,
        reason,
        model_used,
        latency_ms,
    })
}

fn parse_json_object(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if end > start {
            if let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end]) {
                return Ok(v);
            }
        }
    }
    Err(CageError::Command("AI 返回格式无法解析，请重试".into()))
}

// ---------------------------------------------------------------------------
// 5. Promote Read-Only Memory Fact to Project Doc (AGENTS.md / CLAUDE.md)
// ---------------------------------------------------------------------------

pub fn promote_memory_to_doc(
    project_path: &str,
    target_rel_path: &str,
    content_line: &str,
    dismiss_fact_id: Option<&str>,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let bak_dir = backup_base_dir()?;
    promote_memory_to_doc_in(
        &bak_dir,
        project_path,
        target_rel_path,
        content_line,
        dismiss_fact_id,
        dry_run,
    )
}

fn promote_memory_to_doc_in(
    bak_dir: &Path,
    project_path: &str,
    target_rel_path: &str,
    content_line: &str,
    dismiss_fact_id: Option<&str>,
    dry_run: bool,
) -> Result<MemoryMutationResult> {
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound("仅支持写入本地项目目录".into()));
    }
    let clean_rel = target_rel_path.trim().trim_start_matches('/');
    if clean_rel.is_empty() || clean_rel.contains("..") {
        return Err(CageError::SafetyBlocked("无效的目标文档相对路径".into()));
    }
    let target = root.join(clean_rel);
    validate_writable_doc(&target)?;

    let body_text = content_line
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string();
    if body_text.is_empty() {
        return Err(CageError::Command("写入内容不能为空".into()));
    }
    let bullet_line = if body_text.starts_with("- ") || body_text.starts_with("* ") {
        body_text
    } else {
        format!("- {body_text}")
    };

    let existing = if target.exists() {
        fs::read_to_string(&target)?
    } else {
        String::new()
    };
    let mut next_content = existing.clone();
    let heading = "## 项目关键记忆";
    let inserted_line_num;

    if existing.trim().is_empty() {
        next_content = format!("# 项目约定\n\n{heading}\n\n{bullet_line}\n");
        inserted_line_num = 5;
    } else if let Some(sec_idx) = existing.lines().position(|l| l.trim() == heading) {
        let mut lines: Vec<String> = existing.lines().map(|l| l.to_string()).collect();
        let mut insert_at = lines.len();
        for (i, l) in lines.iter().enumerate().skip(sec_idx + 1) {
            let t = l.trim_start();
            if t.starts_with("# ") || t.starts_with("## ") {
                insert_at = i;
                break;
            }
        }
        // Keep blank lines before the next heading outside the inserted bullet
        while insert_at > sec_idx + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
        lines.insert(insert_at, bullet_line.clone());
        inserted_line_num = insert_at + 1;
        next_content = lines.join("\n");
        next_content.push('\n');
    } else {
        if !next_content.ends_with('\n') {
            next_content.push('\n');
        }
        next_content.push('\n');
        next_content.push_str(heading);
        next_content.push_str("\n\n");
        inserted_line_num = next_content.lines().count() + 1;
        next_content.push_str(&bullet_line);
        next_content.push('\n');
    }

    let diff = MemoryLineDiff {
        path: target.display().to_string(),
        label: clean_rel.to_string(),
        line_number: inserted_line_num,
        old_line: String::new(),
        new_line: bullet_line.clone(),
    };

    if dry_run {
        return Ok(MemoryMutationResult {
            ok: true,
            dry_run: true,
            undo_id: None,
            changed_files: vec![target.display().to_string()],
            diffs: vec![diff],
            message: format!("预览：将写入 {clean_rel}"),
        });
    }

    let bak_rec = create_file_backup(bak_dir, &target, 0)?;
    atomic_write_text(&target, &next_content)?;
    let summary = format!("沉淀关键记忆至 {clean_rel}");
    let undo_id = record_undo_entry_in(bak_dir, project_path, "promote", summary, vec![bak_rec])?;
    if let Some(fid) = dismiss_fact_id {
        let _ = toggle_dismiss_memory_fact(fid, true);
    }
    invalidate_memory_cache();

    Ok(MemoryMutationResult {
        ok: true,
        dry_run: false,
        undo_id: Some(undo_id),
        changed_files: vec![target.display().to_string()],
        diffs: vec![diff],
        message: format!("已写入 {clean_rel}"),
    })
}

fn short_label(project_path: &str, full_path: &str) -> String {
    Path::new(full_path)
        .strip_prefix(project_path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| {
            Path::new(full_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(full_path)
                .to_string()
        })
}

fn fnv1a(input: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_git_rename_fuzzy_path_and_pm_replacements() {
        let script_re =
            Regex::new(r"(?i)\b(npm|yarn|pnpm|bun)\s+(?:run\s+)?([a-zA-Z0-9:_-]{2,32})").unwrap();

        let mut rel_paths = HashSet::new();
        rel_paths.insert("src/app/router.tsx".to_string());
        rel_paths.insert("src/components/memory_panel.tsx".to_string());
        let mut renamed = HashMap::new();
        renamed.insert("src/old_router.tsx".to_string(), "src/app/router.tsx".to_string());
        let mut pms = HashSet::new();
        pms.insert("pnpm".to_string());
        let mut scripts = HashSet::new();
        scripts.insert("build".to_string());

        // 1. Git rename -> high confidence exact proposal
        let fix_rename = compute_suggested_fix(
            "- 路由入口位于 `src/old_router.tsx`，禁止随意改动。",
            &[PathCheck {
                path: "src/old_router.tsx".into(),
                exists: false,
            }],
            &rel_paths,
            &renamed,
            &pms,
            &scripts,
            &script_re,
        )
        .unwrap();
        assert_eq!(fix_rename.kind, "path_rename");
        assert_eq!(fix_rename.confidence, "high");
        assert!(fix_rename.replacement_line.contains("src/app/router.tsx"));

        // 2. Fuzzy basename match -> suggests real moved path
        let fix_fuzzy = compute_suggested_fix(
            "- 记忆面板在 `src/views/memory_panel.tsx`。",
            &[PathCheck {
                path: "src/views/memory_panel.tsx".into(),
                exists: false,
            }],
            &rel_paths,
            &HashMap::new(),
            &pms,
            &scripts,
            &script_re,
        )
        .unwrap();
        assert_eq!(fix_fuzzy.kind, "path_fuzzy");
        assert_eq!(fix_fuzzy.new_token, "src/components/memory_panel.tsx");

        // 3. Package manager drift -> replaces npm run build with pnpm run build
        let fix_pm = compute_suggested_fix(
            "- 打包请运行 `npm run build`。",
            &[],
            &rel_paths,
            &HashMap::new(),
            &pms,
            &scripts,
            &script_re,
        )
        .unwrap();
        assert_eq!(fix_pm.kind, "command_pm");
        assert_eq!(fix_pm.confidence, "high");
        assert_eq!(fix_pm.replacement_line, "- 打包请运行 `pnpm run build`。");

        // 4. Generic basename (`src`) must NOT suggest unrelated platform subtree
        let mut generic_paths = rel_paths.clone();
        generic_paths.insert("flutter/android/app/src".to_string());
        let no_bad_fix = compute_suggested_fix(
            "- Web 逻辑位于 `flutter/web/js/src/`。",
            &[PathCheck {
                path: "flutter/web/js/src/".into(),
                exists: false,
            }],
            &generic_paths,
            &HashMap::new(),
            &pms,
            &scripts,
            &script_re,
        );
        assert!(no_bad_fix.is_none());
    }

    #[test]
    fn replaces_line_with_cross_file_sync_and_undoes_atomically() {
        let root = std::env::temp_dir().join(format!("cage_mfix_sync_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let agents_md = root.join("AGENTS.md");
        let claude_md = root.join("CLAUDE.md");
        fs::write(&agents_md, "# 约定\n- 入口在 `src/old.rs`\n").unwrap();
        fs::write(&claude_md, "# Claude\n- 入口文件 `src/old.rs`\n").unwrap();

        let syncs = find_cross_file_occurrences(
            root.to_str().unwrap(),
            agents_md.to_str().unwrap(),
            "src/old.rs",
            "src/new.rs",
        );
        assert_eq!(syncs.len(), 1);
        assert_eq!(syncs[0].label, "CLAUDE.md");

        let res = replace_memory_line_in(
            &bak,
            root.to_str().unwrap(),
            agents_md.to_str().unwrap(),
            2,
            "- 入口在 `src/new.rs`",
            &[CrossFileSyncItem {
                path: syncs[0].path.clone(),
                line_number: syncs[0].line_number,
                new_line: syncs[0].new_line.clone(),
            }],
            false,
        )
        .unwrap();
        assert_eq!(res.changed_files.len(), 2);
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/new.rs"));
        assert!(fs::read_to_string(&claude_md).unwrap().contains("src/new.rs"));

        let undo_id = res.undo_id.unwrap();
        let undo_res = undo_memory_edit_in(&bak, &undo_id).unwrap();
        assert_eq!(undo_res.changed_files.len(), 2);
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/old.rs"));
        assert!(fs::read_to_string(&claude_md).unwrap().contains("src/old.rs"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn promotes_readonly_fact_to_agents_md_and_undoes_cleanly() {
        let root = std::env::temp_dir().join(format!("cage_mfix_prom_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let res = promote_memory_to_doc_in(
            &bak,
            root.to_str().unwrap(),
            "AGENTS.md",
            "默认使用 pnpm 管理前端依赖",
            None,
            false,
        )
        .unwrap();
        let target = root.join("AGENTS.md");
        assert!(target.exists());
        assert!(fs::read_to_string(&target)
            .unwrap()
            .contains("- 默认使用 pnpm 管理前端依赖"));

        // Undo deletes the newly created file because existed_before == false!
        undo_memory_edit_in(&bak, &res.undo_id.unwrap()).unwrap();
        assert!(!target.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_cross_doc_conflict_and_undoes() {
        let root = std::env::temp_dir().join(format!("cage_mfix_conf_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("docs")).unwrap();

        let agents_md = root.join("AGENTS.md");
        let old_notes = root.join("docs/old-notes.md");
        fs::write(&agents_md, "- 生产数据库统一使用 PostgreSQL 存储核心业务数据。\n").unwrap();
        fs::write(&old_notes, "- 数据库默认采用 SQLite 本地嵌入式文件存储。\n").unwrap();

        let detail = inspect_project_memory(root.to_str().unwrap()).unwrap();
        assert!(!detail.conflicts.is_empty());
        let conf = &detail.conflicts[0];
        let (winner_id, loser_id) = if conf.left_label == "AGENTS.md" {
            (&conf.left_fact_id, &conf.right_fact_id)
        } else {
            (&conf.right_fact_id, &conf.left_fact_id)
        };

        // Dry run shows diff without changing file
        let preview = resolve_memory_conflict_in(
            &bak,
            root.to_str().unwrap(),
            winner_id,
            loser_id,
            None,
            true,
        )
        .unwrap();
        assert!(preview.dry_run);
        assert_eq!(preview.diffs.len(), 1);
        assert!(preview.diffs[0].new_line.contains("PostgreSQL"));
        assert!(fs::read_to_string(&old_notes).unwrap().contains("SQLite"));

        // Real apply rewrites losing doc and creates Undo entry
        let applied = resolve_memory_conflict_in(
            &bak,
            root.to_str().unwrap(),
            winner_id,
            loser_id,
            None,
            false,
        )
        .unwrap();
        assert!(fs::read_to_string(&old_notes).unwrap().contains("PostgreSQL"));

        // Undo restores SQLite cleanly
        undo_memory_edit_in(&bak, &applied.undo_id.unwrap()).unwrap();
        assert!(fs::read_to_string(&old_notes).unwrap().contains("SQLite"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn batch_applies_multi_file_fixes_and_undoes_atomically() {
        let root = std::env::temp_dir().join(format!("cage_mfix_batch_{}", std::process::id()));
        let bak = root.join("_bak");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let f1 = root.join("AGENTS.md");
        let f2 = root.join("CLAUDE.md");
        fs::write(&f1, "# A\n- Run `npm run build`\n- Entry `src/old.rs`\n").unwrap();
        fs::write(&f2, "# C\n- Run `npm run test`\n").unwrap();

        let items = vec![
            BatchFixItem {
                source_path: f1.display().to_string(),
                line_number: 2,
                new_line: "- Run `pnpm run build`".into(),
            },
            BatchFixItem {
                source_path: f1.display().to_string(),
                line_number: 3,
                new_line: "- Entry `src/new.rs`".into(),
            },
            BatchFixItem {
                source_path: f2.display().to_string(),
                line_number: 2,
                new_line: "- Run `pnpm run test`".into(),
            },
        ];

        let res = apply_line_replacements_in(
            &bak,
            root.to_str().unwrap(),
            "batch",
            "批量修复 3 处记忆漂移",
            &items,
            false,
        )
        .unwrap();
        assert_eq!(res.changed_files.len(), 2);
        assert_eq!(res.diffs.len(), 3);
        assert!(fs::read_to_string(&f1).unwrap().contains("pnpm run build"));
        assert!(fs::read_to_string(&f1).unwrap().contains("src/new.rs"));
        assert!(fs::read_to_string(&f2).unwrap().contains("pnpm run test"));

        // Single undo restores both files atomically
        undo_memory_edit_in(&bak, &res.undo_id.unwrap()).unwrap();
        assert!(fs::read_to_string(&f1).unwrap().contains("npm run build"));
        assert!(fs::read_to_string(&f1).unwrap().contains("src/old.rs"));
        assert!(fs::read_to_string(&f2).unwrap().contains("npm run test"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_lang_and_parses_ai_analysis_and_guided_rewrite_json() {
        assert_eq!(
            detect_text_lang("- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`."),
            "en"
        );
        assert_eq!(detect_text_lang("- 默认使用 pnpm 管理前端依赖。"), "zh");

        let raw_analysis = r#"```json
        {"zh_translation":"对应的 Web 端逻辑必须使用 TS/JS 编写并放置在 `flutter/web/js/src/` 目录下。","verdict":"outdated","analysis":"当前仓库中该路径已不存在，前端逻辑已迁移。","recommended_action":"rewrite","recommended_direction":"核实当前 Web 目录位置后更新路径，保留语言约束。"}
        ```"#;
        let analysis = parse_fact_analysis_json(
            "fact-en-1",
            "- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`.".into(),
            "en".into(),
            raw_analysis,
            "DeepSeek / deepseek-reasoner".into(),
            612,
        )
        .unwrap();
        assert_eq!(analysis.verdict, "outdated");
        assert_eq!(analysis.recommended_action, "rewrite");
        assert!(analysis.zh_translation.contains("flutter/web/js/src/"));

        let raw_draft = r#"{"replacement_line":"- The matching Web-side logic must be written in TypeScript under `web/src/`.","zh_preview":"对应的 Web 端逻辑必须使用 TypeScript 编写在 `web/src/` 目录下。","reason":"已按用户意见保留英文并将路径更新为 web/src/"}"#;
        let draft = parse_rewrite_draft_json(
            "fact-en-1",
            "- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`.".into(),
            raw_draft,
            "DeepSeek / deepseek-chat".into(),
            390,
        )
        .unwrap();
        assert!(draft.suggested_line.contains("web/src/"));
        assert!(draft.zh_preview.unwrap().contains("TypeScript"));
    }

    #[test]
    fn promote_memory_to_doc_inserts_under_existing_section_before_next_heading() {
        let root = std::env::temp_dir().join(format!(
            "cage_promote_section_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let bak = root.join(".bak");
        fs::create_dir_all(&bak).unwrap();
        let doc = root.join("AGENTS.md");
        fs::write(
            &doc,
            "# 规范\n\n## 项目关键记忆\n\n- 旧规则一\n\n## 发布流程\n\n- 使用 git tag\n",
        )
        .unwrap();

        let res = promote_memory_to_doc_in(
            &bak,
            root.to_str().unwrap(),
            "AGENTS.md",
            "新规则二",
            None,
            false,
        )
        .unwrap();
        let content = fs::read_to_string(&doc).unwrap();
        let idx_new = content.find("- 新规则二").expect("new bullet present");
        let idx_next = content.find("## 发布流程").expect("next heading present");
        assert!(
            idx_new < idx_next,
            "new bullet should be inserted inside ## 项目关键记忆 before ## 发布流程, got:\n{content}"
        );
        assert_eq!(res.diffs[0].line_number, 6);

        let _ = fs::remove_dir_all(&root);
    }
}
