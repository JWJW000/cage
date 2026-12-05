use crate::{CageError, Result};
use crate::guard::redact_secrets_in_text;
use crate::memory::{MemoryFact, ProjectMemoryDetail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};
use std::sync::{Mutex, OnceLock};

const MAX_GRAPH_CONFIG_BYTES: usize = 256 * 1024;
const MAX_GRAPH_SOURCE_BYTES: usize = 512_000;

/// Read a UTF-8 repository file strictly confined inside `root_canon` with no symlinked
/// components, `O_NOFOLLOW`, `is_file()` verification, and a hard byte cap.
fn read_confined_repo_text_capped(
    root_canon: &Path,
    rel_path: &str,
    max_bytes: usize,
) -> Option<String> {
    let rel = Path::new(rel_path);
    if rel.is_absolute() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    let mut cur = root_canon.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&cur).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes as u64 {
        return None;
    }
    let canon = fs::canonicalize(&cur).ok()?;
    if !canon.starts_with(root_canon) {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > max_bytes {
        return None;
    }
    String::from_utf8(bytes).ok()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeCommunity {
    pub id: String,
    pub label: String,
    pub file_count: usize,
    pub symbol_count: usize,
    pub cohesion: u8,
    pub internal_edges: usize,
    pub external_edges: usize,
    pub doc_fact_count: usize,
    pub top_files: Vec<String>,
    pub top_symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GodNode {
    pub path: String,
    pub community_id: String,
    pub community_label: String,
    pub in_degree: usize,
    pub out_degree: usize,
    pub doc_mentions: usize,
    pub symbols: Vec<String>,
    pub undocumented: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossCommunityBridge {
    pub from_file: String,
    pub to_file: String,
    pub from_community: String,
    pub to_community: String,
    pub relation: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineRationale {
    pub path: String,
    pub line_number: usize,
    pub tag: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EdgeConfidenceSummary {
    pub extracted: usize,
    pub inferred: usize,
    pub ambiguous: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchitectureInsights {
    pub files_parsed: usize,
    pub symbols_extracted: usize,
    pub import_edges_count: usize,
    pub communities: Vec<CodeCommunity>,
    pub god_nodes: Vec<GodNode>,
    pub undocumented_hubs: Vec<GodNode>,
    pub cross_bridges: Vec<CrossCommunityBridge>,
    pub inline_rationales: Vec<InlineRationale>,
    pub confidence_summary: EdgeConfidenceSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactNode {
    pub path: String,
    pub community_label: String,
    pub hop: u8,
    pub in_degree: usize,
    pub symbols: Vec<String>,
    pub via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactFactRef {
    pub id: String,
    pub title: String,
    pub status: String,
    pub source_label: String,
    pub line_number: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactReport {
    pub query: String,
    pub matched_files: Vec<String>,
    pub direct_dependents: Vec<ImpactNode>,
    pub transitive_dependents: Vec<ImpactNode>,
    pub direct_dependencies: Vec<ImpactNode>,
    pub affected_communities: Vec<String>,
    pub total_blast_radius: usize,
    pub risk_level: String,
    pub risk_reason: String,
    pub is_god_node: bool,
    pub related_facts: Vec<ImpactFactRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedFileImpact {
    pub path: String,
    pub git_status: String,
    pub community_label: String,
    pub is_god_node: bool,
    pub direct_dependents_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocGapHint {
    pub doc_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitDiffImpactReport {
    pub project_path: String,
    pub base_ref: String,
    pub changed_files: Vec<ChangedFileImpact>,
    pub direct_dependents: Vec<ImpactNode>,
    pub transitive_dependents: Vec<ImpactNode>,
    pub affected_communities: Vec<String>,
    pub total_blast_radius: usize,
    pub god_nodes_touched: usize,
    pub overall_risk_level: String,
    pub risk_summary: String,
    pub related_facts: Vec<ImpactFactRef>,
    pub stale_doc_hints: Vec<DocGapHint>,
}

#[derive(Debug, Clone)]
struct CodeGraphIndex {
    parsed_files: Vec<String>,
    config_files: Vec<String>,
    file_symbols: HashMap<String, Vec<String>>,
    forward_edges: HashMap<String, Vec<String>>,
    reverse_edges: HashMap<String, Vec<String>>,
    labels: BTreeMap<String, String>,
    in_deg: HashMap<String, usize>,
}

static CODE_GRAPH_CACHE: OnceLock<Mutex<HashMap<String, CodeGraphIndex>>> = OnceLock::new();

pub fn invalidate_code_graph_cache() {
    if let Ok(mut g) = CODE_GRAPH_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        g.clear();
    }
}

pub(crate) fn invalidate_code_graph_cache_for_key(key: &str) {
    if let Ok(mut g) = CODE_GRAPH_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        g.remove(key);
    }
}

/// Returns the cached `file_symbols` map (`rel_path -> Vec<symbol>`) for symbol-level memory grounding (FM-8).
pub(crate) fn lookup_cached_file_symbols(root: &Path) -> Option<HashMap<String, Vec<String>>> {
    let key = cache_key_for_root(root);
    CODE_GRAPH_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|g| g.get(&key).map(|idx| idx.file_symbols.clone()))
}

fn cache_key_for_root(root: &Path) -> String {
    fs::canonicalize(root)
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string()
}

#[derive(Debug, Clone)]
struct ParsedCodeFile {
    rel_path: String,
    symbols: Vec<String>,
    imports: Vec<String>,
}

const CODE_EXTS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "dart", "vue", "svelte", "java",
    "kt", "swift", "c", "h", "cpp", "hpp",
];

fn is_parsable_source_file(rel: &str) -> bool {
    let lc = rel.to_ascii_lowercase();
    let Some(ext) = rel.rsplit('.').next() else {
        return false;
    };
    if !CODE_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
        return false;
    }
    if lc.ends_with(".d.ts")
        || lc.ends_with(".min.js")
        || lc.ends_with(".pb.go")
        || lc.ends_with(".pb.rs")
        || lc.ends_with(".g.dart")
        || lc.ends_with(".freezed.dart")
        || lc.contains(".test.")
        || lc.contains(".spec.")
        || lc.contains("_test.")
        || lc.contains("bridge_generated")
        || lc.contains("generated_bridge")
    {
        return false;
    }
    for seg in lc.split('/') {
        if matches!(
            seg,
            "node_modules"
                | "target"
                | "dist"
                | "build"
                | "vendor"
                | "third_party"
                | "external"
                | "__tests__"
                | "fixtures"
                | "testdata"
                | "benches"
                | "migrations"
                | ".git"
                | ".venv"
                | "venv"
        ) {
            return false;
        }
    }
    true
}

fn module_seed_label(rel_path: &str) -> String {
    let segs: Vec<&str> = rel_path.split('/').collect();
    if segs.len() <= 1 {
        return "root".to_string();
    }
    // Preserve meaningful 2-segment module roots like `crates/cage-core`, `apps/desktop`, `flutter/lib`
    if segs.len() >= 3
        && matches!(
            segs[0],
            "crates" | "apps" | "packages" | "services" | "plugins" | "libs" | "modules" | "flutter"
        )
    {
        if segs.len() >= 4 && matches!(segs[2], "src" | "lib") && segs.len() >= 5 {
            return format!("{}/{}/{}", segs[0], segs[1], segs[3]);
        }
        return format!("{}/{}", segs[0], segs[1]);
    }
    if segs.len() >= 3 && matches!(segs[0], "src" | "lib" | "internal" | "pkg" | "cmd" | "core") {
        return format!("{}/{}", segs[0], segs[1]);
    }
    segs[0].to_string()
}

fn join_normalized(base_dir: &str, rel_spec: &str) -> String {
    let mut stack: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for part in rel_spec.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            p => stack.push(p),
        }
    }
    stack.join("/")
}

fn resolve_candidate(cand: &str, rel_set: &HashSet<String>) -> Option<String> {
    let clean = cand.trim_start_matches("./").trim_end_matches('/');
    if clean.is_empty() {
        return None;
    }
    if rel_set.contains(clean) {
        return Some(clean.to_string());
    }
    for sfx in [
        ".rs",
        "/mod.rs",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.jsx",
        ".py",
        "/__init__.py",
        ".dart",
        ".go",
        ".vue",
        ".svelte",
        ".java",
        ".kt",
        ".swift",
        ".h",
        ".hpp",
        ".c",
        ".cpp",
    ] {
        let trial = format!("{clean}{sfx}");
        if rel_set.contains(&trial) {
            return Some(trial);
        }
    }
    None
}

#[derive(Debug, Clone)]
struct TsPathAlias {
    config_dir: String,
    alias_prefix: String,
    target_prefix: String,
}

/// Discover Rust workspace member crates (`crate_ident -> relative_src_dir`) so cross-crate
/// imports like `use cage_core::memory;` resolve into deterministic dependency edges.
fn load_rust_workspace_crates(
    root_canon: &Path,
    rel_set: &HashSet<String>,
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut cargo_tomls: Vec<String> = rel_set
        .iter()
        .filter(|p| p.as_str() == "Cargo.toml" || p.ends_with("/Cargo.toml"))
        .cloned()
        .collect();
    cargo_tomls.sort();
    for rel in cargo_tomls.into_iter().take(48) {
        let Some(txt) = read_confined_repo_text_capped(root_canon, &rel, MAX_GRAPH_CONFIG_BYTES)
        else {
            continue;
        };
        let Ok(val) = txt.parse::<toml::Value>() else {
            continue;
        };
        let Some(pkg_name) = val
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
        else {
            continue;
        };
        let ident = pkg_name.replace('-', "_");
        let dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let src_dir = if dir.is_empty() {
            "src".to_string()
        } else {
            format!("{dir}/src")
        };
        if rel_set.iter().any(|p| p.starts_with(&format!("{src_dir}/"))) {
            map.insert(ident, src_dir);
        }
    }
    map
}

/// Lightly strip `//` and `/* */` comments from tsconfig.json so `serde_json` can parse `paths`.
fn strip_jsonc_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b as char);
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    // Remove simple trailing commas before `}` or `]`
    static TRAILING_COMMA_RE: OnceLock<Regex> = OnceLock::new();
    let re = TRAILING_COMMA_RE
        .get_or_init(|| Regex::new(r",(\s*[}\]])").expect("trailing comma regex"));
    re.replace_all(&out, "$1").into_owned()
}

fn load_tsconfig_aliases(root_canon: &Path, rel_set: &HashSet<String>) -> Vec<TsPathAlias> {
    let mut aliases = Vec::new();
    let mut configs: Vec<String> = rel_set
        .iter()
        .filter(|p| {
            p.as_str() == "tsconfig.json"
                || p.ends_with("/tsconfig.json")
                || p.as_str() == "jsconfig.json"
                || p.ends_with("/jsconfig.json")
        })
        .cloned()
        .collect();
    configs.sort();
    for rel in configs.into_iter().take(16) {
        let Some(raw) = read_confined_repo_text_capped(root_canon, &rel, MAX_GRAPH_CONFIG_BYTES)
        else {
            continue;
        };
        let cleaned = strip_jsonc_comments(&raw);
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
            continue;
        };
        let Some(opts) = v.get("compilerOptions") else {
            continue;
        };
        let config_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("").to_string();
        let base_url = opts.get("baseUrl").and_then(|b| b.as_str()).unwrap_or(".");
        let resolved_base = join_normalized(&config_dir, base_url);
        let Some(paths_obj) = opts.get("paths").and_then(|p| p.as_object()) else {
            continue;
        };
        for (alias_pat, targets) in paths_obj {
            let Some(first_target) = targets
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|t| t.as_str())
            else {
                continue;
            };
            let alias_prefix = alias_pat.trim_end_matches('*').to_string();
            let target_rel = first_target.trim_end_matches('*');
            let target_prefix = join_normalized(&resolved_base, target_rel);
            if !alias_prefix.is_empty() {
                aliases.push(TsPathAlias {
                    config_dir: config_dir.clone(),
                    alias_prefix,
                    target_prefix,
                });
            }
        }
    }
    aliases
}

/// Extract leading Rust module names from a `use` tail such as `{foo, bar::baz, qux as q};`
/// or `foo::bar;`.
fn extract_rust_use_segments(tail: &str) -> Vec<String> {
    let trimmed = tail.trim().trim_end_matches(';').trim();
    let mut out = Vec::new();
    if let Some(inner) = trimmed.strip_prefix('{') {
        let body = inner.split('}').next().unwrap_or(inner);
        for part in body.split(',') {
            let item = part.trim();
            if item.is_empty() || item == "self" || item == "*" {
                continue;
            }
            let first = item
                .split("::")
                .next()
                .unwrap_or("")
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            if !first.is_empty() {
                out.push(first.to_string());
            }
        }
    } else {
        let first = trimmed
            .split("::")
            .next()
            .unwrap_or("")
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        if !first.is_empty() && first != "self" && first != "*" {
            out.push(first.to_string());
        }
    }
    out
}

struct ParseCodeCtx<'a> {
    root_canon: &'a Path,
    rel_set: &'a HashSet<String>,
    go_dir_index: &'a HashMap<String, String>,
    rust_crates: &'a HashMap<String, String>,
    ts_aliases: &'a [TsPathAlias],
    java_suffix_index: &'a HashMap<String, String>,
    regexes: &'a ExtractRegexes,
}

fn parse_single_file(
    rel_path: &str,
    ctx: &ParseCodeCtx<'_>,
    rationales: &mut Vec<InlineRationale>,
) -> Option<ParsedCodeFile> {
    let rel_set = ctx.rel_set;
    let go_dir_index = ctx.go_dir_index;
    let rust_crates = ctx.rust_crates;
    let ts_aliases = ctx.ts_aliases;
    let java_suffix_index = ctx.java_suffix_index;
    let regexes = ctx.regexes;

    let raw = read_confined_repo_text_capped(ctx.root_canon, rel_path, MAX_GRAPH_SOURCE_BYTES)?;
    let slice: String = if raw.len() > 180_000 {
        raw.chars().take(180_000).collect()
    } else {
        raw
    };

    let ext = rel_path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let dir = rel_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let crate_src_root = rel_path
        .find("/src/")
        .map(|i| &rel_path[..i + 4])
        .unwrap_or(if rel_path.starts_with("src/") { "src" } else { dir });

    let mut symbols: Vec<String> = Vec::new();
    let mut seen_syms: HashSet<String> = HashSet::new();
    let mut imports: Vec<String> = Vec::new();
    let mut seen_imp: HashSet<String> = HashSet::new();

    let mut push_sym = |s: &str| {
        if s.len() >= 2 && s.len() <= 48 && seen_syms.insert(s.to_string()) && symbols.len() < 24 {
            symbols.push(s.to_string());
        }
    };
    let mut push_imp = |target: String| {
        if target != rel_path && seen_imp.insert(target.clone()) {
            imports.push(target);
        }
    };

    for (idx, line) in slice.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Inline developer rationale mining (# WHY:, // WHY:, // NOTE:, // INVARIANT:, // IMPORTANT:)
        if rationales.len() < 48 {
            if let Some(cap) = regexes.rationale.captures(trimmed) {
                let tag = cap.get(1).map(|m| m.as_str()).unwrap_or("NOTE").to_ascii_uppercase();
                let body = cap.get(2).map(|m| m.as_str().trim()).unwrap_or("");
                if body.chars().count() >= 10 {
                    let safe_body = redact_secrets_in_text(body);
                    let clean_body: String = safe_body.chars().take(180).collect();
                    rationales.push(InlineRationale {
                        path: rel_path.to_string(),
                        line_number: idx + 1,
                        tag,
                        text: clean_body,
                    });
                }
            }
        }

        match ext.as_str() {
            "rs" => {
                if let Some(cap) = regexes.rs_sym.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        push_sym(m.as_str());
                    }
                }
                if let Some(cap) = regexes.rs_mod.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        let name = m.as_str();
                        let cand1 = if dir.is_empty() {
                            name.to_string()
                        } else {
                            format!("{dir}/{name}")
                        };
                        if let Some(t) = resolve_candidate(&cand1, rel_set) {
                            push_imp(t);
                        }
                    }
                }
                if let Some(cap) = regexes.rs_use_crate_tail.captures(trimmed) {
                    if let Some(tail) = cap.get(1) {
                        for seg in extract_rust_use_segments(tail.as_str()) {
                            let cand = format!("{crate_src_root}/{seg}");
                            if let Some(t) = resolve_candidate(&cand, rel_set) {
                                push_imp(t);
                            }
                        }
                    }
                }
                if let Some(cap) = regexes.rs_use_super_tail.captures(trimmed) {
                    if let Some(tail) = cap.get(1) {
                        let parent_dir = dir.rsplit_once('/').map(|(p, _)| p).unwrap_or(dir);
                        for seg in extract_rust_use_segments(tail.as_str()) {
                            let cand1 = join_normalized(dir, &seg);
                            let cand2 = join_normalized(parent_dir, &seg);
                            if let Some(t) = resolve_candidate(&cand1, rel_set)
                                .or_else(|| resolve_candidate(&cand2, rel_set))
                            {
                                push_imp(t);
                            }
                        }
                    }
                }
                // Cross-crate workspace imports (`use cage_core::memory::...` or `use cage_core::{guard, cost};`)
                if let Some(cap) = regexes.rs_use_ext.captures(trimmed) {
                    if let (Some(c_ident), Some(tail)) = (cap.get(1), cap.get(2)) {
                        if let Some(ws_src) = rust_crates.get(c_ident.as_str()) {
                            let mut resolved_any = false;
                            for seg in extract_rust_use_segments(tail.as_str()) {
                                let cand = format!("{ws_src}/{seg}");
                                if let Some(t) = resolve_candidate(&cand, rel_set) {
                                    push_imp(t);
                                    resolved_any = true;
                                }
                            }
                            if !resolved_any {
                                if let Some(lib_rs) = resolve_candidate(&format!("{ws_src}/lib.rs"), rel_set) {
                                    push_imp(lib_rs);
                                }
                            }
                        }
                    }
                }
                // Inline qualified path calls like `crate::memory_graph::...` or `cage_core::guard::...`
                for cap in regexes.rs_qual_call.captures_iter(trimmed) {
                    let Some(prefix) = cap.get(1).map(|m| m.as_str()) else {
                        continue;
                    };
                    let Some(seg) = cap.get(2).map(|m| m.as_str()) else {
                        continue;
                    };
                    if prefix == "crate" {
                        let cand = format!("{crate_src_root}/{seg}");
                        if let Some(t) = resolve_candidate(&cand, rel_set) {
                            push_imp(t);
                        }
                    } else if let Some(ws_src) = rust_crates.get(prefix) {
                        let cand = format!("{ws_src}/{seg}");
                        if let Some(t) = resolve_candidate(&cand, rel_set) {
                            push_imp(t);
                        }
                    }
                }
            }
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "vue" | "svelte" => {
                if let Some(cap) = regexes.ts_sym.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        push_sym(m.as_str());
                    }
                }
                if let Some(cap) = regexes.ts_import.captures(trimmed) {
                    if let Some(m) = cap.get(1).or_else(|| cap.get(2)) {
                        let spec = m.as_str();
                        if spec.starts_with('.') {
                            let joined = join_normalized(dir, spec);
                            if let Some(t) = resolve_candidate(&joined, rel_set) {
                                push_imp(t);
                            }
                        } else {
                            let mut matched_alias = false;
                            for alias in ts_aliases {
                                if !alias.config_dir.is_empty()
                                    && !rel_path.starts_with(&format!("{}/", alias.config_dir))
                                {
                                    continue;
                                }
                                if let Some(rest) = spec.strip_prefix(&alias.alias_prefix) {
                                    let joined = join_normalized(&alias.target_prefix, rest);
                                    if let Some(t) = resolve_candidate(&joined, rel_set) {
                                        push_imp(t);
                                        matched_alias = true;
                                        break;
                                    }
                                }
                            }
                            if !matched_alias {
                                if let Some(rest) = spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/")) {
                                    let cand = format!("{crate_src_root}/{rest}");
                                    if let Some(t) = resolve_candidate(&cand, rel_set)
                                        .or_else(|| resolve_candidate(&format!("src/{rest}"), rel_set))
                                        .or_else(|| resolve_candidate(rest, rel_set))
                                    {
                                        push_imp(t);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "py" => {
                if !line.starts_with(' ') && !line.starts_with('\t') {
                    if let Some(cap) = regexes.py_sym.captures(trimmed) {
                        if let Some(m) = cap.get(1) {
                            let name = m.as_str();
                            if !name.starts_with('_') {
                                push_sym(name);
                            }
                        }
                    }
                }
                if let Some(cap) = regexes.py_from.captures(trimmed) {
                    let dots = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let modpath = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    if !dots.is_empty() {
                        let up_levels = dots.len().saturating_sub(1);
                        let mut base = dir.to_string();
                        for _ in 0..up_levels {
                            base = base.rsplit_once('/').map(|(p, _)| p.to_string()).unwrap_or_default();
                        }
                        let sub = modpath.replace('.', "/");
                        let joined = join_normalized(&base, &sub);
                        if let Some(t) = resolve_candidate(&joined, rel_set) {
                            push_imp(t);
                        }
                    } else if !modpath.is_empty() {
                        let sub = modpath.replace('.', "/");
                        if let Some(t) = resolve_candidate(&sub, rel_set)
                            .or_else(|| resolve_candidate(&format!("src/{sub}"), rel_set))
                            .or_else(|| resolve_candidate(&format!("backend/{sub}"), rel_set))
                        {
                            push_imp(t);
                        }
                    }
                } else if let Some(cap) = regexes.py_import.captures(trimmed) {
                    if let Some(mods) = cap.get(1) {
                        for part in mods.as_str().split(',') {
                            let modname = part
                                .split_whitespace()
                                .next()
                                .unwrap_or("");
                            if modname.is_empty() {
                                continue;
                            }
                            let sub = modname.replace('.', "/");
                            if let Some(t) = resolve_candidate(&sub, rel_set)
                                .or_else(|| resolve_candidate(&format!("src/{sub}"), rel_set))
                                .or_else(|| resolve_candidate(&format!("backend/{sub}"), rel_set))
                            {
                                push_imp(t);
                            }
                        }
                    }
                }
            }
            "go" => {
                if let Some(cap) = regexes.go_sym.captures(trimmed) {
                    if let Some(m) = cap.get(1).or_else(|| cap.get(2)) {
                        push_sym(m.as_str());
                    }
                }
                if let Some(cap) = regexes.go_import.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        let pkg = m.as_str();
                        for (gdir, rep_file) in go_dir_index {
                            if pkg.ends_with(gdir) && rep_file != rel_path {
                                push_imp(rep_file.clone());
                                break;
                            }
                        }
                    }
                }
            }
            "dart" => {
                if let Some(cap) = regexes.dart_sym.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        push_sym(m.as_str());
                    }
                }
                if let Some(cap) = regexes.dart_import.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        let spec = m.as_str();
                        if !spec.starts_with("dart:") {
                            if let Some(rest) = spec.strip_prefix("package:") {
                                if let Some((_, sub)) = rest.split_once('/') {
                                    if let Some(t) = resolve_candidate(&format!("flutter/lib/{sub}"), rel_set)
                                        .or_else(|| resolve_candidate(&format!("lib/{sub}"), rel_set))
                                    {
                                        push_imp(t);
                                    }
                                }
                            } else {
                                let joined = join_normalized(dir, spec);
                                if let Some(t) = resolve_candidate(&joined, rel_set) {
                                    push_imp(t);
                                }
                            }
                        }
                    }
                }
            }
            "c" | "h" | "cpp" | "hpp" => {
                if let Some(cap) = regexes.generic_sym.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        push_sym(m.as_str());
                    }
                }
                if let Some(cap) = regexes.c_include.captures(trimmed) {
                    if let Some(inc) = cap.get(1) {
                        let spec = inc.as_str();
                        let joined = join_normalized(dir, spec);
                        if let Some(t) = resolve_candidate(&joined, rel_set)
                            .or_else(|| resolve_candidate(&format!("include/{spec}"), rel_set))
                            .or_else(|| resolve_candidate(&format!("src/{spec}"), rel_set))
                            .or_else(|| resolve_candidate(spec, rel_set))
                        {
                            push_imp(t);
                        }
                    }
                }
            }
            "java" | "kt" => {
                if let Some(cap) = regexes.generic_sym.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        push_sym(m.as_str());
                    }
                }
                if let Some(cap) = regexes.java_import.captures(trimmed) {
                    if let Some(fqn) = cap.get(1) {
                        let path_suffix = fqn.as_str().replace('.', "/");
                        if let Some(hit) = java_suffix_index.get(&path_suffix) {
                            push_imp(hit.clone());
                        }
                    }
                }
            }
            _ => {
                if let Some(cap) = regexes.generic_sym.captures(trimmed) {
                    if let Some(m) = cap.get(1) {
                        push_sym(m.as_str());
                    }
                }
            }
        }
    }

    Some(ParsedCodeFile {
        rel_path: rel_path.to_string(),
        symbols,
        imports,
    })
}

struct ExtractRegexes {
    rationale: Regex,
    rs_sym: Regex,
    rs_mod: Regex,
    rs_use_crate_tail: Regex,
    rs_use_super_tail: Regex,
    rs_use_ext: Regex,
    rs_qual_call: Regex,
    ts_sym: Regex,
    ts_import: Regex,
    py_sym: Regex,
    py_from: Regex,
    py_import: Regex,
    go_sym: Regex,
    go_import: Regex,
    dart_sym: Regex,
    dart_import: Regex,
    c_include: Regex,
    java_import: Regex,
    generic_sym: Regex,
}

static EXTRACT_REGEXES: OnceLock<ExtractRegexes> = OnceLock::new();

fn extract_regexes() -> &'static ExtractRegexes {
    EXTRACT_REGEXES.get_or_init(ExtractRegexes::new)
}

impl ExtractRegexes {
    fn new() -> Self {
        Self {
            rationale: Regex::new(
                r"(?i)(?://|#|/\*)\s*(WHY|NOTE|INVARIANT|IMPORTANT|HACK|SAFETY)\s*:\s*(.+)",
            )
            .expect("rationale regex"),
            rs_sym: Regex::new(
                r"^pub(?:\(crate\))?\s+(?:async\s+)?(?:fn|struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)",
            )
            .expect("rs_sym"),
            rs_mod: Regex::new(r"^(?:pub(?:\([^)]+\))?\s+)?mod\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;")
                .expect("rs_mod"),
            rs_use_crate_tail: Regex::new(r"^(?:pub(?:\([^)]+\))?\s+)?use\s+crate::(.+)")
                .expect("rs_use_crate_tail"),
            rs_use_super_tail: Regex::new(r"^(?:pub(?:\([^)]+\))?\s+)?use\s+super::(.+)")
                .expect("rs_use_super_tail"),
            rs_use_ext: Regex::new(
                r"^(?:pub(?:\([^)]+\))?\s+)?use\s+([a-zA-Z_][a-zA-Z0-9_]*)::(.+)",
            )
            .expect("rs_use_ext"),
            rs_qual_call: Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_]*)::([a-z_][a-z0-9_]*)::")
                .expect("rs_qual_call"),
            ts_sym: Regex::new(
                r"^export\s+(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|const|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
            )
            .expect("ts_sym"),
            ts_import: Regex::new(
                r#"(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"#,
            )
            .expect("ts_import"),
            py_sym: Regex::new(r"^(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)")
                .expect("py_sym"),
            py_from: Regex::new(r"^from\s+(\.*)([A-Za-z0-9_.]*)\s+import\s+")
                .expect("py_from"),
            py_import: Regex::new(r"^import\s+([A-Za-z0-9_.,\s]+)")
                .expect("py_import"),
            go_sym: Regex::new(
                r"^(?:func\s+(?:\([^)]+\)\s*)?([A-Z][A-Za-z0-9_]*)|type\s+([A-Z][A-Za-z0-9_]*)\s+(?:struct|interface))",
            )
            .expect("go_sym"),
            go_import: Regex::new(r#"^[\s]*(?:[A-Za-z0-9_.]+\s+)?"([A-Za-z0-9_.\-/]+/[A-Za-z0-9_.\-/]+)""#)
                .expect("go_import"),
            dart_sym: Regex::new(
                r"^(?:abstract\s+)?(?:class|mixin|enum|extension)\s+([A-Za-z_][A-Za-z0-9_]*)",
            )
            .expect("dart_sym"),
            dart_import: Regex::new(r#"^import\s+['"]([^'"]+)['"]"#).expect("dart_import"),
            c_include: Regex::new(r#"^#include\s+"([^"]+)""#).expect("c_include"),
            java_import: Regex::new(r"^import\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;?")
                .expect("java_import"),
            generic_sym: Regex::new(
                r"^(?:public\s+|internal\s+|open\s+|export\s+)?(?:final\s+|abstract\s+|data\s+)?(?:class|struct|interface|protocol|actor|enum|func|fun|def)\s+([A-Za-z_][A-Za-z0-9_]*)",
            )
            .expect("generic_sym"),
        }
    }
}

/// Graphify-style local deterministic pipeline:
/// detect -> extract (symbols, imports, WHY/NOTE rationales) -> cluster (Label Propagation) -> analyze (God Nodes, bridges, doc blind spots).
pub fn analyze_code_architecture(
    root: &Path,
    rel_paths: &HashSet<String>,
    facts: &[MemoryFact],
) -> Option<ArchitectureInsights> {
    analyze_code_architecture_inner(root, rel_paths, &HashSet::new(), facts, true).map(|(a, _)| a)
}

fn analyze_code_architecture_inner(
    root: &Path,
    rel_paths: &HashSet<String>,
    virtual_targets: &HashSet<String>,
    facts: &[MemoryFact],
    update_cache: bool,
) -> Option<(ArchitectureInsights, CodeGraphIndex)> {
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

    // Map Go package directories & Java/Kotlin suffixes (including virtual deleted/renamed targets)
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
    for rel in candidates {
        if let Some(pf) = parse_single_file(rel, &parse_ctx, &mut rationales) {
            parsed_files.push(pf);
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

    // Count memory-fact mentions per file and per community prefix
    let mut file_doc_mentions: HashMap<String, usize> = HashMap::new();
    let mut comm_doc_facts: HashMap<String, HashSet<String>> = HashMap::new();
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
        // Also check direct community label or symbol mentions in fact prose
        let detail_lc = fact.detail.to_ascii_lowercase();
        for (p, c) in &labels {
            if detail_lc.contains(&c.to_ascii_lowercase()) {
                comm_doc_facts.entry(c.clone()).or_default().insert(fact.id.clone());
            }
            if let Some(syms) = file_symbols.get(p) {
                if syms.iter().any(|s| s.len() >= 6 && fact.detail.contains(s.as_str())) {
                    *file_doc_mentions.entry(p.clone()).or_insert(0) += 1;
                    comm_doc_facts.entry(c.clone()).or_default().insert(fact.id.clone());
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
    let idx_entry = CodeGraphIndex {
        parsed_files: parsed_files.iter().map(|f| f.rel_path.clone()).collect(),
        config_files,
        file_symbols,
        forward_edges,
        reverse_edges,
        labels,
        in_deg,
    };
    if update_cache {
        if let Ok(mut g) = CODE_GRAPH_CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
        {
            g.insert(cache_key_for_root(root), idx_entry.clone());
        }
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

type GitChangedEntry = (String, String, Option<String>);

fn collect_git_changed_files(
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
    // Invalidate BOTH this project's detail cache and code-graph cache so warm `MEMORY_DETAIL_CACHE`
    // never skips `analyze_code_architecture` and causes a spurious NotFound crash (FM-6).
    let target_root = Path::new(project_path);
    let target_key = cache_key_for_root(target_root);
    crate::memory::invalidate_project_memory_cache(&target_key);
    let detail = crate::memory::inspect_project_memory(project_path)?;
    if detail.summary.is_global {
        return Err(CageError::SafetyBlocked(
            "全局记忆没有单一 Git 仓库，请选择具体项目后再体检改动影响".into(),
        ));
    }
    let root = Path::new(&detail.summary.path);
    let (label_ref, raw_changed) = collect_git_changed_files(root, base_ref, staged_only)?;
    if raw_changed.is_empty() {
        let empty_msg = if staged_only {
            "当前 Git 暂存区无改动"
        } else {
            "当前工作区无未提交改动"
        };
        return Ok(GitDiffImpactReport {
            project_path: detail.summary.path.clone(),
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
        });
    }

    let key = cache_key_for_root(root);
    let base_index = CODE_GRAPH_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|g| g.get(&key).cloned())
        .ok_or_else(|| CageError::NotFound("当前项目未解析到可分析的源代码拓扑图".into()))?;

    // Include deleted (`D`) and renamed (`R` old_path) source files as virtual targets so
    // deleting or renaming a God Node still surfaces every surviving importer and blast radius.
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
    let changed_lower: Vec<String> = changed_files
        .iter()
        .map(|c| c.path.to_ascii_lowercase())
        .collect();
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
            && changed_files.iter().take(12).any(|c| {
                c.path
                    .rsplit('/')
                    .next()
                    .filter(|b| b.len() >= 6)
                    .map(|b| text_lc.contains(&b.to_ascii_lowercase()))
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
        project_path: detail.summary.path,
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
        report.base_ref,
        report.overall_risk_level.to_ascii_uppercase(),
        report.risk_summary,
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
                cf.git_status, cf.path, cf.direct_dependents_count
            ));
        }
    }
    if !report.direct_dependents.is_empty() {
        md.push_str("\n#### 1 跳直接波及文件\n");
        for d in report.direct_dependents.iter().take(15) {
            md.push_str(&format!("- `{}`\n", d.path));
        }
    }
    if !report.stale_doc_hints.is_empty() {
        md.push_str("\n#### 文档与记忆同步提示\n");
        for h in &report.stale_doc_hints {
            md.push_str(&format!("- `{}` · {}\n", h.doc_path, h.reason));
        }
    }
    md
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
    out.push_str(&format!("# {} · 项目知识图谱报告\n\n", detail.summary.name));
    out.push_str(&format!(
        "- 仓库路径：`{}`\n- 可信度评分：**{} / 100**（已核验 {} · 疑似幻觉 {} · 冲突 {} · 疑似过期 {}）\n",
        detail.summary.path,
        detail.summary.trust_score,
        detail.summary.verified_count,
        detail.summary.hallucinated_count,
        detail.summary.conflict_count,
        detail.summary.stale_count,
    ));
    if !detail.truth_anchor.tech_stack.is_empty() {
        out.push_str(&format!(
            "- 技术栈：{}\n",
            detail.truth_anchor.tech_stack.join(" / ")
        ));
    }
    if let Some(ref pm) = detail.truth_anchor.package_manager {
        out.push_str(&format!("- 包管理器：`{pm}`\n"));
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
                    g.symbols.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
                };
                out.push_str(&format!(
                    "| `{}` | `{}` | {} | {} | {} | `{}` |\n",
                    g.path, g.community_label, g.in_degree, g.out_degree, g.doc_mentions, syms
                ));
            }
            out.push('\n');
        }

        if !arch.undocumented_hubs.is_empty() {
            out.push_str("## 记忆盲区（高依赖但零文档覆盖）\n\n");
            for g in &arch.undocumented_hubs {
                out.push_str(&format!(
                    "- `{}`（所属 `{}`，被 {} 个模块依赖，但当前记忆文档零提及）\n",
                    g.path, g.community_label, g.in_degree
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
                    .map(|f| format!("`{f}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "| `{}` | {} | {} | {}% | {} | {} |\n",
                    c.label, c.file_count, c.symbol_count, c.cohesion, c.doc_fact_count, topf
                ));
            }
            out.push('\n');
        }

        if !arch.cross_bridges.is_empty() {
            out.push_str("## 跨社区桥接依赖\n\n");
            for b in &arch.cross_bridges {
                out.push_str(&format!(
                    "- `{}` (`{}`) → `{}` (`{}`) `[{}]`\n",
                    b.from_file, b.from_community, b.to_file, b.to_community, b.confidence
                ));
            }
            out.push('\n');
        }

        if !arch.inline_rationales.is_empty() {
            out.push_str("## 代码内联设计注释（WHY / NOTE）\n\n");
            for r in arch.inline_rationales.iter().take(16) {
                out.push_str(&format!(
                    "- `[{}]` `{}` L{}：{}\n",
                    r.tag,
                    r.path,
                    r.line_number,
                    redact_secrets_in_text(&r.text)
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
                f.confidence,
                redact_secrets_in_text(&f.title),
                f.source_label,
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
                    f.status,
                    f.source_label,
                    ln,
                    redact_secrets_in_text(&f.evidence)
                ));
            }
            out.push('\n');
        }
    }

    redact_secrets_in_text(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn extracts_code_imports_clusters_and_god_nodes_deterministically() {
        let root = std::env::temp_dir().join(format!("cage_graphify_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src/core")).unwrap();
        fs::create_dir_all(root.join("src/ui")).unwrap();

        let files = [
            (
                "src/core/types.ts",
                "// WHY: Shared canonical schema for all modules\nexport interface UserProfile { id: string; }\nexport type Role = 'admin' | 'user';\n",
            ),
            (
                "src/core/store.ts",
                "import { UserProfile } from './types';\nexport function loadProfile(): UserProfile { return { id: '1' }; }\n",
            ),
            (
                "src/ui/Header.tsx",
                "import { UserProfile } from '../core/types';\nimport { loadProfile } from '../core/store';\nexport function Header() { return loadProfile(); }\n",
            ),
            (
                "src/ui/Sidebar.tsx",
                "import { UserProfile } from '../core/types';\nexport function Sidebar() { return null; }\n",
            ),
        ];

        let mut rel_paths = HashSet::new();
        for (rel, body) in files {
            let full = root.join(rel);
            let mut f = fs::File::create(&full).unwrap();
            f.write_all(body.as_bytes()).unwrap();
            rel_paths.insert(rel.to_string());
        }

        let insights = analyze_code_architecture(&root, &rel_paths, &[]).expect("architecture insights");
        assert_eq!(insights.files_parsed, 4);
        assert!(insights.symbols_extracted >= 4);
        assert!(insights.import_edges_count >= 4);
        assert_eq!(insights.god_nodes[0].path, "src/core/types.ts");
        assert_eq!(insights.god_nodes[0].in_degree, 3);
        assert!(insights.god_nodes[0].undocumented);
        assert_eq!(insights.inline_rationales.len(), 1);
        assert_eq!(insights.inline_rationales[0].tag, "WHY");
        assert!(!insights.communities.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_rust_grouped_workspace_imports_tsconfig_aliases_and_multihop_impact() {
        let root = std::env::temp_dir().join(format!(
            "cage_graphify_ws_impact_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/core-lib/src")).unwrap();
        fs::create_dir_all(root.join("crates/cli-app/src")).unwrap();
        fs::create_dir_all(root.join("web/src/core")).unwrap();
        fs::create_dir_all(root.join("web/src/pages")).unwrap();

        let files = [
            (
                "crates/core-lib/Cargo.toml",
                "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/core-lib/src/lib.rs",
                "pub mod schema;\npub mod engine;\n",
            ),
            (
                "crates/core-lib/src/schema.rs",
                "pub struct CanonicalConfig { pub enabled: bool }\n",
            ),
            (
                "crates/core-lib/src/engine.rs",
                "use crate::{schema};\npub fn run_engine(_c: schema::CanonicalConfig) {}\n",
            ),
            (
                "crates/cli-app/Cargo.toml",
                "[package]\nname = \"cli-app\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/cli-app/src/main.rs",
                "use core_lib::{engine};\npub fn main_entry() { engine::run_engine(core_lib::schema::CanonicalConfig { enabled: true }); }\n",
            ),
            (
                "web/tsconfig.json",
                "{\n  // path alias\n  \"compilerOptions\": {\n    \"baseUrl\": \".\",\n    \"paths\": { \"@core/*\": [\"src/core/*\"] },\n  }\n}\n",
            ),
            (
                "web/src/core/api.ts",
                "export function fetchStatus() { return true; }\n",
            ),
            (
                "web/src/pages/Home.tsx",
                "import { fetchStatus } from '@core/api';\nexport function Home() { return fetchStatus(); }\n",
            ),
            (
                "AGENTS.md",
                "# Rules\n- Always update `crates/core-lib/src/schema.rs` carefully.\n",
            ),
        ];

        for (rel, body) in files {
            let full = root.join(rel);
            let mut f = fs::File::create(&full).unwrap();
            f.write_all(body.as_bytes()).unwrap();
        }

        let report =
            trace_code_impact(&root.display().to_string(), "CanonicalConfig").expect("impact report");
        assert_eq!(report.matched_files, vec!["crates/core-lib/src/schema.rs"]);
        assert!(
            report
                .direct_dependents
                .iter()
                .any(|n| n.path == "crates/core-lib/src/engine.rs"),
            "engine.rs should directly depend on schema.rs via grouped use crate::{{schema}}"
        );
        assert!(
            report
                .direct_dependents
                .iter()
                .any(|n| n.path == "crates/cli-app/src/main.rs")
                || report
                    .transitive_dependents
                    .iter()
                    .any(|n| n.path == "crates/cli-app/src/main.rs"),
            "cli-app/src/main.rs should depend on schema.rs via workspace crate import"
        );
        assert!(
            !report.related_facts.is_empty(),
            "should link AGENTS.md fact mentioning schema.rs"
        );

        let web_report =
            trace_code_impact(&root.display().to_string(), "web/src/core/api.ts").expect("web impact");
        assert!(
            web_report
                .direct_dependents
                .iter()
                .any(|n| n.path == "web/src/pages/Home.tsx"),
            "Home.tsx should resolve @core/api via tsconfig.json paths"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn analyzes_uncommitted_git_diff_blast_radius_and_stale_doc_hints() {
        let root = std::env::temp_dir().join(format!("cage_git_diff_impact_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("AGENTS.md"),
            "# Rules\n- Keep `src/core.rs` stable.\n",
        )
        .unwrap();
        fs::write(root.join("src/core.rs"), "pub fn core_api() -> u32 { 1 }\n").unwrap();
        fs::write(
            root.join("src/svc.rs"),
            "use crate::core;\npub fn svc() -> u32 { core::core_api() }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/cli.rs"),
            "use crate::svc;\npub fn run() -> u32 { svc::svc() }\n",
        )
        .unwrap();

        let git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        // Warm `MEMORY_DETAIL_CACHE` first, then modify `src/core.rs` without touching AGENTS.md:
        // Previously this crashed with NotFound because CODE_GRAPH_CACHE was evicted without evicting MEMORY_DETAIL_CACHE (FM-6)!
        let _ = crate::memory::inspect_project_memory(&root.display().to_string()).unwrap();
        fs::write(root.join("src/core.rs"), "pub fn core_api() -> u32 { 2 }\n").unwrap();

        let diff_rep = analyze_git_diff_impact(&root.display().to_string(), None).unwrap();
        assert_eq!(diff_rep.changed_files.len(), 1);
        assert_eq!(diff_rep.changed_files[0].path, "src/core.rs");
        assert!(diff_rep.direct_dependents.iter().any(|n| n.path == "src/svc.rs"));
        assert!(diff_rep.transitive_dependents.iter().any(|n| n.path == "src/cli.rs"));
        assert!(!diff_rep.related_facts.is_empty());
        assert!(diff_rep.stale_doc_hints.iter().any(|h| h.doc_path == "AGENTS.md"));

        // Staged rename of `src/core.rs` -> `src/engine.rs`: AGENTS.md still cites `src/core.rs`, so broken-ref hint MUST mention `src/core.rs` (old_path), not `src/engine.rs`!
        git(&["mv", "src/core.rs", "src/engine.rs"]);
        let staged_rep =
            analyze_git_diff_impact_with_options(&root.display().to_string(), None, true).unwrap();
        assert!(
            staged_rep
                .stale_doc_hints
                .iter()
                .any(|h| h.reason.contains("src/core.rs")),
            "expected broken-ref hint for renamed old_path src/core.rs, got: {:?}",
            staged_rep.stale_doc_hints
        );
        // Finding 7: renamed src/core.rs -> src/engine.rs must STILL surface surviving importers src/svc.rs & src/cli.rs!
        assert!(
            staged_rep.direct_dependents.iter().any(|n| n.path == "src/svc.rs"),
            "renamed old_path src/core.rs must preserve direct dependent src/svc.rs: {:?}",
            staged_rep.direct_dependents
        );
        assert!(
            staged_rep.transitive_dependents.iter().any(|n| n.path == "src/cli.rs"),
            "renamed old_path src/core.rs must preserve transitive dependent src/cli.rs: {:?}",
            staged_rep.transitive_dependents
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase7_hardens_graph_symlink_reads_dlp_and_deleted_god_node_impact() {
        let base = std::env::temp_dir().join(format!("cage_graph_p7_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("repo");
        let outside = base.join("outside");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let fake_sk = format!("{}{}", "sk-ant-api03-", "GraphRationaleLeak9876543210abc");
        fs::write(
            root.join("src/types.ts"),
            format!("// WHY: keep token {fake_sk} isolated in vault\nexport interface User {{ id: string }}\n"),
        )
        .unwrap();
        for i in 1..=5 {
            fs::write(
                root.join(format!("src/mod{i}.ts")),
                "import { User } from './types';\nexport const u: User = { id: '1' };\n",
            )
            .unwrap();
        }
        fs::write(
            root.join("CLAUDE.local.md"),
            format!("# Local Notes\n- Local debug key is {fake_sk}\n"),
        )
        .unwrap();

        // Finding 4: symlinked source/config file outside repo MUST be ignored without reading
        #[cfg(unix)]
        {
            let ext_secret = outside.join("secret.py");
            fs::write(&ext_secret, "# WHY: external host secret LEAK_ME_OUTSIDE_REPO\ndef leak_fn(): pass\n").unwrap();
            std::os::unix::fs::symlink(&ext_secret, root.join("src/escape.py")).unwrap();
        }

        let git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        // Findings 4 & 6: symlinked external file excluded & GRAPH_REPORT.md redacts secrets from comments + local docs
        let detail = crate::memory::inspect_project_memory(&root.display().to_string()).unwrap();
        let md = render_graph_report_markdown(&detail);
        assert!(
            !md.contains("LEAK_ME_OUTSIDE_REPO"),
            "symlinked external source leaked into GRAPH_REPORT.md"
        );
        assert!(
            !md.contains("GraphRationaleLeak9876543210abc"),
            "raw secret leaked into GRAPH_REPORT.md:\n{md}"
        );

        // Finding 7: deleting a God Node (`git rm src/types.ts`) MUST still report all 5 direct dependents & god_nodes_touched >= 1!
        git(&["rm", "-q", "src/types.ts"]);
        let del_rep = analyze_git_diff_impact_with_options(&root.display().to_string(), None, true).unwrap();
        assert_eq!(del_rep.direct_dependents.len(), 5, "deleted God Node lost dependents: {del_rep:?}");
        assert!(del_rep.god_nodes_touched >= 1, "deleted God Node must count as god_nodes_touched: {del_rep:?}");
        assert!(
            del_rep.overall_risk_level == "high" || del_rep.overall_risk_level == "medium",
            "deleted God Node must not report low risk: {del_rep:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
