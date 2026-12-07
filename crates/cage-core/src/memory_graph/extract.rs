use super::{
    read_confined_repo_text_capped, InlineRationale, MAX_GRAPH_CONFIG_BYTES,
    MAX_GRAPH_SOURCE_BYTES,
};
use crate::guard::redact_secrets_in_text;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub(super) struct ParsedCodeFile {
    pub(super) rel_path: String,
    pub(super) symbols: Vec<String>,
    pub(super) imports: Vec<String>,
}

const CODE_EXTS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "dart", "vue", "svelte", "java",
    "kt", "swift", "c", "h", "cpp", "hpp",
];

pub(super) fn is_parsable_source_file(rel: &str) -> bool {
    let fname = rel.rsplit('/').next().unwrap_or(rel);
    let Some((stem, ext)) = fname.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || !CODE_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
        return false;
    }
    let lc = rel.to_ascii_lowercase();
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

pub(super) fn module_seed_label(rel_path: &str) -> String {
    let segs: Vec<&str> = rel_path.split('/').collect();
    if segs.len() <= 1 {
        return "root".to_string();
    }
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
pub(super) struct TsPathAlias {
    config_dir: String,
    alias_prefix: String,
    target_prefix: String,
}

/// Discover Rust workspace member crates (`crate_ident -> relative_src_dir`) so cross-crate
/// imports like `use cage_core::memory;` resolve into deterministic dependency edges.
pub(super) fn load_rust_workspace_crates(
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
        let src_prefix = format!("{src_dir}/");
        if rel_set.iter().any(|p| p.starts_with(&src_prefix)) {
            map.insert(ident, src_dir);
        }
    }
    map
}

/// Lightly strip `//` and `/* */` comments from tsconfig.json so `serde_json` can parse `paths`.
pub(crate) fn strip_jsonc_comments(raw: &str) -> String {
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b);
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
            out.push(b'"');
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
        out.push(b);
        i += 1;
    }
    let mut result = Vec::with_capacity(out.len());
    let mut j = 0usize;
    let mut r_in_str = false;
    let mut r_escape = false;
    while j < out.len() {
        let b = out[j];
        if r_in_str {
            result.push(b);
            if r_escape {
                r_escape = false;
            } else if b == b'\\' {
                r_escape = true;
            } else if b == b'"' {
                r_in_str = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            r_in_str = true;
            result.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < out.len() && matches!(out[k], b' ' | b'\t' | b'\r' | b'\n') {
                k += 1;
            }
            if k < out.len() && matches!(out[k], b'}' | b']') {
                j += 1;
                continue;
            }
        }
        result.push(b);
        j += 1;
    }
    String::from_utf8(result)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

pub(super) fn load_tsconfig_aliases(root_canon: &Path, rel_set: &HashSet<String>) -> Vec<TsPathAlias> {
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

/// Extract leading Rust module names from a `use` tail such as `{foo::{a, b}, bar::baz, qux as q};`
/// or `foo::bar;`.
fn extract_rust_use_segments(tail: &str) -> Vec<String> {
    let trimmed = tail.trim().trim_end_matches(';').trim();
    let mut out = Vec::new();
    if let Some(inner) = trimmed.strip_prefix('{') {
        let mut depth = 1usize;
        let mut start = 0usize;
        let mut items: Vec<&str> = Vec::new();
        for (idx, ch) in inner.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        items.push(&inner[start..idx]);
                        start = inner.len();
                        break;
                    }
                }
                ',' if depth == 1 => {
                    items.push(&inner[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
        if depth > 0 && start < inner.len() {
            items.push(&inner[start..]);
        }
        for part in items {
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
            if !first.is_empty() && first != "self" && first != "*" {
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

pub(super) struct ParseCodeCtx<'a> {
    pub(super) root_canon: &'a Path,
    pub(super) rel_set: &'a HashSet<String>,
    pub(super) go_dir_index: &'a HashMap<String, String>,
    pub(super) rust_crates: &'a HashMap<String, String>,
    pub(super) ts_aliases: &'a [TsPathAlias],
    pub(super) java_suffix_index: &'a HashMap<String, String>,
    pub(super) regexes: &'a ExtractRegexes,
}

pub(super) fn parse_single_file(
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

    let mut pending_rs_use = String::new();
    let mut pending_rs_use_lines = 0usize;
    for (idx, line) in slice.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if rationales.len() < 48
            && trimmed.contains(':')
            && (trimmed.contains("//") || trimmed.contains('#') || trimmed.contains("/*"))
        {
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
                if trimmed.starts_with("pub") {
                    if let Some(cap) = regexes.rs_sym.captures(trimmed) {
                        if let Some(m) = cap.get(1) {
                            push_sym(m.as_str());
                        }
                    }
                }
                if trimmed.contains("mod ") && trimmed.contains(';') {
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
                }
                let has_colons = trimmed.contains("::");
                let rs_use_stmt: Option<String> = if !pending_rs_use.is_empty() {
                    let clean_part = trimmed.split("//").next().unwrap_or("").trim();
                    if !clean_part.is_empty() {
                        pending_rs_use.push(' ');
                        pending_rs_use.push_str(clean_part);
                    }
                    pending_rs_use_lines += 1;
                    if clean_part.contains(';') || pending_rs_use_lines >= 16 {
                        pending_rs_use_lines = 0;
                        Some(std::mem::take(&mut pending_rs_use))
                    } else {
                        None
                    }
                } else {
                    let is_use_start = trimmed.starts_with("use ")
                        || trimmed.starts_with("pub use ")
                        || trimmed.starts_with("pub(crate) use ")
                        || trimmed.starts_with("pub(super) use ");
                    let clean_part = trimmed.split("//").next().unwrap_or("").trim();
                    if is_use_start && !clean_part.contains(';') {
                        pending_rs_use.push_str(clean_part);
                        pending_rs_use_lines = 1;
                        None
                    } else if trimmed.contains("::") {
                        Some(trimmed.to_string())
                    } else {
                        None
                    }
                };
                if let Some(use_line) = rs_use_stmt.as_deref() {
                    if use_line.contains("crate::") && use_line.contains("use") {
                        if let Some(cap) = regexes.rs_use_crate_tail.captures(use_line) {
                            if let Some(tail) = cap.get(1) {
                                for seg in extract_rust_use_segments(tail.as_str()) {
                                    let cand = format!("{crate_src_root}/{seg}");
                                    if let Some(t) = resolve_candidate(&cand, rel_set) {
                                        push_imp(t);
                                    }
                                }
                            }
                        }
                    }
                    if use_line.contains("super::") && use_line.contains("use") {
                        if let Some(cap) = regexes.rs_use_super_tail.captures(use_line) {
                            if let Some(tail) = cap.get(1) {
                                let parent_dir =
                                    dir.rsplit_once('/').map(|(p, _)| p).unwrap_or(dir);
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
                    }
                    if use_line.starts_with("use") || use_line.starts_with("pub") {
                        if let Some(cap) = regexes.rs_use_ext.captures(use_line) {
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
                                        if let Some(lib_rs) =
                                            resolve_candidate(&format!("{ws_src}/lib.rs"), rel_set)
                                        {
                                            push_imp(lib_rs);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if has_colons {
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
            }
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "vue" | "svelte" => {
                if trimmed.starts_with("export") {
                    if let Some(cap) = regexes.ts_sym.captures(trimmed) {
                        if let Some(m) = cap.get(1) {
                            push_sym(m.as_str());
                        }
                    }
                }
                if trimmed.contains("from") || trimmed.contains("require(") {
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
                        let mut best_match: Option<(usize, &String)> = None;
                        for (gdir, rep_file) in go_dir_index {
                            let boundary_match = pkg == gdir
                                || pkg
                                    .strip_suffix(gdir.as_str())
                                    .is_some_and(|pre| pre.ends_with('/'));
                            if boundary_match && rep_file != rel_path {
                                let replace = match best_match {
                                    None => true,
                                    Some((best_len, best_rep)) => {
                                        gdir.len() > best_len
                                            || (gdir.len() == best_len && rep_file < best_rep)
                                    }
                                };
                                if replace {
                                    best_match = Some((gdir.len(), rep_file));
                                }
                            }
                        }
                        if let Some((_, rep_file)) = best_match {
                            push_imp(rep_file.clone());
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

pub(super) struct ExtractRegexes {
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

pub(super) fn extract_regexes() -> &'static ExtractRegexes {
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

