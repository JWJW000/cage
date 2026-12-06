mod cluster;
mod extract;
mod impact;
mod report;

#[cfg(test)]
mod tests;

pub use cluster::analyze_code_architecture;
pub use impact::{
    analyze_git_diff_impact, analyze_git_diff_impact_with_options, trace_code_impact,
};
pub(crate) use impact::{
    analyze_git_diff_impact_with_detail, collect_git_changed_files, find_direct_dependency_pair,
};
pub use report::{render_diff_impact_markdown, render_graph_report_markdown};
pub(crate) use report::render_graph_report_markdown_for_qa;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};
use std::sync::{Arc, Mutex, OnceLock};

pub(super) const MAX_GRAPH_CONFIG_BYTES: usize = 256 * 1024;
pub(super) const MAX_GRAPH_SOURCE_BYTES: usize = 512_000;

/// Read a UTF-8 repository file strictly confined inside `root_canon` with no symlinked
/// components, `O_NOFOLLOW`, `is_file()` verification, and a hard byte cap.
pub(super) fn read_confined_repo_text_capped(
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
pub(super) struct CodeGraphIndex {
    pub(super) parsed_files: Vec<String>,
    pub(super) config_files: Vec<String>,
    pub(super) file_symbols: HashMap<String, Vec<String>>,
    pub(super) forward_edges: HashMap<String, Vec<String>>,
    pub(super) reverse_edges: HashMap<String, Vec<String>>,
    pub(super) labels: BTreeMap<String, String>,
    pub(super) in_deg: HashMap<String, usize>,
}

const CODE_GRAPH_TTL_SECS: u64 = 120;
const CODE_GRAPH_MAX_ENTRIES: usize = 32;

type CodeGraphCacheMap = HashMap<String, (std::time::Instant, Arc<CodeGraphIndex>)>;

pub(super) static CODE_GRAPH_CACHE: OnceLock<Mutex<CodeGraphCacheMap>> = OnceLock::new();

pub(super) fn get_cached_code_graph(key: &str) -> Option<Arc<CodeGraphIndex>> {
    let mut g = CODE_GRAPH_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()?;
    if let Some((ts, idx)) = g.get(key) {
        if ts.elapsed().as_secs() < CODE_GRAPH_TTL_SECS {
            return Some(Arc::clone(idx));
        }
        g.remove(key);
    }
    None
}

pub(super) fn put_cached_code_graph(key: String, idx: Arc<CodeGraphIndex>) {
    if let Ok(mut g) = CODE_GRAPH_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        if g.len() >= CODE_GRAPH_MAX_ENTRIES && !g.contains_key(&key) {
            if let Some(oldest) = g
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                g.remove(&oldest);
            }
        }
        g.insert(key, (std::time::Instant::now(), idx));
    }
}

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
    get_cached_code_graph(&key).map(|idx| idx.file_symbols.clone())
}

pub(super) fn cache_key_for_root(root: &Path) -> String {
    fs::canonicalize(root)
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string()
}

