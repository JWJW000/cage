mod assemble;
mod discover;
mod distill;
mod graph;
mod sources;
mod verify;

#[cfg(test)]
mod tests;

pub use distill::{distill_project_memory_with_llm, test_llm_connection};
pub(crate) use discover::{
    collect_all_raw_docs_for_project, discover_project_roots,
};
pub(crate) use sources::claude_project_dir_candidates;
pub(crate) use verify::describes_expected_absent_path;

use crate::memory_fix::{
    atomic_write_text, backup_base_dir, remove_memory_line_checked_in, with_state_file_lock,
    MemorySuggestedFix, MemoryUndoEntry,
};
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use discover::{
    inspect_global_memory, inspect_global_memory_summary, inspect_project_memory_internal,
    inspect_project_summary,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceBucketCount {
    pub kind: String,
    pub label: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectMemorySummary {
    pub id: String,
    pub name: String,
    pub path: String,
    pub is_git: bool,
    pub is_global: bool,
    pub last_code_commit: Option<String>,
    pub total_sources: usize,
    pub total_facts: usize,
    pub verified_count: usize,
    pub stale_count: usize,
    pub hallucinated_count: usize,
    pub conflict_count: usize,
    pub pinned_count: usize,
    pub trust_score: u8,
    pub llm_distilled_at: Option<String>,
    pub source_buckets: Vec<SourceBucketCount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryOverview {
    pub projects: Vec<ProjectMemorySummary>,
    pub total_projects: usize,
    pub total_sources: usize,
    pub total_hallucinations: usize,
    pub total_conflicts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectTruthAnchor {
    pub package_manager: Option<String>,
    pub tech_stack: Vec<String>,
    pub declared_deps_count: usize,
    pub real_files_count: usize,
    pub top_dirs: Vec<String>,
    pub recent_hot_dirs: Vec<String>,
    pub git_branch: Option<String>,
    pub last_commit_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySourceItem {
    pub id: String,
    /// "instruction" | "doc" | "claude_memory" | "codex_memory" | "antigravity" | "agent_memory" | "session"
    pub kind: String,
    pub agent_label: String,
    pub title: String,
    pub path: String,
    pub size_bytes: u64,
    pub updated_at: Option<String>,
    pub line_count: usize,
    pub fact_count: usize,
    pub drift_count: usize,
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathCheck {
    pub path: String,
    pub exists: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextLine {
    pub line_number: usize,
    pub text: String,
    pub is_match: bool,
}

fn default_confidence_inferred() -> String {
    "INFERRED".into()
}

pub(super) fn confidence_for_fact(status: &str, origin: &str, evidence: &str) -> String {
    if matches!(status, "hallucinated" | "conflict" | "stale") {
        "AMBIGUOUS".into()
    } else if origin == "llm" || status == "unverified" {
        "INFERRED".into()
    } else if status == "verified" && !evidence.contains("AI 深度提炼") {
        "EXTRACTED".into()
    } else {
        "INFERRED".into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryFact {
    pub id: String,
    /// "constraint" | "architecture" | "decision" | "gotcha" | "command"
    pub category: String,
    pub title: String,
    pub detail: String,
    pub source_id: String,
    pub source_kind: String,
    pub source_label: String,
    pub source_path: String,
    pub line_number: Option<usize>,
    pub updated_at: Option<String>,
    /// "verified" | "stale" | "hallucinated" | "conflict" | "unverified"
    pub status: String,
    /// Graphify-style provenance tier: "EXTRACTED" | "INFERRED" | "AMBIGUOUS"
    #[serde(default = "default_confidence_inferred")]
    pub confidence: String,
    pub evidence: String,
    pub referenced_paths: Vec<PathCheck>,
    pub context_lines: Vec<ContextLine>,
    pub pinned: bool,
    pub dismissed: bool,
    /// "deterministic" | "llm"
    pub origin: String,
    pub fix_prompt: Option<String>,
    pub importance: u8,
    #[serde(default)]
    pub editable: bool,
    #[serde(default)]
    pub suggested_fix: Option<MemorySuggestedFix>,
    /// Untruncated original line from disk for lossless inline editing and CAS checks.
    #[serde(default)]
    pub raw_line: Option<String>,
    /// SHA-256 hex digest of `source_path` at scan time for optimistic concurrency control.
    #[serde(default)]
    pub file_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryConflict {
    pub id: String,
    pub topic: String,
    pub left_fact_id: String,
    pub left_label: String,
    pub left_claim: String,
    pub right_fact_id: String,
    pub right_label: String,
    pub right_claim: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryTimelineEvent {
    pub timestamp: String,
    /// "git_doc_edit" | "codex_memory" | "antigravity_session" | "claude_session" | "llm_distill"
    pub kind: String,
    pub title: String,
    pub actor: String,
    pub files: Vec<String>,
    pub commit_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    /// "project" | "group" | "source" | "fact" | "code"
    pub kind: String,
    pub label: String,
    pub status: String,
    pub category: String,
    pub ref_id: Option<String>,
    #[serde(default)]
    pub subtitle: Option<String>,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub fixable: bool,
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    /// "contains" | "extracts" | "references" | "broken_ref" | "conflict" | "rename_hint" | "imports" | "community_member"
    pub kind: String,
    #[serde(default)]
    pub label: Option<String>,
    /// "EXTRACTED" | "INFERRED" | "AMBIGUOUS"
    #[serde(default = "default_confidence_inferred")]
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphReportExportResult {
    pub markdown: String,
    pub written_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectMemoryDetail {
    pub summary: ProjectMemorySummary,
    pub truth_anchor: ProjectTruthAnchor,
    pub sources: Vec<MemorySourceItem>,
    pub facts: Vec<MemoryFact>,
    pub conflicts: Vec<MemoryConflict>,
    pub timeline: Vec<MemoryTimelineEvent>,
    pub graph: MemoryGraph,
    pub llm_summary: Option<String>,
    #[serde(default)]
    pub undo_history: Vec<MemoryUndoEntry>,
    #[serde(default)]
    pub auto_fixable_count: usize,
    #[serde(default)]
    pub topics: Vec<crate::memory_qa::MemoryTopicDigest>,
    #[serde(default)]
    pub architecture: Option<crate::memory_graph::ArchitectureInsights>,
    #[serde(default)]
    pub scanned_at: Option<String>,
    #[serde(default)]
    pub from_cache: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryLineEditResult {
    pub path: String,
    pub line_number: usize,
    pub dry_run: bool,
    pub removed_line: String,
    pub backup_path: Option<String>,
    #[serde(default)]
    pub undo_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct MemoryUserState {
    pub(super) pinned_ids: HashSet<String>,
    pub(super) dismissed_ids: HashSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedLlmDistill {
    pub(super) project_id: String,
    pub(super) distilled_at: String,
    pub(super) model: String,
    pub(super) summary: String,
    pub(super) facts: Vec<MemoryFact>,
    #[serde(default)]
    pub(super) source_fingerprint: Option<String>,
}

pub(super) struct RepoTruth {
    pub(super) root: Option<PathBuf>,
    pub(super) canon_root: Option<PathBuf>,
    pub(super) anchor: ProjectTruthAnchor,
    pub(super) rel_paths: HashSet<String>,
    pub(super) basenames: HashSet<String>,
    pub(super) top_dirs_all: HashSet<String>,
    pub(super) package_managers: HashSet<String>,
    pub(super) deps: HashSet<String>,
    pub(super) scripts: HashSet<String>,
    pub(super) last_commit_dt: Option<DateTime<Utc>>,
    pub(super) hot_dirs: HashSet<String>,
    pub(super) renamed_paths: HashMap<String, String>,
}

pub(crate) struct RawSourceDoc {
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) agent_label: String,
    pub(crate) title: String,
    pub(crate) path: String,
    pub(crate) content: String,
    pub(crate) full_sha256: Option<String>,
    pub(crate) size_bytes: u64,
    pub(crate) updated_at: Option<DateTime<Utc>>,
    pub(crate) is_readme_like: bool,
    pub(crate) is_historical_archive: bool,
}

pub const GLOBAL_PROJECT_PATH: &str = "__cage_global_memory__";

fn state_file_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("memory-state.json"))
}

pub(super) fn llm_cache_path(project_id: &str) -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join(".config")
            .join("cage")
            .join("memories")
            .join(format!("{project_id}.json"))
    })
}

pub(super) fn load_user_state() -> MemoryUserState {
    let p = match state_file_path() {
        Some(p) if p.exists() => p,
        _ => return MemoryUserState::default(),
    };
    crate::system::read_file_capped_nofollow(&p, 2 * 1024 * 1024)
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn load_user_state_strict(p: &Path) -> Result<MemoryUserState> {
    crate::system::read_private_json_strict(p, 2 * 1024 * 1024, "记忆状态文件")
}

fn save_user_state(st: &MemoryUserState) -> Result<()> {
    let p = match state_file_path() {
        Some(p) => p,
        None => return Ok(()),
    };
    let body = serde_json::to_string_pretty(st)?;
    crate::config::write_private_atomic_file(&p, format!("{body}\n").as_bytes())
}

pub fn toggle_pin_memory_fact(fact_id: &str, pinned: bool) -> Result<()> {
    let Some(p) = state_file_path() else {
        return Ok(());
    };
    with_state_file_lock(&p, || {
        let mut st = load_user_state_strict(&p)?;
        if pinned {
            st.pinned_ids.insert(fact_id.to_string());
        } else {
            st.pinned_ids.remove(fact_id);
        }
        save_user_state(&st)
    })?;
    invalidate_memory_cache();
    Ok(())
}

pub fn toggle_dismiss_memory_fact(fact_id: &str, dismissed: bool) -> Result<()> {
    let Some(p) = state_file_path() else {
        return Ok(());
    };
    with_state_file_lock(&p, || {
        let mut st = load_user_state_strict(&p)?;
        if dismissed {
            st.dismissed_ids.insert(fact_id.to_string());
        } else {
            st.dismissed_ids.remove(fact_id);
        }
        save_user_state(&st)
    })?;
    invalidate_memory_cache();
    Ok(())
}

/// Safely remove a specific hallucinated/drifted line from a markdown memory file (creates automatic backup).
pub fn remove_memory_line(
    source_path: &str,
    line_number: usize,
    dry_run: bool,
) -> Result<MemoryLineEditResult> {
    let bak_dir = backup_base_dir()?;
    remove_memory_line_in(&bak_dir, source_path, line_number, dry_run)
}

pub(super) fn remove_memory_line_in(
    bak_dir: &Path,
    source_path: &str,
    line_number: usize,
    dry_run: bool,
) -> Result<MemoryLineEditResult> {
    remove_memory_line_checked_in(bak_dir, None, source_path, line_number, None, None, dry_run)
}

type OverviewCacheEntry = (String, std::time::Instant, MemoryOverview);

static MEMORY_OVERVIEW_CACHE: std::sync::OnceLock<
    std::sync::Mutex<Option<OverviewCacheEntry>>,
> = std::sync::OnceLock::new();

#[derive(Clone)]
struct CachedProjectDetail {
    fingerprint: String,
    built_at: std::time::Instant,
    detail: ProjectMemoryDetail,
}

static MEMORY_DETAIL_CACHE: std::sync::OnceLock<
    std::sync::Mutex<HashMap<String, CachedProjectDetail>>,
> = std::sync::OnceLock::new();

static MEMORY_CACHE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn clear_overview_cache() {
    if let Ok(mut g) = MEMORY_OVERVIEW_CACHE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        *g = None;
    }
}

pub fn invalidate_memory_cache() {
    MEMORY_CACHE_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    clear_overview_cache();
    if let Ok(mut g) = MEMORY_DETAIL_CACHE
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
    {
        g.clear();
    }
    crate::memory_graph::invalidate_code_graph_cache();
}

pub(crate) use discover::collect_repo_rel_paths;
pub(crate) fn invalidate_project_memory_cache(project_key: &str) {
    MEMORY_CACHE_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    clear_overview_cache();
    if let Ok(mut g) = MEMORY_DETAIL_CACHE
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
    {
        g.remove(project_key);
    }
    crate::memory_graph::invalidate_code_graph_cache_for_key(project_key);
}

fn overview_cache_key(extra_dirs: &[PathBuf]) -> String {
    let home_str = dirs::home_dir()
        .map(|h| {
            fs::canonicalize(&h)
                .unwrap_or(h)
                .display()
                .to_string()
        })
        .unwrap_or_default();
    let watch_roots = crate::config::load_config().memory_watch_roots;
    let mut parts: Vec<String> = extra_dirs
        .iter()
        .map(|p| {
            fs::canonicalize(p)
                .unwrap_or_else(|_| p.clone())
                .display()
                .to_string()
        })
        .collect();
    parts.sort();
    parts.dedup();
    format!("{home_str}||{}||{}", watch_roots.join(","), parts.join("|"))
}

fn file_mtime_nanos(p: &Path) -> u128 {
    fs::symlink_metadata(p)
        .ok()
        .filter(|m| !m.file_type().is_symlink())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn resolve_validated_git_common_dir(git_dir: &Path) -> PathBuf {
    // Only worktree gitdirs (`<repo>/.git/worktrees/<name>`) legitimately carry a `commondir` pointer.
    let is_worktree_gitdir = git_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("worktrees");
    if !is_worktree_gitdir {
        return git_dir.to_path_buf();
    }
    let Some(rel_raw) = crate::system::read_file_capped_nofollow(&git_dir.join("commondir"), 1024)
    else {
        return git_dir.to_path_buf();
    };
    let r = rel_raw.trim();
    if r.is_empty() || r.contains('\0') {
        return git_dir.to_path_buf();
    }
    let p = Path::new(r);
    let cand = if p.is_absolute() {
        p.to_path_buf()
    } else {
        git_dir.join(p)
    };
    let Ok(canon_cand) = fs::canonicalize(&cand) else {
        return git_dir.to_path_buf();
    };
    let expected_common = git_dir.parent().and_then(|p| p.parent());
    if let Some(exp) = expected_common {
        if let Ok(canon_exp) = fs::canonicalize(exp) {
            if canon_cand == canon_exp && canon_cand.is_dir() {
                return canon_cand;
            }
        }
    }
    git_dir.to_path_buf()
}

fn collect_repo_docs_fingerprint_parts(root: &Path, include_graph_report: bool) -> Vec<String> {
    let mut parts = Vec::with_capacity(28);
    if let Some(git_dir) = crate::memory_sync::resolve_git_dir_pub(root) {
        let git_common_dir = resolve_validated_git_common_dir(&git_dir);
        let git_head = git_dir.join("HEAD");
        if let Some(head_txt) = crate::system::read_file_capped_nofollow(&git_head, 4096) {
            let trimmed = head_txt.trim();
            parts.push(trimmed.to_string());
            if let Some(ref_path) = trimmed.strip_prefix("ref:") {
                let ref_rel = ref_path.trim();
                let safe_ref = ref_rel.starts_with("refs/")
                    && !Path::new(ref_rel).is_absolute()
                    && Path::new(ref_rel)
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_)));
                if safe_ref {
                    let ref_file = git_dir.join(ref_rel);
                    let common_ref_file = git_common_dir.join(ref_rel);
                    if let Some(sha) = crate::system::read_file_capped_nofollow(&ref_file, 1024)
                        .or_else(|| crate::system::read_file_capped_nofollow(&common_ref_file, 1024))
                    {
                        parts.push(sha.trim().to_string());
                    } else {
                        parts.push(
                            file_mtime_nanos(&git_common_dir.join("packed-refs")).to_string(),
                        );
                    }
                }
            }
            parts.push(file_mtime_nanos(&git_dir.join("index")).to_string());
        }
    }
    for rel in [
        "AGENTS.md",
        "CLAUDE.md",
        "CLAUDE.local.md",
        "GEMINI.md",
        "PROJECT_MEMORY.md",
        "MEMORY.md",
        "LESSONS.md",
        "KNOWLEDGE.md",
        "RUNBOOK.md",
        "DELIVERY.md",
        "HANDOFF.md",
        "SOUL.md",
        "CONTEXT.md",
        "CONVENTIONS.md",
        "ARCHITECTURE.md",
        "DECISIONS.md",
        "DESIGN.md",
        "TODO.md",
        "README.md",
        "GRAPH_REPORT.md",
        "Cargo.toml",
        "package.json",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".cursor/rules",
        ".trae/rules",
        ".agent/rules",
        ".github/copilot-instructions.md",
        "docs",
    ] {
        if !include_graph_report && rel == "GRAPH_REPORT.md" {
            continue;
        }
        let p = root.join(rel);
        let mt = file_mtime_nanos(&p);
        if mt > 0 {
            parts.push(format!("{rel}:{mt}"));
        }
    }
    for sub in ["docs", ".cursor/rules", ".trae/rules", ".agent/rules"] {
        let dir = root.join(sub);
        if fs::symlink_metadata(&dir)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            let mut sub_entries: Vec<(String, u128)> = Vec::new();
            for entry in walkdir::WalkDir::new(&dir)
                .min_depth(1)
                .max_depth(3)
                .follow_links(false)
                .into_iter()
                .flatten()
                .take(64)
            {
                let ep = entry.path();
                let mt = file_mtime_nanos(ep);
                if mt > 0 {
                    let rel = ep
                        .strip_prefix(&dir)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| entry.file_name().to_string_lossy().into_owned());
                    sub_entries.push((rel, mt));
                }
            }
            sub_entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (rel, mt) in sub_entries {
                parts.push(format!("{sub}/{rel}:{mt}"));
            }
        }
    }
    let nested_inst_names = [
        "PROJECT_MEMORY.md",
        "MEMORY.md",
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
        "GEMINI.md",
        "LESSONS.md",
        "KNOWLEDGE.md",
        "RUNBOOK.md",
        "DELIVERY.md",
        "HANDOFF.md",
        "SOUL.md",
        "CONTEXT.md",
        "CONVENTIONS.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
    ];
    let mut nested_entries: Vec<(String, u128)> = Vec::new();
    let walker = walkdir::WalkDir::new(root)
        .min_depth(1)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git"
                    | "node_modules"
                    | "target"
                    | "dist"
                    | ".venv"
                    | "__pycache__"
                    | ".pytest_cache"
                    | "vendor"
                    | "third_party"
                    | "external"
            )
        });
    for entry in walker.flatten() {
        if entry.depth() < 2 || !entry.file_type().is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy();
        if !nested_inst_names
            .iter()
            .any(|cand| fname.eq_ignore_ascii_case(cand))
        {
            continue;
        }
        let mt = file_mtime_nanos(entry.path());
        if mt > 0 {
            let rel = entry
                .path()
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| fname.into_owned());
            nested_entries.push((rel, mt));
            if nested_entries.len() >= 128 {
                break;
            }
        }
    }
    nested_entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (rel, mt) in nested_entries {
        parts.push(format!("nested/{rel}:{mt}"));
    }
    if include_graph_report {
        parts.push(format!("root:{}", file_mtime_nanos(root)));
    }
    parts
}

pub(super) fn project_docs_fingerprint(root: &Path) -> String {
    let parts = collect_repo_docs_fingerprint_parts(root, false);
    stable_hash(&parts.join("|"))
}

pub(super) fn project_cache_fingerprint(root: &Path) -> String {
    let mut parts = collect_repo_docs_fingerprint_parts(root, true);
    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let canon_str = canon.display().to_string();
    let project_id = stable_hash(&canon_str);
    if let Some(home) = dirs::home_dir() {
        let cfg_dir = home.join(".config").join("cage");
        parts.push(format!(
            "st:{}",
            file_mtime_nanos(&cfg_dir.join("memory-state.json"))
        ));
        parts.push(format!(
            "llm:{}",
            file_mtime_nanos(&cfg_dir.join("memories").join(format!("{project_id}.json")))
        ));
        parts.push(format!(
            "undo:{}",
            file_mtime_nanos(&cfg_dir.join("backups/memory/history.json"))
        ));
        parts.push(format!(
            "cand:{}",
            file_mtime_nanos(&cfg_dir.join("memory_candidates_state.json"))
        ));
        if let Some(claude_projects) =
            crate::system::confined_non_symlink_under(&home, &home.join(".claude/projects"), true)
        {
            for cand in sources::claude_project_dir_candidates(root, &canon) {
                let mem_dir = claude_projects.join(&cand).join("memory");
                let dir_mt = file_mtime_nanos(&mem_dir);
                if dir_mt > 0 {
                    parts.push(format!("cmem:{cand}:{dir_mt}"));
                    if fs::symlink_metadata(&mem_dir)
                        .ok()
                        .is_some_and(|m| !m.file_type().is_symlink() && m.is_dir())
                    {
                        if let Ok(rd) = fs::read_dir(&mem_dir) {
                            let mut md_files: Vec<(String, u128)> = Vec::new();
                            for entry in rd.flatten().take(128) {
                                let ep = entry.path();
                                if !ep
                                    .extension()
                                    .and_then(|s| s.to_str())
                                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
                                {
                                    continue;
                                }
                                if fs::symlink_metadata(&ep)
                                    .ok()
                                    .is_some_and(|m| !m.file_type().is_symlink() && m.is_file())
                                {
                                    let mt = file_mtime_nanos(&ep);
                                    if mt > 0 {
                                        let name = entry.file_name().to_string_lossy().into_owned();
                                        md_files.push((name, mt));
                                    }
                                }
                            }
                            md_files.sort_by(|a, b| a.0.cmp(&b.0));
                            for (name, mt) in md_files {
                                parts.push(format!("cmem-f:{cand}:{name}:{mt}"));
                            }
                        }
                    }
                }
            }
        }
    }
    stable_hash(&parts.join("|"))
}

/// Cached project memory overview with TTL so background 20s refreshes stay instant.
pub fn get_memory_overview_cached(
    extra_dirs: &[PathBuf],
    max_age: std::time::Duration,
) -> MemoryOverview {
    let want_key = overview_cache_key(extra_dirs);
    if let Ok(g) = MEMORY_OVERVIEW_CACHE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        if let Some((ref key, ts, ref ov)) = *g {
            if key == &want_key && ts.elapsed() < max_age {
                return ov.clone();
            }
        }
    }
    get_memory_overview(extra_dirs)
}

pub fn export_project_graph_report(
    project_path: &str,
    write_to_repo: bool,
) -> Result<GraphReportExportResult> {
    let detail = inspect_project_memory(project_path)?;
    let markdown = crate::memory_graph::render_graph_report_markdown(&detail);
    if !write_to_repo {
        return Ok(GraphReportExportResult {
            markdown,
            written_path: None,
            message: "已生成项目知识图谱报告（Graphify 风格，未写入磁盘）".into(),
        });
    }
    if detail.summary.is_global {
        return Err(CageError::SafetyBlocked(
            "全局跨项目记忆没有单一仓库根目录，请使用复制报告".into(),
        ));
    }
    let root = PathBuf::from(&detail.summary.path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{}",
            root.display()
        )));
    }
    let canon_root = fs::canonicalize(&root)?;
    let target = crate::memory_fix::ensure_repo_relative_memory_path_confined(
        &canon_root,
        "GRAPH_REPORT.md",
    )?;
    atomic_write_text(&target, &markdown)?;
    invalidate_memory_cache();
    Ok(GraphReportExportResult {
        markdown,
        written_path: Some(target.display().to_string()),
        message: format!("已导出架构图谱报告至 {}", target.display()),
    })
}

pub(crate) fn stable_hash(input: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Fast parallel overview across all discovered projects on this Mac (plus Global Agent Memory).
pub fn get_memory_overview(extra_dirs: &[PathBuf]) -> MemoryOverview {
    let gen_before = MEMORY_CACHE_GEN.load(std::sync::atomic::Ordering::SeqCst);
    let projects_paths = discover_project_roots(extra_dirs);
    let mut summaries = Vec::new();

    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let paths_ref = &projects_paths;
    let next_ref = &next_idx;
    let (global_summary, repo_summaries) = std::thread::scope(|s| {
        let h_global = s.spawn(inspect_global_memory_summary);

        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 10))
            .unwrap_or(6)
            .min(projects_paths.len().max(1));
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(s.spawn(move || {
                let mut part = Vec::new();
                loop {
                    let idx = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= paths_ref.len() {
                        break;
                    }
                    let summary = inspect_project_summary(&paths_ref[idx]);
                    if summary.total_sources > 0 {
                        part.push(summary);
                    }
                }
                part
            }));
        }

        let g = h_global.join().ok().flatten();
        let mut all = Vec::new();
        for h in handles {
            if let Ok(part) = h.join() {
                all.extend(part);
            }
        }
        (g, all)
    });

    if let Some(g) = global_summary {
        summaries.push(g);
    }
    summaries.extend(repo_summaries);

    summaries.sort_by(|a, b| {
        a.is_global
            .cmp(&b.is_global)
            .then((b.hallucinated_count + b.conflict_count).cmp(&(a.hallucinated_count + a.conflict_count)))
            .then(b.total_sources.cmp(&a.total_sources))
            .then(a.name.cmp(&b.name))
    });

    let total_projects = summaries.len();
    let total_sources = summaries.iter().map(|p| p.total_sources).sum();
    let total_hallucinations = summaries.iter().map(|p| p.hallucinated_count).sum();
    let total_conflicts = summaries.iter().map(|p| p.conflict_count).sum();

    let overview = MemoryOverview {
        projects: summaries,
        total_projects,
        total_sources,
        total_hallucinations,
        total_conflicts,
    };
    let cache_key = overview_cache_key(extra_dirs);
    if MEMORY_CACHE_GEN.load(std::sync::atomic::Ordering::SeqCst) == gen_before {
        if let Ok(mut g) = MEMORY_OVERVIEW_CACHE
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
        {
            *g = Some((cache_key, std::time::Instant::now(), overview.clone()));
        }
    }
    overview
}

/// Force-evicts a single project's cache and performs a fresh inspection (used by Desktop "验真", MCP, CLI `--fresh`).
pub fn inspect_project_memory_fresh(project_path: &str) -> Result<ProjectMemoryDetail> {
    if project_path == GLOBAL_PROJECT_PATH {
        invalidate_memory_cache();
        return Ok(inspect_global_memory());
    }
    let pb = PathBuf::from(project_path);
    if !pb.exists() || !pb.is_dir() {
        return Err(CageError::NotFound(format!("项目目录不存在: {project_path}")));
    }
    let canon = fs::canonicalize(&pb).unwrap_or_else(|_| pb.clone());
    invalidate_project_memory_cache(&canon.display().to_string());
    inspect_project_memory(project_path)
}

/// Full visual inspection of a single project's memories, truth verification, conflicts, timeline & graph.
pub fn inspect_project_memory(project_path: &str) -> Result<ProjectMemoryDetail> {
    if project_path == GLOBAL_PROJECT_PATH {
        return Ok(inspect_global_memory());
    }
    let pb = PathBuf::from(project_path);
    if !pb.exists() || !pb.is_dir() {
        return Err(CageError::NotFound(format!("项目目录不存在: {project_path}")));
    }
    let canon = fs::canonicalize(&pb).unwrap_or_else(|_| pb.clone());
    let key = canon.display().to_string();
    let fp = project_cache_fingerprint(&canon);

    if let Ok(g) = MEMORY_DETAIL_CACHE
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
    {
        if let Some(entry) = g.get(&key) {
            if entry.fingerprint == fp && entry.built_at.elapsed() < std::time::Duration::from_secs(120) {
                let mut cached = entry.detail.clone();
                cached.from_cache = true;
                return Ok(cached);
            }
        }
    }

    let gen_before = MEMORY_CACHE_GEN.load(std::sync::atomic::Ordering::SeqCst);
    let detail = inspect_project_memory_internal(&canon, true);
    if MEMORY_CACHE_GEN.load(std::sync::atomic::Ordering::SeqCst) == gen_before {
        if let Ok(mut g) = MEMORY_DETAIL_CACHE
            .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
            .lock()
        {
            if g.len() > 24 {
                g.clear();
            }
            g.insert(
                key,
                CachedProjectDetail {
                    fingerprint: fp,
                    built_at: std::time::Instant::now(),
                    detail: detail.clone(),
                },
            );
        }
    }
    Ok(detail)
}

/// Force-rebuilds a project's memory & architecture topology snapshot (used by git post-commit hook
/// and explicit refresh actions). If the repo already tracks `GRAPH_REPORT.md`, keeps it up to date.
pub fn refresh_project_memory_cache(project_path: &str) -> Result<ProjectMemoryDetail> {
    let detail = inspect_project_memory_fresh(project_path)?;
    if !detail.summary.is_global {
        let root = PathBuf::from(&detail.summary.path);
        let graph_report = root.join("GRAPH_REPORT.md");
        if let Ok(meta) = fs::symlink_metadata(&graph_report) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                if let Ok(safe_target) = crate::memory_fix::ensure_repo_relative_memory_path_confined(
                    &root,
                    "GRAPH_REPORT.md",
                ) {
                    let md = crate::memory_graph::render_graph_report_markdown(&detail);
                    if atomic_write_text(&safe_target, &md).is_ok() {
                        let key = fs::canonicalize(&root)
                            .unwrap_or_else(|_| root.clone())
                            .display()
                            .to_string();
                        let updated_fp = project_cache_fingerprint(&root);
                        if let Ok(mut g) = MEMORY_DETAIL_CACHE
                            .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
                            .lock()
                        {
                            if let Some(entry) = g.get_mut(&key) {
                                entry.fingerprint = updated_fp;
                                entry.built_at = std::time::Instant::now();
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(detail)
}
