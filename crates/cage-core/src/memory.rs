use crate::config::load_config;
use crate::memory_fix::{
    atomic_write_text, backup_base_dir, compute_suggested_fix, is_command_negated_in_line,
    is_writable_memory_doc, load_undo_history_for_project, remove_memory_line_checked_in,
    sample_git_renames, sha256_text, with_state_file_lock, MemorySuggestedFix, MemoryUndoEntry,
};
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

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

fn confidence_for_fact(status: &str, origin: &str, evidence: &str) -> String {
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
    /// Untruncated original line from disk for lossless inline editing and CAS checks (FM-5/FM-9).
    #[serde(default)]
    pub raw_line: Option<String>,
    /// SHA-256 hex digest of `source_path` at scan time for optimistic concurrency control (FM-5).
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
struct MemoryUserState {
    pinned_ids: HashSet<String>,
    dismissed_ids: HashSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedLlmDistill {
    project_id: String,
    distilled_at: String,
    model: String,
    summary: String,
    facts: Vec<MemoryFact>,
    #[serde(default)]
    source_fingerprint: Option<String>,
}

struct RepoTruth {
    root: Option<PathBuf>,
    anchor: ProjectTruthAnchor,
    rel_paths: HashSet<String>,
    basenames: HashSet<String>,
    top_dirs_all: HashSet<String>,
    package_managers: HashSet<String>,
    deps: HashSet<String>,
    scripts: HashSet<String>,
    last_commit_dt: Option<DateTime<Utc>>,
    hot_dirs: HashSet<String>,
    renamed_paths: HashMap<String, String>,
}

pub(crate) struct RawSourceDoc {
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) agent_label: String,
    pub(crate) title: String,
    pub(crate) path: String,
    pub(crate) content: String,
    pub(crate) size_bytes: u64,
    pub(crate) updated_at: Option<DateTime<Utc>>,
    pub(crate) is_readme_like: bool,
    pub(crate) is_historical_archive: bool,
}

const GLOBAL_PROJECT_PATH: &str = "__cage_global_memory__";

fn state_file_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("memory-state.json"))
}

fn llm_cache_path(project_id: &str) -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join(".config")
            .join("cage")
            .join("memories")
            .join(format!("{project_id}.json"))
    })
}

fn load_user_state() -> MemoryUserState {
    let p = match state_file_path() {
        Some(p) if p.exists() => p,
        _ => return MemoryUserState::default(),
    };
    fs::read_to_string(&p)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_user_state(st: &MemoryUserState) -> Result<()> {
    let p = match state_file_path() {
        Some(p) => p,
        None => return Ok(()),
    };
    let body = serde_json::to_string_pretty(st)?;
    atomic_write_text(&p, &format!("{body}\n"))
}

pub fn toggle_pin_memory_fact(fact_id: &str, pinned: bool) -> Result<()> {
    let Some(p) = state_file_path() else {
        return Ok(());
    };
    with_state_file_lock(&p, || {
        let mut st = load_user_state();
        if pinned {
            st.pinned_ids.insert(fact_id.to_string());
        } else {
            st.pinned_ids.remove(fact_id);
        }
        save_user_state(&st)
    })?;
    // Invalidate caches AFTER disk persistence succeeds so concurrent readers never re-cache stale state (FM-6).
    invalidate_memory_cache();
    Ok(())
}

pub fn toggle_dismiss_memory_fact(fact_id: &str, dismissed: bool) -> Result<()> {
    let Some(p) = state_file_path() else {
        return Ok(());
    };
    with_state_file_lock(&p, || {
        let mut st = load_user_state();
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

fn remove_memory_line_in(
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

pub fn invalidate_memory_cache() {
    if let Ok(mut g) = MEMORY_OVERVIEW_CACHE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        *g = None;
    }
    if let Ok(mut g) = MEMORY_DETAIL_CACHE
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
    {
        g.clear();
    }
    crate::memory_graph::invalidate_code_graph_cache();
}

/// Evict cache entries for a single project across BOTH `MEMORY_DETAIL_CACHE` and `CODE_GRAPH_CACHE` (FM-6).
pub(crate) fn invalidate_project_memory_cache(project_key: &str) {
    if let Ok(mut g) = MEMORY_DETAIL_CACHE
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
    {
        g.remove(project_key);
    }
    crate::memory_graph::invalidate_code_graph_cache_for_key(project_key);
}

fn overview_cache_key(extra_dirs: &[PathBuf]) -> String {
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
    parts.join("|")
}

fn file_mtime_nanos(p: &Path) -> u128 {
    fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Fast zero-subprocess fingerprint combining git HEAD/index (including linked worktrees),
/// key memory/doc directories, and the REAL `~/.config/cage/` state/LLM/undo ledgers (FM-6).
fn project_cache_fingerprint(root: &Path) -> String {
    let mut parts = Vec::with_capacity(28);
    if let Some(git_dir) = crate::memory_sync::resolve_git_dir_pub(root) {
        let git_head = git_dir.join("HEAD");
        if let Ok(head_txt) = fs::read_to_string(&git_head) {
            let trimmed = head_txt.trim();
            parts.push(trimmed.to_string());
            if let Some(ref_path) = trimmed.strip_prefix("ref:") {
                let ref_file = git_dir.join(ref_path.trim());
                if let Ok(sha) = fs::read_to_string(&ref_file) {
                    parts.push(sha.trim().to_string());
                } else {
                    parts.push(file_mtime_nanos(&git_dir.join("packed-refs")).to_string());
                }
            }
            parts.push(file_mtime_nanos(&git_dir.join("index")).to_string());
        }
    }
    for rel in [
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "PROJECT_MEMORY.md",
        "MEMORY.md",
        "LESSONS.md",
        "ARCHITECTURE.md",
        "DECISIONS.md",
        "README.md",
        "GRAPH_REPORT.md",
        "Cargo.toml",
        "package.json",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".cursor/rules",
        ".agent/rules",
        ".github/copilot-instructions.md",
        "docs",
    ] {
        let p = root.join(rel);
        let mt = file_mtime_nanos(&p);
        if mt > 0 {
            parts.push(format!("{rel}:{mt}"));
        }
    }
    // Also hash direct child mtimes inside docs/, .cursor/rules/, .agent/rules/ (zero recursion cost).
    for sub in ["docs", ".cursor/rules", ".agent/rules"] {
        let dir = root.join(sub);
        if let Ok(rd) = fs::read_dir(&dir) {
            let mut sub_entries: Vec<(String, u128)> = rd
                .flatten()
                .take(40)
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        file_mtime_nanos(&e.path()),
                    )
                })
                .collect();
            sub_entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, mt) in sub_entries {
                if mt > 0 {
                    parts.push(format!("{sub}/{name}:{mt}"));
                }
            }
        }
    }
    parts.push(format!("root:{}", file_mtime_nanos(root)));
    let canon_str = fs::canonicalize(root)
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string();
    let project_id = stable_hash(&canon_str);
    if let Some(cfg_dir) = dirs::home_dir().map(|h| h.join(".config").join("cage")) {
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

pub(crate) fn stable_hash_pub(input: &str) -> String {
    stable_hash(input)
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
    let target = crate::system::validate_safe_export_path(&root.join("GRAPH_REPORT.md"), &["md"])?;
    atomic_write_text(&target, &markdown)?;
    invalidate_memory_cache();
    Ok(GraphReportExportResult {
        markdown,
        written_path: Some(target.display().to_string()),
        message: format!("已导出架构图谱报告至 {}", target.display()),
    })
}

fn stable_hash(input: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Fast parallel overview across all discovered projects on this Mac (plus Global Agent Memory).
pub fn get_memory_overview(extra_dirs: &[PathBuf]) -> MemoryOverview {
    let projects_paths = discover_project_roots(extra_dirs);
    let mut summaries = Vec::new();

    let (global_summary, repo_summaries) = std::thread::scope(|s| {
        let h_global = s.spawn(|| {
            let detail = inspect_global_memory();
            if detail.summary.total_sources > 0 {
                Some(detail.summary)
            } else {
                None
            }
        });

        let chunk_size = projects_paths.len().div_ceil(6).max(1);
        let mut handles = Vec::new();
        for chunk in projects_paths.chunks(chunk_size) {
            handles.push(s.spawn(move || {
                let mut part = Vec::new();
                for root in chunk {
                    let detail = inspect_project_memory_internal(root, false);
                    if detail.summary.total_sources > 0 {
                        part.push(detail.summary);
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
    if let Ok(mut g) = MEMORY_OVERVIEW_CACHE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        *g = Some((cache_key, std::time::Instant::now(), overview.clone()));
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

    // Pass canonical path so Codex/Antigravity SQLite `cwd` and undo-ledger keys always match (FM-7).
    let detail = inspect_project_memory_internal(&canon, true);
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
                if let Ok(safe_target) =
                    crate::system::validate_safe_export_path(&graph_report, &["md"])
                {
                    let md = crate::memory_graph::render_graph_report_markdown(&detail);
                    let _ = atomic_write_text(&safe_target, &md);
                }
            }
        }
    }
    Ok(detail)
}

pub(crate) fn discover_project_roots(extra_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    let cfg = load_config();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut roots: Vec<PathBuf> = Vec::new();

    let mut push_dir = |p: PathBuf| {
        if !p.exists() || !p.is_dir() || p == Path::new("/") || p == home {
            return;
        }
        let canon = fs::canonicalize(&p).unwrap_or(p);
        if seen.insert(canon.clone()) {
            roots.push(canon);
        }
    };

    for d in extra_dirs {
        push_dir(find_git_root_or_self(d));
    }

    for r in &cfg.memory_watch_roots {
        let pb = expand_tilde(r, &home);
        if pb.join(".git").exists() || has_memory_marker(&pb) {
            push_dir(pb);
        } else if let Ok(rd) = fs::read_dir(&pb) {
            for e in rd.flatten().take(30) {
                if e.path().is_dir() {
                    push_dir(e.path());
                }
            }
        }
    }

    for parent_name in ["workPlace", "workSpace", "Projects", "Developer", "workspace", "code"] {
        let parent = home.join(parent_name);
        if let Ok(rd) = fs::read_dir(&parent) {
            for e in rd.flatten().take(40) {
                let p = e.path();
                if !p.is_dir() {
                    continue;
                }
                let fname = e.file_name().to_string_lossy().into_owned();
                if fname.starts_with('.') {
                    continue;
                }
                if p.join(".git").exists() || has_memory_marker(&p) {
                    push_dir(p);
                }
            }
        }
    }

    let agy_proj_dir = home.join(".gemini").join("config").join("projects");
    if let Ok(rd) = fs::read_dir(&agy_proj_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(txt) = fs::read_to_string(&p) {
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    if let Some(res) = v.get("projectResources").and_then(|r| r.as_object()) {
                        for k in res.keys() {
                            if let Some(raw) = k.strip_prefix("file://") {
                                push_dir(PathBuf::from(raw));
                            } else if k.starts_with('/') {
                                push_dir(PathBuf::from(k));
                            }
                        }
                    }
                }
            }
        }
    }

    roots.truncate(28);
    roots
}

fn has_memory_marker(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        "CLAUDE.md",
        "AGENTS.md",
        "GEMINI.md",
        "LESSONS.md",
        "MEMORY.md",
        "PROJECT_MEMORY.md",
        "KNOWLEDGE.md",
        "RUNBOOK.md",
        "DELIVERY.md",
        "SOUL.md",
        ".cursorrules",
        "docs",
        "README.md",
        "ARCHITECTURE.md",
    ];
    MARKERS.iter().any(|m| dir.join(m).exists())
}

pub(crate) fn find_git_root_or_self_pub(dir: &Path) -> PathBuf {
    find_git_root_or_self(dir)
}

fn find_git_root_or_self(dir: &Path) -> PathBuf {
    let mut cur = dir.to_path_buf();
    for _ in 0..5 {
        if cur.join(".git").exists() {
            return cur;
        }
        if !cur.pop() {
            break;
        }
    }
    dir.to_path_buf()
}

fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

pub(crate) fn collect_all_raw_docs_for_project(project_path: &str) -> Result<Vec<RawSourceDoc>> {
    if project_path == GLOBAL_PROJECT_PATH {
        return Ok(collect_global_raw_docs());
    }
    let pb = PathBuf::from(project_path);
    if !pb.is_dir() {
        return Err(CageError::NotFound(format!("项目目录不存在: {project_path}")));
    }
    let root = fs::canonicalize(&pb).unwrap_or(pb);
    let name = root
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.display().to_string());
    let path_str = root.display().to_string();
    let mut raw_docs = collect_repo_memory_docs(&root);
    let mut dummy_timeline = Vec::new();
    if let Some(home) = dirs::home_dir() {
        collect_claude_project_memory(&home, &root, &mut raw_docs, &mut dummy_timeline, true);
        collect_codex_memories_and_threads(&home, &name, &path_str, &mut raw_docs, &mut dummy_timeline);
        collect_antigravity_memories(&home, &path_str, &mut raw_docs, &mut dummy_timeline);
    }
    Ok(raw_docs)
}

fn collect_global_raw_docs() -> Vec<RawSourceDoc> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    let Ok(canon_home) = fs::canonicalize(&home) else {
        return vec![];
    };
    let mut raw_docs = Vec::new();
    let global_files: Vec<(&str, &str, PathBuf, bool)> = vec![
        ("Claude Code", "CLAUDE.md", home.join(".claude").join("CLAUDE.md"), false),
        ("Codex CLI", "AGENTS.md", home.join(".codex").join("AGENTS.md"), false),
        ("ZCode", "AGENTS.md", home.join(".zcode").join("AGENTS.md"), false),
        ("Gemini CLI", "GEMINI.md", home.join(".gemini").join("GEMINI.md"), false),
        ("DeepSeek Harness", "prompt-inject.md", home.join(".dsh").join("prompt-inject.md"), true),
    ];
    for (agent, title, path, is_archive) in global_files {
        if let Some(doc) = read_markdown_doc(
            &path,
            if is_archive { "agent_memory" } else { "instruction" },
            agent,
            title,
            is_archive,
            is_archive,
            &canon_home,
        ) {
            raw_docs.push(doc);
        }
    }
    let agy_rules = home.join(".gemini").join("config").join("rules");
    if fs::symlink_metadata(&agy_rules).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        if let Ok(canon_agy) = fs::canonicalize(&agy_rules) {
            if canon_agy.starts_with(&canon_home) {
                if let Ok(rd) = fs::read_dir(&agy_rules) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if !fs::symlink_metadata(&p)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                        {
                            continue;
                        }
                        if p.extension().and_then(|s| s.to_str()) == Some("md") {
                            let title = p
                                .file_name()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            if let Some(doc) = read_markdown_doc(
                                &p,
                                "instruction",
                                "Antigravity 规则",
                                &title,
                                false,
                                false,
                                &canon_agy,
                            ) {
                                raw_docs.push(doc);
                            }
                        }
                    }
                }
            }
        }
    }
    let orca_bots = home.join(".orca").join("bots");
    if fs::symlink_metadata(&orca_bots).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        if let Ok(canon_orca) = fs::canonicalize(&orca_bots) {
            if canon_orca.starts_with(&canon_home) {
                for entry in WalkDir::new(&orca_bots).max_depth(3).into_iter().flatten() {
                    if entry.file_type().is_file() {
                        let fname = entry.file_name().to_string_lossy();
                        if matches!(fname.as_ref(), "MEMORY.md" | "SOUL.md" | "AGENTS.md") {
                            let rel = entry
                                .path()
                                .strip_prefix(&orca_bots)
                                .map(|r| format!("orca/{}", r.display()))
                                .unwrap_or_else(|_| fname.to_string());
                            if let Some(doc) = read_markdown_doc(
                                entry.path(),
                                "agent_memory",
                                "Orca Bot",
                                &rel,
                                false,
                                false,
                                &canon_orca,
                            ) {
                                raw_docs.push(doc);
                            }
                        }
                    }
                }
            }
        }
    }
    let pi_daily = home.join(".pi").join("agent").join("memory").join("daily");
    if fs::symlink_metadata(&pi_daily).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        if let Ok(canon_pi) = fs::canonicalize(&pi_daily) {
            if canon_pi.starts_with(&canon_home) {
                if let Ok(rd) = fs::read_dir(&pi_daily) {
                    for e in rd.flatten().take(8) {
                        let p = e.path();
                        if !fs::symlink_metadata(&p)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                        {
                            continue;
                        }
                        let title = p
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        if let Some(doc) = read_markdown_doc(
                            &p,
                            "agent_memory",
                            "Pi 每日记忆",
                            &title,
                            false,
                            false,
                            &canon_pi,
                        ) {
                            raw_docs.push(doc);
                        }
                    }
                }
            }
        }
    }
    raw_docs
}

fn inspect_global_memory() -> ProjectMemoryDetail {
    if dirs::home_dir().is_none() {
        return empty_project_detail(GLOBAL_PROJECT_PATH, "全局跨项目记忆", true);
    }
    let raw_docs = collect_global_raw_docs();

    let truth = RepoTruth {
        root: None,
        anchor: ProjectTruthAnchor {
            package_manager: None,
            tech_stack: vec!["跨 Agent 全局规则与常驻记忆".into()],
            declared_deps_count: 0,
            real_files_count: 0,
            top_dirs: vec![],
            recent_hot_dirs: vec![],
            git_branch: None,
            last_commit_at: None,
        },
        rel_paths: HashSet::new(),
        basenames: HashSet::new(),
        top_dirs_all: HashSet::new(),
        package_managers: HashSet::new(),
        deps: HashSet::new(),
        scripts: HashSet::new(),
        last_commit_dt: None,
        hot_dirs: HashSet::new(),
        renamed_paths: HashMap::new(),
    };

    assemble_project_detail(
        GLOBAL_PROJECT_PATH,
        "全局跨项目记忆",
        true,
        false,
        false,
        raw_docs,
        truth,
        vec![],
    )
}

fn inspect_project_memory_internal(root: &Path, include_deep_sources: bool) -> ProjectMemoryDetail {
    let name = root
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.display().to_string());
    let path_str = root.display().to_string();
    let is_git = root.join(".git").exists();

    let (truth, mut raw_docs) = std::thread::scope(|s| {
        let h_truth = s.spawn(|| build_repo_truth(root, is_git));
        let h_docs = s.spawn(|| collect_repo_memory_docs(root));
        (
            h_truth.join().unwrap_or_else(|_| build_repo_truth(root, is_git)),
            h_docs.join().unwrap_or_default(),
        )
    });
    let mut timeline = Vec::new();

    if let Some(home) = dirs::home_dir() {
        collect_claude_project_memory(&home, root, &mut raw_docs, &mut timeline, include_deep_sources);

        if include_deep_sources {
            collect_codex_memories_and_threads(&home, &name, &path_str, &mut raw_docs, &mut timeline);
            collect_antigravity_memories(&home, &path_str, &mut raw_docs, &mut timeline);
            if is_git {
                collect_git_memory_timeline(root, &mut timeline);
            }
        }
    }

    assemble_project_detail(
        &path_str,
        &name,
        false,
        is_git,
        include_deep_sources,
        raw_docs,
        truth,
        timeline,
    )
}

fn build_repo_truth(root: &Path, is_git: bool) -> RepoTruth {
    let mut rel_paths = HashSet::new();
    let mut basenames = HashSet::new();
    let mut top_dirs = Vec::new();
    let mut top_dirs_all = HashSet::new();
    let mut deps = HashSet::new();
    let mut scripts = HashSet::new();
    let mut tech_stack = Vec::new();

    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().into_owned();
            if e.path().is_dir() && fname != ".git" {
                top_dirs_all.insert(fname.to_ascii_lowercase());
                if !fname.starts_with('.')
                    && !matches!(fname.as_str(), "node_modules" | "target" | "dist" | "__pycache__")
                {
                    top_dirs.push(fname);
                }
            }
        }
    }
    top_dirs.sort();
    top_dirs.truncate(12);

    let mut file_count = 0usize;
    let mut pkg_json_paths: Vec<PathBuf> = Vec::new();
    let mut used_git_index = false;

    // Run all independent Git queries concurrently (ls-files + branch/activity + renames)
    let (ls_files_out, git_activity, renamed_paths) = if is_git {
        std::thread::scope(|s| {
            let h_ls = s.spawn(|| {
                Command::new("git")
                    .current_dir(root)
                    .args(["ls-files", "--cached", "--others", "--exclude-standard"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
            });
            let h_act = s.spawn(|| sample_git_activity(root));
            let h_ren = s.spawn(|| sample_git_renames(root));
            (
                h_ls.join().ok().flatten(),
                h_act.join().unwrap_or_else(|_| (None, None, HashSet::new())),
                h_ren.join().unwrap_or_default(),
            )
        })
    } else {
        (None, (None, None, HashSet::new()), HashMap::new())
    };
    let (git_branch, last_commit_dt, hot_dirs) = git_activity;

    // Fast, depth-unlimited real file index via `git ls-files` for Git repos!
    if let Some(out) = ls_files_out {
        used_git_index = true;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let rel_s = line.trim().replace('\\', "/");
            if rel_s.is_empty() {
                continue;
            }
            file_count += 1;
            if let Some(bn) = rel_s.rsplit('/').next() {
                basenames.insert(bn.to_string());
                if bn == "package.json" && pkg_json_paths.len() < 16 {
                    pkg_json_paths.push(root.join(&rel_s));
                }
            }
            // Also register every parent directory prefix so directory checks match!
            let mut cur = rel_s.as_str();
            while let Some((parent, _)) = cur.rsplit_once('/') {
                if !rel_paths.insert(parent.to_string()) {
                    break;
                }
                cur = parent;
            }
            rel_paths.insert(rel_s);
        }
    }

    if !used_git_index {
        let walker = WalkDir::new(root)
            .max_depth(8)
            .into_iter()
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                !matches!(
                    n.as_ref(),
                    ".git"
                        | "node_modules"
                        | "target"
                        | "dist"
                        | "build"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | ".next"
                        | ".nuxt"
                        | "vendor"
                        | ".pytest_cache"
                        | ".mypy_cache"
                )
            });

        for entry in walker.flatten() {
            if file_count >= 15_000 {
                break;
            }
            if let Ok(rel) = entry.path().strip_prefix(root) {
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if !rel_s.is_empty() {
                    rel_paths.insert(rel_s.clone());
                    if let Some(bn) = entry.file_name().to_str() {
                        basenames.insert(bn.to_string());
                        if bn == "package.json" && entry.file_type().is_file() && pkg_json_paths.len() < 16 {
                            pkg_json_paths.push(entry.path().to_path_buf());
                        }
                    }
                    if entry.file_type().is_file() {
                        file_count += 1;
                    }
                }
            }
        }
    }

    let mut package_managers = HashSet::new();
    if root.join("pnpm-lock.yaml").exists()
        || rel_paths.iter().any(|p| p == "pnpm-lock.yaml" || p.ends_with("/pnpm-lock.yaml"))
    {
        package_managers.insert("pnpm".to_string());
    }
    if root.join("package-lock.json").exists()
        || rel_paths.iter().any(|p| p == "package-lock.json" || p.ends_with("/package-lock.json"))
    {
        package_managers.insert("npm".to_string());
    }
    if root.join("yarn.lock").exists()
        || rel_paths.iter().any(|p| p == "yarn.lock" || p.ends_with("/yarn.lock"))
    {
        package_managers.insert("yarn".to_string());
    }
    if root.join("bun.lock").exists()
        || root.join("bun.lockb").exists()
        || rel_paths.iter().any(|p| p.ends_with("bun.lock") || p.ends_with("bun.lockb"))
    {
        package_managers.insert("bun".to_string());
    }
    let package_manager = if package_managers.len() == 1 {
        package_managers.iter().next().cloned()
    } else if package_managers.len() > 1 {
        let mut list: Vec<String> = package_managers.iter().cloned().collect();
        list.sort();
        Some(list.join(" + "))
    } else {
        None
    };

    for pj_rel in ["package.json", "frontend/package.json", "apps/desktop/package.json", "apps/web/package.json", "apps/admin/package.json"] {
        let cand = root.join(pj_rel);
        if cand.exists() && !pkg_json_paths.contains(&cand) {
            pkg_json_paths.push(cand);
        }
    }
    for pj in pkg_json_paths {
        if let Ok(txt) = fs::read_to_string(&pj) {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                if !tech_stack.contains(&"Node.js / TypeScript".to_string()) {
                    tech_stack.push("Node.js / TypeScript".into());
                }
                for sec in ["dependencies", "devDependencies"] {
                    if let Some(obj) = v.get(sec).and_then(|x| x.as_object()) {
                        for k in obj.keys() {
                            deps.insert(k.to_ascii_lowercase());
                        }
                    }
                }
                if let Some(obj) = v.get("scripts").and_then(|x| x.as_object()) {
                    for k in obj.keys() {
                        scripts.insert(k.clone());
                    }
                }
            }
        }
    }

    for cargo_rel in ["Cargo.toml", "src-tauri/Cargo.toml", "apps/desktop/src-tauri/Cargo.toml"] {
        if let Ok(txt) = fs::read_to_string(root.join(cargo_rel)) {
            if !tech_stack.contains(&"Rust".to_string()) {
                tech_stack.push("Rust".into());
            }
            if let Ok(v) = txt.parse::<toml::Value>() {
                for path_keys in [vec!["dependencies"], vec!["workspace", "dependencies"]] {
                    let mut cur = Some(&v);
                    for k in path_keys {
                        cur = cur.and_then(|c| c.get(k));
                    }
                    if let Some(tbl) = cur.and_then(|x| x.as_table()) {
                        for k in tbl.keys() {
                            deps.insert(k.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
    }

    if root.join("pyproject.toml").exists() || root.join("requirements.txt").exists() {
        tech_stack.push("Python".into());
    }
    if root.join("go.mod").exists() || root.join("core/go.mod").exists() {
        tech_stack.push("Go".into());
    }
    if deps.contains("react") {
        tech_stack.push("React".into());
    }
    if deps.contains("vue") {
        tech_stack.push("Vue".into());
    }
    if deps.contains("next") {
        tech_stack.push("Next.js".into());
    }
    if deps.contains("@tauri-apps/api")
        || root.join("src-tauri/Cargo.toml").exists()
        || root.join("apps/desktop/src-tauri/Cargo.toml").exists()
    {
        tech_stack.push("Tauri 2".into());
    }

    let mut recent_hot_dirs: Vec<String> = hot_dirs.iter().cloned().collect();
    recent_hot_dirs.sort();
    recent_hot_dirs.truncate(6);

    RepoTruth {
        root: Some(root.to_path_buf()),
        anchor: ProjectTruthAnchor {
            package_manager,
            tech_stack,
            declared_deps_count: deps.len(),
            real_files_count: file_count,
            top_dirs,
            recent_hot_dirs,
            git_branch,
            last_commit_at: last_commit_dt.map(|d| d.to_rfc3339()),
        },
        rel_paths,
        basenames,
        top_dirs_all,
        package_managers,
        deps,
        scripts,
        last_commit_dt,
        hot_dirs,
        renamed_paths,
    }
}

fn sample_git_activity(root: &Path) -> (Option<String>, Option<DateTime<Utc>>, HashSet<String>) {
    let (branch, log_out) = std::thread::scope(|s| {
        let h_br = s.spawn(|| {
            Command::new("git")
                .current_dir(root)
                .args(["rev-parse", "--abbrev-ref", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        });
        let h_log = s.spawn(|| {
            Command::new("git")
                .current_dir(root)
                .args(["log", "-n", "12", "--name-only", "--format=___CAGE_TS___%cI"])
                .output()
                .ok()
                .filter(|o| o.status.success())
        });
        (h_br.join().ok().flatten(), h_log.join().ok().flatten())
    });

    let mut last_dt = None;
    let mut hot_dirs = HashSet::new();
    if let Some(out) = log_out {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let t = line.trim();
            if let Some(ts) = t.strip_prefix("___CAGE_TS___") {
                if last_dt.is_none() {
                    last_dt = DateTime::parse_from_rfc3339(ts.trim())
                        .ok()
                        .map(|d| d.with_timezone(&Utc));
                }
            } else if let Some((top, _)) = t.split_once('/') {
                if !top.is_empty() && !top.starts_with('.') {
                    hot_dirs.insert(top.to_string());
                }
            }
        }
    }
    (branch, last_dt, hot_dirs)
}

fn collect_repo_memory_docs(root: &Path) -> Vec<RawSourceDoc> {
    let mut docs = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let Ok(canon_root) = fs::canonicalize(root) else {
        return docs;
    };

    // 1. Instruction & agent-memory files (root & depth <= 2 subdirs)
    let inst_names = [
        ("PROJECT_MEMORY.md", "项目核心记忆"),
        ("MEMORY.md", "项目显式记忆"),
        ("CLAUDE.md", "Claude Code"),
        ("CLAUDE.local.md", "Claude Code"),
        ("AGENTS.md", "多 Agent 指令"),
        ("GEMINI.md", "Gemini / Antigravity"),
        ("LESSONS.md", "历史踩坑教训"),
        ("KNOWLEDGE.md", "项目知识库"),
        ("RUNBOOK.md", "运维手册"),
        ("DELIVERY.md", "交付台账"),
        ("HANDOFF.md", "交接记录"),
        ("SOUL.md", "Agent 灵魂约定"),
        ("CONTEXT.md", "项目上下文"),
        ("CONVENTIONS.md", "编码约定"),
        (".cursorrules", "Cursor"),
        (".windsurfrules", "Windsurf"),
        (".clinerules", "Cline"),
    ];

    let walker = WalkDir::new(root)
        .max_depth(3)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git" | "node_modules" | "target" | "dist" | ".venv" | "__pycache__" | ".pytest_cache" | "vendor" | "third_party" | "external"
            )
        });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() && !entry.file_type().is_symlink() {
            continue;
        }
        let p = entry.path();
        let fname = entry.file_name().to_string_lossy();
        let matched_inst = inst_names.iter().find(|(n, _)| fname.eq_ignore_ascii_case(n));

        let rel_opt = if matched_inst.is_some() {
            Some(
                p.strip_prefix(root)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default(),
            )
        } else {
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if rel.starts_with(".cursor/rules/")
                || rel.starts_with(".trae/rules/")
                || rel.starts_with(".agent/rules/")
                || rel == ".github/copilot-instructions.md"
            {
                Some(rel)
            } else {
                None
            }
        };

        let Some(rel) = rel_opt else {
            continue;
        };
        let Ok(canon_p) = fs::canonicalize(p) else {
            continue;
        };
        if !canon_p.starts_with(&canon_root) || !canon_p.is_file() {
            continue;
        }

        if let Some((_, agent)) = matched_inst {
            if seen_paths.insert(canon_p) {
                if let Some(doc) =
                    read_markdown_doc(p, "instruction", agent, &rel, false, false, &canon_root)
                {
                    docs.push(doc);
                }
            }
            continue;
        }

        let agent = if rel.starts_with(".cursor/") {
            "Cursor"
        } else if rel.starts_with(".trae/") {
            "Trae"
        } else if rel.starts_with(".agent/") {
            "Antigravity"
        } else {
            "GitHub Copilot"
        };
        if seen_paths.insert(canon_p) {
            if let Some(doc) =
                read_markdown_doc(p, "instruction", agent, &rel, false, false, &canon_root)
            {
                docs.push(doc);
            }
        }
    }

    // 2. Root architecture/readme/decision docs
    for (name, is_readme) in [
        ("ARCHITECTURE.md", false),
        ("DECISIONS.md", false),
        ("DESIGN.md", false),
        ("TODO.md", false),
        ("README.md", true),
    ] {
        let p = root.join(name);
        if let Ok(canon_p) = fs::canonicalize(&p) {
            if canon_p.starts_with(&canon_root)
                && canon_p.is_file()
                && seen_paths.insert(canon_p)
            {
                if let Some(doc) =
                    read_markdown_doc(&p, "doc", "项目文档", name, is_readme, false, &canon_root)
                {
                    docs.push(doc);
                }
            }
        }
    }

    // 3. docs/ markdown files (sorted newest first, cap 24; tag plans/specs/releases as historical archives)
    let docs_dir = root.join("docs");
    if fs::canonicalize(&docs_dir).is_ok_and(|c| c.starts_with(&canon_root) && c.is_dir()) {
        let mut md_files: Vec<(PathBuf, PathBuf, std::time::SystemTime)> = Vec::new();
        for entry in WalkDir::new(&docs_dir).max_depth(3).into_iter().flatten() {
            if entry.file_type().is_file() || entry.file_type().is_symlink() {
                let p = entry.path();
                if p.extension()
                    .and_then(|s| s.to_str())
                    .map(|e| e.eq_ignore_ascii_case("md"))
                    .unwrap_or(false)
                {
                    let Ok(canon_p) = fs::canonicalize(p) else {
                        continue;
                    };
                    if !canon_p.starts_with(&canon_root) || !canon_p.is_file() {
                        continue;
                    }
                    let mtime = fs::metadata(&canon_p)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .unwrap_or(std::time::UNIX_EPOCH);
                    md_files.push((p.to_path_buf(), canon_p, mtime));
                }
            }
        }
        md_files.sort_by_key(|a| std::cmp::Reverse(a.2));
        for (p, canon_p, _) in md_files.into_iter().take(48) {
            if seen_paths.insert(canon_p) {
                let rel = p
                    .strip_prefix(root)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                let rel_lc = rel.to_ascii_lowercase();
                let is_archive = rel_lc.contains("/plans/")
                    || rel_lc.contains("/specs/")
                    || rel_lc.contains("/releases/")
                    || rel_lc.contains("/release-records/")
                    || rel_lc.contains("/release_records/")
                    || rel_lc.contains("changelog")
                    || rel_lc.contains("refactor-design");
                let agent_lbl = if is_archive { "历史方案/归档" } else { "项目文档" };
                if let Some(doc) =
                    read_markdown_doc(&p, "doc", agent_lbl, &rel, false, is_archive, &canon_root)
                {
                    docs.push(doc);
                }
            }
        }
    }

    docs
}

fn collect_claude_project_memory(
    home: &Path,
    root: &Path,
    docs: &mut Vec<RawSourceDoc>,
    timeline: &mut Vec<MemoryTimelineEvent>,
    include_sessions: bool,
) {
    let encoded = root.display().to_string().replace(['/', ' ', '_'], "-");
    let encoded_full = root.display().to_string().replace(['/', '.', '_', ' '], "-");
    let projects_dir = home.join(".claude").join("projects");
    let Some(canon_projects_dir) =
        crate::system::confined_non_symlink_under(home, &projects_dir, true)
    else {
        return;
    };
    let proj_name_lower = root
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let rd = match fs::read_dir(&canon_projects_dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    for e in rd.flatten() {
        let pdir = e.path();
        let Ok(dmeta) = fs::symlink_metadata(&pdir) else {
            continue;
        };
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            continue;
        }
        let Ok(canon_pdir) = fs::canonicalize(&pdir) else {
            continue;
        };
        if !canon_pdir.starts_with(&canon_projects_dir) {
            continue;
        }
        let dname = e.file_name().to_string_lossy().into_owned();
        if dname != encoded
            && dname != encoded_full
            && (proj_name_lower.len() < 3
                || !dname
                    .to_ascii_lowercase()
                    .ends_with(&format!("-{proj_name_lower}")))
        {
            continue;
        }
        // 1. Explicit ~/.claude/projects/<encoded>/memory/*.md
        let mem_dir = pdir.join("memory");
        if fs::symlink_metadata(&mem_dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            && fs::canonicalize(&mem_dir).is_ok_and(|c| c.starts_with(&canon_projects_dir))
        {
            if let Ok(mrd) = fs::read_dir(&mem_dir) {
                for me in mrd.flatten() {
                    let p = me.path();
                    let Ok(fmeta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if fmeta.file_type().is_symlink() || !fmeta.is_file() {
                        continue;
                    }
                    if p.extension().and_then(|s| s.to_str()) == Some("md") {
                        let fname = me.file_name().to_string_lossy().into_owned();
                        if let Some(doc) = read_markdown_doc(
                            &p,
                            "claude_memory",
                            "Claude 自动记忆",
                            &format!("memory/{fname}"),
                            false,
                            false,
                            &canon_projects_dir,
                        ) {
                            docs.push(doc);
                        }
                    }
                }
            }
        }

        // 2. Recent Claude Code session JSONLs (extract user goals & compaction summaries)
        if include_sessions {
            let mut jsonls: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
            if let Ok(srd) = fs::read_dir(&pdir) {
                for se in srd.flatten() {
                    let p = se.path();
                    let Ok(fmeta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if fmeta.file_type().is_symlink() || !fmeta.is_file() {
                        continue;
                    }
                    if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                        let Ok(canon_sp) = fs::canonicalize(&p) else {
                            continue;
                        };
                        if !canon_sp.starts_with(&canon_projects_dir) {
                            continue;
                        }
                        let mt = fmeta.modified().unwrap_or(std::time::UNIX_EPOCH);
                        jsonls.push((canon_sp, mt));
                    }
                }
            }
            jsonls.sort_by_key(|a| std::cmp::Reverse(a.1));
            for (sp, mt) in jsonls.into_iter().take(4) {
                if let Some((title, summary_md)) = extract_claude_session_summary(&sp) {
                    let dt = DateTime::<Utc>::from(mt);
                    let sz = summary_md.len() as u64;
                    docs.push(RawSourceDoc {
                        id: format!("src-claudesess-{}", stable_hash(&sp.display().to_string())),
                        kind: "claude_memory".into(),
                        agent_label: "Claude 会话记忆".into(),
                        title: format!("Claude 会话 · {}", truncate_chars(&title, 34)),
                        path: sp.display().to_string(),
                        content: summary_md,
                        size_bytes: sz,
                        updated_at: Some(dt),
                        is_readme_like: false,
                        is_historical_archive: false,
                    });
                    timeline.push(MemoryTimelineEvent {
                        timestamp: dt.to_rfc3339(),
                        kind: "claude_session".into(),
                        title: truncate_chars(&title, 64),
                        actor: "Claude Code".into(),
                        files: vec![sp.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()],
                        commit_hash: None,
                    });
                }
            }
        }
    }
}

fn extract_claude_session_summary(path: &Path) -> Option<(String, String)> {
    let raw = fs::read_to_string(path).ok()?;
    let mut user_goals = Vec::new();
    for line in raw.lines().take(120) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let role = v
            .get("message")
            .and_then(|m| m.get("role"))
            .and_then(|r| r.as_str())
            .or_else(|| v.get("type").and_then(|t| t.as_str()));
        if role != Some("user") {
            continue;
        }
        let text = v
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(|c| {
                if let Some(s) = c.as_str() {
                    Some(s.to_string())
                } else {
                    c.as_array().and_then(|arr| {
                        arr.iter()
                            .find_map(|item| item.get("text").and_then(|t| t.as_str()).map(|s| s.to_string()))
                    })
                }
            })
            .unwrap_or_default();
        let cleaned = text.trim();
        if cleaned.chars().count() >= 10
            && !cleaned.starts_with('<')
            && !cleaned.starts_with('[')
            && user_goals.len() < 5
        {
            user_goals.push(truncate_chars(cleaned.lines().next().unwrap_or(cleaned), 160));
        }
    }
    if user_goals.is_empty() {
        return None;
    }
    let title = user_goals[0].clone();
    let md = format!(
        "## 会话目标与关键决策\n{}",
        user_goals
            .iter()
            .map(|g| format!("- 决策/需求：{g}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    Some((title, md))
}

fn collect_codex_memories_and_threads(
    home: &Path,
    project_name: &str,
    project_path: &str,
    docs: &mut Vec<RawSourceDoc>,
    timeline: &mut Vec<MemoryTimelineEvent>,
) {
    // 1. Codex consolidated memories_1.sqlite (if populated)
    if project_name.len() >= 3 {
        if let Some(mem_db) = crate::system::resolve_confined_home_sqlite_db(
            home,
            Path::new(".codex/memories_1.sqlite"),
        ) {
            if let Ok(out) = Command::new("/usr/bin/sqlite3")
                .arg("-readonly")
                .arg("-json")
                .arg(&mem_db)
                .arg("SELECT thread_id, rollout_slug, rollout_summary, raw_memory, generated_at FROM stage1_outputs ORDER BY generated_at DESC LIMIT 200;")
                .output()
            {
                if out.status.success() {
                    if let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&out.stdout) {
                        let nn = project_name.to_ascii_lowercase();
                        let np = project_path.to_ascii_lowercase();
                        let mut matched = 0usize;
                        for row in rows {
                            if matched >= 4 {
                                break;
                            }
                            let slug = row.get("rollout_slug").and_then(|v| v.as_str()).unwrap_or("");
                            let summary = row.get("rollout_summary").and_then(|v| v.as_str()).unwrap_or("");
                            let raw_mem = row.get("raw_memory").and_then(|v| v.as_str()).unwrap_or("");
                            let combined = format!("{slug}\n{summary}\n{raw_mem}").to_ascii_lowercase();
                            if !combined.contains(&np) && !combined.contains(&nn) {
                                continue;
                            }
                            matched += 1;
                            let tid = row.get("thread_id").and_then(|v| v.as_str()).unwrap_or("codex");
                            let ts = row
                                .get("generated_at")
                                .and_then(|v| v.as_i64())
                                .and_then(|s| DateTime::<Utc>::from_timestamp(s, 0));
                            let title = if !slug.is_empty() {
                                format!("Codex 记忆 · {slug}")
                            } else {
                                format!("Codex 记忆 · {}", &tid[..tid.len().min(8)])
                            };
                            let content = if !raw_mem.trim().is_empty() { raw_mem } else { summary };
                            docs.push(RawSourceDoc {
                                id: format!("src-codexmem-{}", stable_hash(&format!("{tid}:{project_path}"))),
                                kind: "codex_memory".into(),
                                agent_label: "Codex 记忆库".into(),
                                title: title.clone(),
                                path: mem_db.display().to_string(),
                                content: content.to_string(),
                                size_bytes: content.len() as u64,
                                updated_at: ts,
                                is_readme_like: false,
                                is_historical_archive: false,
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Codex real project threads from ~/.codex/state_5.sqlite (90+ real project threads!)
    if let Some(state_db) =
        crate::system::resolve_confined_home_sqlite_db(home, Path::new(".codex/state_5.sqlite"))
    {
        let escaped_path = project_path.replace('\'', "''");
        let sql = format!(
            "SELECT id, title, updated_at FROM threads WHERE (cwd = '{escaped_path}' OR cwd LIKE '{escaped_path}/%') AND title != '' AND title NOT LIKE '[Orca:%' AND title != 'Guardian review' ORDER BY updated_at DESC LIMIT 8;"
        );
        if let Ok(out) = Command::new("/usr/bin/sqlite3")
            .arg("-readonly")
            .arg("-json")
            .arg(&state_db)
            .arg(&sql)
            .output()
        {
            if out.status.success() {
                if let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&out.stdout) {
                    if !rows.is_empty() {
                        let mut lines_md = Vec::new();
                        let mut latest_ts = None;
                        for row in &rows {
                            let raw_title = row.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
                            if raw_title.is_empty() {
                                continue;
                            }
                            let one_line = raw_title
                                .lines()
                                .map(|l| l.trim())
                                .filter(|l| !l.is_empty())
                                .collect::<Vec<_>>()
                                .join(" · ");
                            let short = truncate_chars(&one_line, 140);
                            let ts = row
                                .get("updated_at")
                                .and_then(|v| v.as_i64())
                                .and_then(|s| DateTime::<Utc>::from_timestamp(s, 0));
                            if latest_ts.is_none() {
                                latest_ts = ts;
                            }
                            lines_md.push(format!("- 决策/任务：{short}"));
                            if let Some(dt) = ts {
                                timeline.push(MemoryTimelineEvent {
                                    timestamp: dt.to_rfc3339(),
                                    kind: "codex_memory".into(),
                                    title: truncate_chars(&one_line, 64),
                                    actor: "Codex CLI".into(),
                                    files: vec!["~/.codex/state_5.sqlite".into()],
                                    commit_hash: None,
                                });
                            }
                        }
                        if !lines_md.is_empty() {
                            let body = format!("## Codex 项目历史任务与决策\n{}", lines_md.join("\n"));
                            docs.push(RawSourceDoc {
                                id: format!("src-codexthr-{}", stable_hash(project_path)),
                                kind: "codex_memory".into(),
                                agent_label: "Codex 会话库".into(),
                                title: format!("Codex 近期对话 ({} 条)", lines_md.len()),
                                path: state_db.display().to_string(),
                                size_bytes: body.len() as u64,
                                content: body,
                                updated_at: latest_ts,
                                is_readme_like: false,
                                is_historical_archive: false,
                            });
                        }
                    }
                }
            }
        }
    }
}

fn collect_antigravity_memories(
    home: &Path,
    project_path: &str,
    docs: &mut Vec<RawSourceDoc>,
    timeline: &mut Vec<MemoryTimelineEvent>,
) {
    let Some(db) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".gemini/antigravity/conversation_summaries.db"),
    ) else {
        return;
    };
    // Filter directly in SQLite (`title != ''` AND matching workspace URI!) so empty stubs never waste slots!
    let escaped = project_path.replace('\'', "''");
    let sql = format!(
        "SELECT conversation_id, title, preview, last_modified_time FROM conversation_summaries WHERE title != '' AND workspace_uris LIKE '%{escaped}%' ORDER BY last_modified_time DESC LIMIT 8;"
    );
    let out = Command::new("/usr/bin/sqlite3")
        .arg("-readonly")
        .arg("-json")
        .arg(&db)
        .arg(&sql)
        .output();
    let stdout = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return,
    };
    let rows: Vec<Value> = match serde_json::from_str(&stdout) {
        Ok(r) => r,
        Err(_) => return,
    };

    let brain_root = home.join(".gemini").join("antigravity").join("brain");
    let canon_brain_root = crate::system::confined_non_symlink_under(home, &brain_root, true);
    let mut conv_lines = Vec::new();
    let mut latest_dt = None;

    for row in rows {
        let cid = row.get("conversation_id").and_then(|v| v.as_str()).unwrap_or("");
        let title = row.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
        let mtime_s = row.get("last_modified_time").and_then(|v| v.as_str()).unwrap_or("");
        let dt = DateTime::parse_from_rfc3339(mtime_s)
            .ok()
            .map(|d| d.with_timezone(&Utc));
        if latest_dt.is_none() {
            latest_dt = dt;
        }
        if !title.is_empty() {
            conv_lines.push(format!("- 决策/阶段：{title}"));
            if !mtime_s.is_empty() {
                timeline.push(MemoryTimelineEvent {
                    timestamp: mtime_s.to_string(),
                    kind: "antigravity_session".into(),
                    title: truncate_chars(title, 64),
                    actor: "Antigravity".into(),
                    files: vec![format!("brain/{}", &cid[..cid.len().min(8)])],
                    commit_hash: None,
                });
            }
        }

        // Load real markdown artifacts produced inside ~/.gemini/antigravity/brain/<cid>/*.md
        let Some(ref canon_brain) = canon_brain_root else {
            continue;
        };
        if cid.is_empty() || cid.contains('/') || cid.contains('\\') || cid.contains("..") {
            continue;
        }
        let conv_brain = brain_root.join(cid);
        if !fs::symlink_metadata(&conv_brain).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            || !fs::canonicalize(&conv_brain).is_ok_and(|c| c.starts_with(canon_brain))
        {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&conv_brain) {
            for e in rd.flatten().take(4) {
                let p = e.path();
                if !fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
                    continue;
                }
                if p.extension().and_then(|s| s.to_str()) == Some("md") {
                    let fname = e.file_name().to_string_lossy().into_owned();
                    if fname.starts_with("teamwork_prompt_") {
                        continue;
                    }
                    if let Some(doc) = read_markdown_doc(
                        &p,
                        "antigravity",
                        "Antigravity 报告",
                        &format!("brain/{fname}"),
                        false,
                        true,
                        canon_brain,
                    ) {
                        docs.push(doc);
                    }
                }
            }
        }
    }

    if !conv_lines.is_empty() {
        let body = format!("## Antigravity 近期会话记录\n{}", conv_lines.join("\n"));
        docs.push(RawSourceDoc {
            id: format!("src-agysumm-{}", stable_hash(project_path)),
            kind: "antigravity".into(),
            agent_label: "Antigravity 会话".into(),
            title: format!("Antigravity 会话索引 ({} 条)", conv_lines.len()),
            path: db.display().to_string(),
            size_bytes: body.len() as u64,
            content: body,
            updated_at: latest_dt,
            is_readme_like: false,
            is_historical_archive: false,
        });
    }
}

fn collect_git_memory_timeline(root: &Path, timeline: &mut Vec<MemoryTimelineEvent>) {
    let out = Command::new("git")
        .current_dir(root)
        .args([
            "log",
            "-n",
            "10",
            "--format=%H|%cI|%an|%s",
            "--",
            "PROJECT_MEMORY.md",
            "MEMORY.md",
            "CLAUDE.md",
            "AGENTS.md",
            "GEMINI.md",
            "LESSONS.md",
            "README.md",
            "ARCHITECTURE.md",
            "docs",
        ])
        .output();
    let stdout = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return,
    };
    for line in stdout.lines() {
        let parts: Vec<&str> = line.splitn(4, '|').collect();
        if parts.len() < 4 {
            continue;
        }
        timeline.push(MemoryTimelineEvent {
            timestamp: parts[1].to_string(),
            kind: "git_doc_edit".into(),
            title: parts[3].to_string(),
            actor: parts[2].to_string(),
            files: vec!["记忆/文档变更".into()],
            commit_hash: Some(parts[0].chars().take(7).collect()),
        });
    }
}

fn read_markdown_doc(
    path: &Path,
    kind: &str,
    agent_label: &str,
    title: &str,
    is_readme_like: bool,
    is_historical_archive: bool,
    allowed_root: &Path,
) -> Option<RawSourceDoc> {
    let canon_path = fs::canonicalize(path).ok()?;
    if !canon_path.starts_with(allowed_root) {
        return None;
    }
    let meta = fs::metadata(&canon_path).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let raw = fs::read_to_string(&canon_path).ok()?;
    let content: String = if raw.len() > 260_000 {
        raw.chars().take(100_000).collect()
    } else {
        raw
    };
    let updated_at = meta.modified().ok().map(DateTime::<Utc>::from);
    Some(RawSourceDoc {
        id: format!("src-{}", stable_hash(&path.display().to_string())),
        kind: kind.into(),
        agent_label: agent_label.into(),
        title: title.into(),
        path: path.display().to_string(),
        content,
        size_bytes: meta.len(),
        updated_at,
        is_readme_like,
        is_historical_archive,
    })
}

fn batch_check_gitignored(root: &Path, paths: &[String]) -> HashSet<String> {
    let mut ignored = HashSet::new();
    if paths.is_empty() {
        return ignored;
    }
    let mut query_lines: Vec<String> = Vec::new();
    let mut seen_q: HashSet<String> = HashSet::new();
    for p in paths {
        let norm = p.strip_prefix("./").unwrap_or(p);
        if seen_q.insert(norm.to_string()) {
            query_lines.push(norm.to_string());
        }
        let no_slash = norm.trim_end_matches('/');
        if !no_slash.is_empty() && seen_q.insert(no_slash.to_string()) {
            query_lines.push(no_slash.to_string());
        }
    }
    let mut child = match Command::new("git")
        .current_dir(root)
        .args(["check-ignore", "--stdin", "--no-index"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return ignored,
    };
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let payload = query_lines.join("\n");
        let _ = stdin.write_all(payload.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    if let Ok(out) = child.wait_with_output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim().replace('\\', "/");
            if !trimmed.is_empty() {
                ignored.insert(trimmed.clone());
                ignored.insert(trimmed.trim_end_matches('/').to_string());
                ignored.insert(format!("{}/", trimmed.trim_end_matches('/')));
            }
        }
    }
    ignored
}

fn collect_doc_expected_absent_paths(doc: &RawSourceDoc, path_re: &Regex) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut in_code_fence = false;
    for raw_line in doc.content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || trimmed.is_empty() {
            continue;
        }
        if describes_expected_absent_path(trimmed) {
            for cap in path_re.captures_iter(trimmed) {
                let cand = cap
                    .get(1)
                    .or_else(|| cap.get(2))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                let norm = cand.strip_prefix("./").unwrap_or(cand).trim();
                if !norm.is_empty() {
                    out.insert(norm.to_string());
                    out.insert(norm.trim_end_matches('/').to_string());
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn assemble_project_detail(
    project_path: &str,
    project_name: &str,
    is_global: bool,
    is_git: bool,
    include_architecture: bool,
    raw_docs: Vec<RawSourceDoc>,
    truth: RepoTruth,
    mut timeline: Vec<MemoryTimelineEvent>,
) -> ProjectMemoryDetail {
    let project_id = stable_hash(project_path);
    let user_state = load_user_state();

    static PATH_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static SCRIPT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let path_re = PATH_RE.get_or_init(|| {
        Regex::new(
            r"`([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-/]+(?:\.[A-Za-z0-9_]+)?)`|`([A-Za-z0-9_.\-]+\.(?:rs|ts|tsx|js|jsx|py|go|vue|svelte|toml|json|yaml|yml|md|sh|sql|css|html))`",
        )
        .expect("valid path regex")
    });
    let script_re = SCRIPT_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(npm|pnpm|yarn|bun)\s+run\s+([a-zA-Z][a-zA-Z0-9:_\-]*)")
            .expect("valid script regex")
    });

    let mut sources = Vec::new();
    let mut facts = Vec::new();

    for doc in &raw_docs {
        let stale = is_doc_stale(doc.updated_at, truth.last_commit_dt, &truth.hot_dirs, &doc.content);
        let doc_exempt_paths = collect_doc_expected_absent_paths(doc, path_re);
        let extracted = extract_facts_from_doc(
            doc,
            &truth,
            is_global,
            stale,
            &doc_exempt_paths,
            path_re,
            script_re,
            &user_state,
        );
        let line_count = doc.content.lines().count();
        sources.push(MemorySourceItem {
            id: doc.id.clone(),
            kind: doc.kind.clone(),
            agent_label: doc.agent_label.clone(),
            title: doc.title.clone(),
            path: doc.path.clone(),
            size_bytes: doc.size_bytes,
            updated_at: doc.updated_at.map(|d| d.to_rfc3339()),
            line_count,
            fact_count: extracted.len(),
            drift_count: 0,
            stale,
        });
        facts.extend(extracted);
    }

    // Batch `.gitignore` verification (single git check-ignore call) so codegen/local-ignored paths never false-flag!
    if is_git && !is_global {
        if let Some(ref root) = truth.root {
            let missing_paths: Vec<String> = facts
                .iter()
                .flat_map(|f| f.referenced_paths.iter())
                .filter(|pc| !pc.exists)
                .map(|pc| pc.path.clone())
                .collect();
            let ignored = batch_check_gitignored(root, &missing_paths);
            if !ignored.is_empty() {
                for f in &mut facts {
                    if f.status != "hallucinated" && f.status != "stale" {
                        continue;
                    }
                    let mut ignored_hits: Vec<String> = Vec::new();
                    for pc in &mut f.referenced_paths {
                        if !pc.exists {
                            let norm = pc.path.strip_prefix("./").unwrap_or(&pc.path);
                            if ignored.contains(norm)
                                || ignored.contains(norm.trim_end_matches('/'))
                            {
                                pc.exists = true;
                                ignored_hits.push(pc.path.clone());
                            }
                        }
                    }
                    if !ignored_hits.is_empty() && f.referenced_paths.iter().all(|pc| pc.exists) {
                        f.status = "verified".into();
                        f.confidence = "EXTRACTED".into();
                        f.evidence = format!(
                            "路径 `{}` 命中 .gitignore（本地构建/代码生成或私有目录，未入库属正常）",
                            ignored_hits.join(", ")
                        );
                        f.fix_prompt = None;
                        f.suggested_fix = None;
                    }
                }
            }
        }
    }

    // Merge cached LLM distilled facts if present (with source fingerprint & source-existence guard — FM-6)
    let mut llm_distilled_at = None;
    let mut llm_summary = None;
    let current_fp = truth.root.as_deref().map(project_cache_fingerprint);
    if let Some(cache_path) = llm_cache_path(&project_id) {
        if let Ok(txt) = fs::read_to_string(&cache_path) {
            if let Ok(cached) = serde_json::from_str::<CachedLlmDistill>(&txt) {
                let fp_stale = match (&cached.source_fingerprint, &current_fp) {
                    (Some(saved), Some(curr)) => saved != curr,
                    _ => false,
                };
                llm_distilled_at = Some(cached.distilled_at.clone());
                llm_summary = Some(if fp_stale {
                    format!("{}（注：文档自上次 AI 提炼后已有变更，建议重新提炼）", cached.summary)
                } else {
                    cached.summary.clone()
                });
                timeline.push(MemoryTimelineEvent {
                    timestamp: cached.distilled_at,
                    kind: "llm_distill".into(),
                    title: format!("AI 深度提炼完成（{}）", cached.model),
                    actor: cached.model,
                    files: vec!["本地缓存快照".into()],
                    commit_hash: None,
                });
                for mut f in cached.facts {
                    // Drop cached LLM facts whose source file was deleted from disk (FM-6).
                    if !is_global
                        && !f.source_path.is_empty()
                        && f.source_path != project_path
                        && !Path::new(&f.source_path).exists()
                    {
                        continue;
                    }
                    // When underlying docs changed since LLM distill, stale LLM hallucination/conflict alerts are no longer authoritative.
                    if fp_stale && matches!(f.status.as_str(), "hallucinated" | "conflict") {
                        continue;
                    }
                    f.pinned = user_state.pinned_ids.contains(&f.id);
                    f.dismissed = user_state.dismissed_ids.contains(&f.id);
                    if !is_global && !f.referenced_paths.is_empty() {
                        for pc in &mut f.referenced_paths {
                            pc.exists = check_path_exists(&pc.path, &truth);
                        }
                        if f.referenced_paths.iter().any(|pc| !pc.exists) && f.status == "verified" {
                            f.status = "hallucinated".into();
                            f.confidence = "AMBIGUOUS".into();
                            f.evidence = format!("{}（经本地仓库二次验真：存在失效路径）", f.evidence);
                        }
                    }
                    f.confidence = confidence_for_fact(&f.status, &f.origin, &f.evidence);
                    facts.push(f);
                }
            }
        }
    }

    let archive_source_ids: HashSet<String> = raw_docs
        .iter()
        .filter(|d| d.is_historical_archive)
        .map(|d| d.id.clone())
        .collect();
    let conflicts = detect_cross_doc_conflicts(&mut facts, &truth.package_managers, &archive_source_ids);

    // Sort: pinned -> active -> hallucinated/conflict -> LLM -> high-importance active rules -> stale archives
    facts.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then(a.dismissed.cmp(&b.dismissed))
            .then(board_priority(a).cmp(&board_priority(b)))
            .then(b.importance.cmp(&a.importance))
    });

    let mut kept = Vec::new();
    let mut normal_budget = 64usize;
    let mut dismissed_budget = 32usize;
    for f in facts {
        if f.dismissed {
            // Dismissed facts never consume the active normal_budget (FM-1) while remaining inspectable/restorable!
            if dismissed_budget > 0 {
                dismissed_budget -= 1;
                kept.push(f);
            }
        } else if f.pinned
            || f.origin == "llm"
            || matches!(f.status.as_str(), "hallucinated" | "conflict")
        {
            kept.push(f);
        } else if normal_budget > 0 {
            normal_budget -= 1;
            kept.push(f);
        }
    }
    let mut facts = kept;

    // Graphify-style deterministic code structure, clustering & God Node analysis (on detail inspect)
    let mut architecture = if include_architecture && !is_global {
        truth
            .root
            .as_deref()
            .and_then(|root| crate::memory_graph::analyze_code_architecture(root, &truth.rel_paths, &facts))
    } else {
        None
    };

    // Symbol-level grounding (FM-8 / Rule 10): cross-check backticked code identifiers against real parsed files!
    if !is_global {
        if let Some(root) = truth.root.as_deref() {
            verify_fact_code_symbols(&mut facts, root);
        }
    }

    // Recompute per-source drift_count accurately after .gitignore exemption, conflict detection & symbol verification
    let mut drift_by_source: HashMap<&str, usize> = HashMap::new();
    for f in facts.iter().filter(|f| !f.dismissed) {
        if matches!(f.status.as_str(), "hallucinated" | "conflict" | "stale") {
            *drift_by_source.entry(f.source_id.as_str()).or_insert(0) += 1;
        }
    }
    for s in &mut sources {
        s.drift_count = *drift_by_source.get(s.id.as_str()).unwrap_or(&0);
    }

    timeline.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    timeline.truncate(24);

    let active_facts: Vec<&MemoryFact> = facts.iter().filter(|f| !f.dismissed).collect();
    let verified_count = active_facts.iter().filter(|f| f.status == "verified").count();
    let stale_count = active_facts.iter().filter(|f| f.status == "stale").count();
    let hallucinated_count = active_facts.iter().filter(|f| f.status == "hallucinated").count();
    let conflict_count = conflicts.len();
    let pinned_count = active_facts.iter().filter(|f| f.pinned).count();

    // Proportional calibrated trust score:
    // strict on small repos (<=10 facts: ~12pt/hallucination), smoothly scaled on large repos so
    // isolated issues flag clearly without unfairly trashing a 50-fact well-documented repository.
    let denom = (active_facts.len().max(10)) as f64;
    let scale = (10.0 / denom).min(1.0);
    let hall_penalty = (hallucinated_count as f64) * (4.0 + 8.0 * scale);
    let conf_penalty = (conflict_count as f64) * (4.0 + 6.0 * scale);
    let stale_penalty = ((stale_count as f64) * (1.2 + 1.8 * scale)).min(18.0);
    let penalty = (hall_penalty + conf_penalty + stale_penalty).round() as i32;
    let trust_score = (100 - penalty).clamp(15, 100) as u8;

    let mut bucket_map: HashMap<&str, usize> = HashMap::new();
    for s in &sources {
        *bucket_map.entry(s.kind.as_str()).or_insert(0) += 1;
    }
    let bucket_defs = [
        ("instruction", "核心指令"),
        ("doc", "项目文档"),
        ("claude_memory", "Claude 记忆"),
        ("codex_memory", "Codex 会话/记忆"),
        ("antigravity", "Antigravity"),
        ("agent_memory", "其他 Agent"),
    ];
    let source_buckets = bucket_defs
        .into_iter()
        .filter_map(|(k, label)| {
            let c = *bucket_map.get(k).unwrap_or(&0);
            if c > 0 {
                Some(SourceBucketCount {
                    kind: k.into(),
                    label: label.into(),
                    count: c,
                })
            } else {
                None
            }
        })
        .collect();

    let graph = build_memory_graph(
        project_name,
        &truth.anchor,
        &sources,
        &facts,
        &conflicts,
        architecture.as_ref(),
    );

    if let Some(ref mut arch) = architecture {
        let mut cs = crate::memory_graph::EdgeConfidenceSummary::default();
        for e in &graph.edges {
            match e.confidence.as_str() {
                "EXTRACTED" => cs.extracted += 1,
                "AMBIGUOUS" => cs.ambiguous += 1,
                _ => cs.inferred += 1,
            }
        }
        arch.confidence_summary = cs;
    }

    let summary = ProjectMemorySummary {
        id: project_id,
        name: project_name.to_string(),
        path: project_path.to_string(),
        is_git,
        is_global,
        last_code_commit: truth.anchor.last_commit_at.clone(),
        total_sources: sources.len(),
        total_facts: active_facts.len(),
        verified_count,
        stale_count,
        hallucinated_count,
        conflict_count,
        pinned_count,
        trust_score,
        llm_distilled_at,
        source_buckets,
    };

    let auto_fixable_count = facts
        .iter()
        .filter(|f| {
            !f.dismissed
                && f.editable
                && f.suggested_fix
                    .as_ref()
                    .map(|sf| sf.confidence == "high")
                    .unwrap_or(false)
        })
        .count();
    let undo_history = load_undo_history_for_project(project_path);
    let topics = crate::memory_qa::extract_project_topics(&raw_docs);

    ProjectMemoryDetail {
        summary,
        truth_anchor: truth.anchor,
        sources,
        facts,
        conflicts,
        timeline,
        graph,
        llm_summary,
        undo_history,
        auto_fixable_count,
        topics,
        architecture,
        scanned_at: Some(Utc::now().to_rfc3339()),
        from_cache: false,
    }
}

/// Symbol-level grounding (FM-8 / Rule 10):
/// For active `verified` facts citing a real parsed source file (`.rs`/`.ts`/`.tsx`/`.py`/`.go`/`.js`),
/// verify backticked code identifiers (`foo_bar()`, `MyStruct`, `do_thing`) against BOTH the code graph's
/// `file_symbols` and the cited file's raw contents (zero false positives on private/local helpers).
fn verify_fact_code_symbols(facts: &mut [MemoryFact], root: &Path) {
    let Some(file_symbols) = crate::memory_graph::lookup_cached_file_symbols(root) else {
        return;
    };
    if file_symbols.is_empty() {
        return;
    }
    static BACKTICK_SYM_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let sym_re = BACKTICK_SYM_RE.get_or_init(|| {
        Regex::new(r"`([A-Za-z_][A-Za-z0-9_]{3,48})(?:\(\))?`").expect("valid symbol regex")
    });

    let all_repo_symbols: HashSet<&str> = file_symbols
        .values()
        .flat_map(|v| v.iter().map(|s| s.as_str()))
        .collect();
    let mut file_text_cache: HashMap<String, String> = HashMap::new();

    for fact in facts.iter_mut() {
        if fact.dismissed || fact.status != "verified" || fact.origin == "llm" {
            continue;
        }
        let line_text = fact.raw_line.as_deref().unwrap_or(&fact.detail);
        if describes_expected_absent_path(line_text) {
            continue;
        }
        // Only check facts explicitly anchored to at least one existing parsed source code file.
        let code_files: Vec<String> = fact
            .referenced_paths
            .iter()
            .filter(|pc| pc.exists)
            .filter_map(|pc| {
                let norm = pc.path.strip_prefix("./").unwrap_or(&pc.path);
                let matched_rel = if file_symbols.contains_key(norm) {
                    Some(norm.to_string())
                } else {
                    file_symbols
                        .keys()
                        .find(|k| k.ends_with(&format!("/{norm}")))
                        .cloned()
                }?;
                // Require the file to have at least 1 parsed symbol so non-code/unparsed files are skipped.
                file_symbols
                    .get(&matched_rel)
                    .filter(|v| !v.is_empty())
                    .map(|_| matched_rel)
            })
            .collect();
        if code_files.is_empty() {
            continue;
        }

        let mut missing_syms: Vec<String> = Vec::new();
        for cap in sym_re.captures_iter(line_text) {
            let Some(m0) = cap.get(0) else { continue };
            let Some(sym_m) = cap.get(1) else { continue };
            let raw_span = m0.as_str();
            let sym = sym_m.as_str();
            let is_call_syntax = raw_span.ends_with("()`");
            let is_snake_code = sym.contains('_') && sym.chars().any(|c| c.is_ascii_lowercase());
            let is_camel_type = sym.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && sym.chars().any(|c| c.is_ascii_lowercase())
                && sym.chars().skip(1).any(|c| c.is_ascii_uppercase());
            if !(is_call_syntax || is_snake_code || is_camel_type) {
                continue;
            }
            if sym.len() < 5 || is_command_negated_in_line(line_text, m0.start(), m0.end()) {
                continue;
            }
            // Skip well-known framework/stdlib/protocol names
            if matches!(
                sym,
                "HashMap" | "HashSet" | "BTreeMap" | "PathBuf" | "DateTime" | "Option" | "Result"
                    | "String" | "VecDeque" | "OnceLock" | "TypeScript" | "JavaScript" | "GraphQL"
                    | "PostgreSQL" | "SQLite" | "GitHub" | "GitLab" | "OpenAI" | "Anthropic"
                    | "ClaudeCode" | "TailWind" | "TailwindCSS" | "WebSocket" | "LocalStorage"
                    | "useState" | "useEffect" | "useMemo" | "useCallback" | "useRef"
            ) {
                continue;
            }
            // 1. Check symbol graph first (fast path)
            if all_repo_symbols.contains(sym) {
                continue;
            }
            // 2. Confirm against actual raw text of every cited code file (zero false positives on private fns/fields!)
            let found_in_cited_files = code_files.iter().any(|rel| {
                let text = file_text_cache.entry(rel.clone()).or_insert_with(|| {
                    fs::read_to_string(root.join(rel)).unwrap_or_default()
                });
                text.contains(sym)
            });
            if !found_in_cited_files && !missing_syms.iter().any(|s| s == sym) {
                missing_syms.push(sym.to_string());
            }
        }

        if !missing_syms.is_empty() {
            let syms_joined = missing_syms.join("`, `");
            let files_joined = code_files.join(", ");
            fact.status = "hallucinated".into();
            fact.confidence = "AMBIGUOUS".into();
            fact.evidence = format!(
                "符号级漂移告警：文件 `{files_joined}` 存在，但引用的代码符号 `{syms_joined}` 在对应源码与符号图中均未找到（可能已重命名或删除）"
            );
            let ln = fact.line_number.unwrap_or(1);
            fact.fix_prompt = Some(format!(
                "请核对 `{}` 第 {ln} 行：引用的符号 `{syms_joined}` 在 `{files_joined}` 中已不存在，请更新为最新符号名或移除过时说明。",
                fact.source_label
            ));
        }
    }
}

fn empty_project_detail(path: &str, name: &str, is_global: bool) -> ProjectMemoryDetail {
    ProjectMemoryDetail {
        summary: ProjectMemorySummary {
            id: stable_hash(path),
            name: name.into(),
            path: path.into(),
            is_git: false,
            is_global,
            last_code_commit: None,
            total_sources: 0,
            total_facts: 0,
            verified_count: 0,
            stale_count: 0,
            hallucinated_count: 0,
            conflict_count: 0,
            pinned_count: 0,
            trust_score: 100,
            llm_distilled_at: None,
            source_buckets: vec![],
        },
        truth_anchor: ProjectTruthAnchor {
            package_manager: None,
            tech_stack: vec![],
            declared_deps_count: 0,
            real_files_count: 0,
            top_dirs: vec![],
            recent_hot_dirs: vec![],
            git_branch: None,
            last_commit_at: None,
        },
        sources: vec![],
        facts: vec![],
        conflicts: vec![],
        timeline: vec![],
        graph: MemoryGraph {
            nodes: vec![],
            edges: vec![],
        },
        llm_summary: None,
        undo_history: vec![],
        auto_fixable_count: 0,
        topics: vec![],
        architecture: None,
        scanned_at: Some(Utc::now().to_rfc3339()),
        from_cache: false,
    }
}

fn status_priority(status: &str) -> u8 {
    match status {
        "hallucinated" => 0,
        "conflict" => 1,
        "stale" => 2,
        "verified" => 3,
        _ => 4,
    }
}

fn board_priority(f: &MemoryFact) -> u8 {
    if f.status == "hallucinated" {
        return 0;
    }
    if f.status == "conflict" {
        return 1;
    }
    if f.origin == "llm" {
        return 2;
    }
    if f.source_kind == "instruction" && f.status != "stale" {
        return 3;
    }
    if f.status == "verified" {
        return 4;
    }
    if f.status == "stale" {
        return 5;
    }
    6
}

fn is_doc_stale(
    doc_mtime: Option<DateTime<Utc>>,
    last_commit: Option<DateTime<Utc>>,
    hot_dirs: &HashSet<String>,
    content: &str,
) -> bool {
    let (Some(dm), Some(lc)) = (doc_mtime, last_commit) else {
        return false;
    };
    let lag_days = (lc - dm).num_days();
    if lag_days < 14 {
        return false;
    }
    if hot_dirs.is_empty() {
        return lag_days >= 30;
    }
    hot_dirs.iter().any(|d| content.contains(d))
}

#[allow(clippy::too_many_arguments)]
fn extract_facts_from_doc(
    doc: &RawSourceDoc,
    truth: &RepoTruth,
    is_global: bool,
    doc_stale: bool,
    doc_exempt_paths: &HashSet<String>,
    path_re: &Regex,
    script_re: &Regex,
    user_state: &MemoryUserState,
) -> Vec<MemoryFact> {
    let all_lines: Vec<&str> = doc.content.lines().collect();
    let doc_sha256 = sha256_text(&doc.content);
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
            doc_exempt_paths,
            truth,
            is_global,
            doc_stale,
            doc.is_historical_archive,
            script_re,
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
        let suggested_fix = if editable && (status == "hallucinated" || status == "stale") {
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

fn compute_fact_importance(doc: &RawSourceDoc, heading: &str, category: &str, text: &str) -> u8 {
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

pub(crate) fn describes_expected_absent_path_pub(text: &str) -> bool {
    describes_expected_absent_path(text)
}

fn describes_expected_absent_path(text: &str) -> bool {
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

#[allow(clippy::too_many_arguments)]
fn evaluate_fact_grounding(
    text: &str,
    source_label: &str,
    line_num: usize,
    ref_paths: &[PathCheck],
    doc_exempt_paths: &HashSet<String>,
    truth: &RepoTruth,
    is_global: bool,
    doc_stale: bool,
    doc_is_archive: bool,
    script_re: &Regex,
) -> (String, String, Option<String>) {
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

fn check_path_exists(candidate: &str, truth: &RepoTruth) -> bool {
    // Strip EXACT "./" prefix only (never strip leading "." from `.github/` or `.cursor/`!)
    let norm = candidate
        .strip_prefix("./")
        .unwrap_or(candidate)
        .trim_end_matches('/');
    if truth.rel_paths.contains(norm) || truth.basenames.contains(norm) {
        return true;
    }
    if truth
        .rel_paths
        .iter()
        .any(|p| p.ends_with(&format!("/{norm}")) || p == norm)
    {
        return true;
    }
    // Direct filesystem check prevents ANY walker depth/cap/hidden-folder false positive!
    // Also check common extensionless module targets (e.g. `db/schema` -> `db/schema.ts` / `db/schema/index.ts`)
    let suffixes = ["", ".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".rs", ".vue", "/index.ts", "/index.js"];
    for sfx in suffixes {
        let cand_rel = format!("{norm}{sfx}");
        if truth.rel_paths.contains(&cand_rel)
            || truth.rel_paths.iter().any(|p| p.ends_with(&format!("/{cand_rel}")))
        {
            return true;
        }
        if let Some(ref root) = truth.root {
            if root.join(&cand_rel).exists() {
                return true;
            }
            for sub in ["frontend", "backend", "apps/desktop", "apps/web", "apps/admin", "apps/site", "src-tauri", "core"] {
                if root.join(sub).join(&cand_rel).exists() {
                    return true;
                }
            }
        }
    }
    false
}

fn is_verifiable_repo_path(s: &str, truth: &RepoTruth, _is_readme_like: bool) -> bool {
    let t = s.trim();
    // Only verify concrete repo-relative paths containing `/` (bare filenames are usually runtime data, endpoints, or remote scripts)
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

fn contains_keyword_bounded(haystack_lc: &str, kw: &str) -> bool {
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
        let left_ok = if kw_bytes[0].is_ascii_alphanumeric() {
            pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric()
        } else {
            true
        };
        let right_ok = if kw_bytes[kw_bytes.len() - 1].is_ascii_alphanumeric() {
            end >= bytes.len() || !bytes[end].is_ascii_alphanumeric()
        } else {
            true
        };
        if left_ok && right_ok {
            // Check BOTH local prefix AND suffix for negation ("禁止 npm run", "SQLite 已废弃", "deprecated") (FM-2).
            if !is_command_negated_in_line(haystack_lc, pos, end) {
                return true;
            }
        }
        start = pos + 1;
    }
    false
}

fn is_authoritative_conflict_source(f: &MemoryFact, archive_source_ids: &HashSet<String>) -> bool {
    if f.dismissed || archive_source_ids.contains(&f.source_id) {
        return false;
    }
    // Exclude passive/ephemeral chat session logs from overriding curated instruction/project docs (FM-2/FM-3).
    matches!(f.source_kind.as_str(), "instruction" | "doc" | "claude_memory")
        && !f.source_label.starts_with("会话 ·")
}

fn detect_cross_doc_conflicts(
    facts: &mut [MemoryFact],
    package_managers: &HashSet<String>,
    archive_source_ids: &HashSet<String>,
) -> Vec<MemoryConflict> {
    let mut conflicts = Vec::new();
    let is_hybrid_pm = package_managers.len() > 1;
    let topic_pairs: &[(&str, &[&str], &[&str], &str)] = &[
        ("包管理器约定", &["pnpm"], &["npm install", "npm run", "yarn "], "一份记忆指定 pnpm，另一份提及 npm/yarn"),
        ("数据库选型", &["postgresql", "postgres"], &["sqlite", "mongodb"], "不同记忆文档对主数据库选型描述不一致"),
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

fn build_memory_graph(
    project_name: &str,
    truth_anchor: &ProjectTruthAnchor,
    sources: &[MemorySourceItem],
    facts: &[MemoryFact],
    conflicts: &[MemoryConflict],
    architecture: Option<&crate::memory_graph::ArchitectureInsights>,
) -> MemoryGraph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut edge_dedup: HashSet<(String, String, String)> = HashSet::new();

    let mut push_edge = |from: String, to: String, kind: &str, label: Option<String>, confidence: &str| {
        let key = (from.clone(), to.clone(), kind.to_string());
        if edge_dedup.insert(key) {
            edges.push(GraphEdge {
                from,
                to,
                kind: kind.to_string(),
                label,
                confidence: confidence.to_string(),
            });
        }
    };

    let active_facts: Vec<&MemoryFact> = facts.iter().filter(|f| !f.dismissed).collect();
    let total_issues = active_facts
        .iter()
        .filter(|f| matches!(f.status.as_str(), "hallucinated" | "conflict"))
        .count();

    nodes.push(GraphNode {
        id: "root".into(),
        kind: "project".into(),
        label: project_name.into(),
        status: if total_issues > 0 { "hallucinated" } else { "verified" }.into(),
        category: "project".into(),
        ref_id: None,
        subtitle: Some(
            if truth_anchor.tech_stack.is_empty() {
                format!("{} 份记忆源", sources.len())
            } else {
                truth_anchor.tech_stack.join(" · ")
            },
        ),
        count: active_facts.len(),
        fixable: false,
        pinned: false,
    });

    // Count active facts per source so every source with active facts is included
    let mut active_by_source: HashMap<&str, Vec<&MemoryFact>> = HashMap::new();
    for f in &active_facts {
        active_by_source.entry(f.source_id.as_str()).or_default().push(f);
    }

    let mut sorted_sources: Vec<&MemorySourceItem> = sources.iter().collect();
    sorted_sources.sort_by(|a, b| {
        b.drift_count
            .cmp(&a.drift_count)
            .then((b.kind == "instruction").cmp(&(a.kind == "instruction")))
            .then(
                active_by_source
                    .get(b.id.as_str())
                    .map(|v| v.len())
                    .unwrap_or(0)
                    .cmp(&active_by_source.get(a.id.as_str()).map(|v| v.len()).unwrap_or(0)),
            )
            .then(a.title.cmp(&b.title))
    });

    let mut chosen_sources: Vec<&MemorySourceItem> = Vec::new();
    let mut chosen_src_ids: HashSet<String> = HashSet::new();
    for s in sorted_sources {
        let has_active = active_by_source.contains_key(s.id.as_str());
        if has_active || chosen_sources.len() < 16 {
            chosen_src_ids.insert(s.id.clone());
            chosen_sources.push(s);
        }
    }

    // Layer 1: Source Ecosystem Groups (`group:<kind>`)
    let group_labels: HashMap<&str, &str> = HashMap::from([
        ("instruction", "核心指令"),
        ("doc", "项目文档"),
        ("claude_memory", "Claude 记忆"),
        ("codex_memory", "Codex 会话"),
        ("antigravity", "Antigravity"),
        ("agent_memory", "其他 Agent"),
    ]);
    let mut group_counts: HashMap<String, (usize, usize)> = HashMap::new();
    for s in &chosen_sources {
        let ent = group_counts.entry(s.kind.clone()).or_insert((0, 0));
        ent.0 += 1;
        ent.1 += s.drift_count;
    }
    let group_order = [
        "instruction",
        "doc",
        "claude_memory",
        "codex_memory",
        "antigravity",
        "agent_memory",
    ];
    for kind in group_order {
        if let Some(&(cnt, drift)) = group_counts.get(kind) {
            let gid = format!("group:{kind}");
            let label = group_labels.get(kind).copied().unwrap_or(kind);
            nodes.push(GraphNode {
                id: gid.clone(),
                kind: "group".into(),
                label: label.into(),
                status: if drift > 0 { "hallucinated" } else { "verified" }.into(),
                category: kind.into(),
                ref_id: Some(kind.into()),
                subtitle: Some(if drift > 0 {
                    format!("{cnt} 份 · 异常 {drift}")
                } else {
                    format!("{cnt} 份")
                }),
                count: cnt,
                fixable: false,
                pinned: false,
            });
            push_edge("root".into(), gid, "contains", None, "EXTRACTED");
        }
    }

    // Layer 2: ALL relevant Memory Sources
    for s in &chosen_sources {
        let fact_cnt = active_by_source.get(s.id.as_str()).map(|v| v.len()).unwrap_or(0);
        let has_conflict = active_by_source
            .get(s.id.as_str())
            .map(|v| v.iter().any(|f| f.status == "conflict"))
            .unwrap_or(false);
        let st = if s.drift_count > 0 {
            if has_conflict
                && !active_by_source
                    .get(s.id.as_str())
                    .map(|v| v.iter().any(|f| f.status == "hallucinated"))
                    .unwrap_or(false)
            {
                "conflict"
            } else {
                "hallucinated"
            }
        } else if s.stale {
            "stale"
        } else {
            "verified"
        };
        let sub = if s.drift_count > 0 {
            format!("{} · {} 条 · 异常 {}", s.agent_label, fact_cnt, s.drift_count)
        } else if s.stale {
            format!("{} · {} 条 · 长期未更新", s.agent_label, fact_cnt)
        } else {
            format!("{} · {} 条", s.agent_label, fact_cnt)
        };
        nodes.push(GraphNode {
            id: s.id.clone(),
            kind: "source".into(),
            label: truncate_chars(&s.title, 48),
            status: st.into(),
            category: s.kind.clone(),
            ref_id: Some(s.id.clone()),
            subtitle: Some(sub),
            count: fact_cnt,
            fixable: false,
            pinned: false,
        });
        let parent_group = format!("group:{}", s.kind);
        if group_counts.contains_key(&s.kind) {
            push_edge(parent_group, s.id.clone(), "contains", None, "EXTRACTED");
        } else {
            push_edge("root".into(), s.id.clone(), "contains", None, "EXTRACTED");
        }
    }

    // Layer 3: ALL Active Memory Facts + Layer 4: Code Anchors (Real Files, God Nodes, Ghost Paths, Rename Targets, Modules/Toolchain)
    let mut added_fact_ids: HashSet<String> = HashSet::new();
    let mut code_nodes_map: HashMap<String, GraphNode> = HashMap::new();
    let mut code_order: Vec<String> = Vec::new();

    let god_map: HashMap<&str, &crate::memory_graph::GodNode> = architecture
        .map(|a| a.god_nodes.iter().map(|g| (g.path.as_str(), g)).collect())
        .unwrap_or_default();

    let mut ensure_code_node = |code_id: String,
                                label: String,
                                status: &str,
                                category: &str,
                                ref_path: String|
     -> bool {
        if let Some(existing) = code_nodes_map.get_mut(&code_id) {
            existing.count += 1;
            if status == "hallucinated" {
                existing.status = "hallucinated".into();
            }
            if category == "god_node" {
                existing.category = "god_node".into();
            }
            true
        } else {
            code_order.push(code_id.clone());
            code_nodes_map.insert(
                code_id.clone(),
                GraphNode {
                    id: code_id,
                    kind: "code".into(),
                    label,
                    status: status.into(),
                    category: category.into(),
                    ref_id: Some(ref_path),
                    subtitle: None,
                    count: 1,
                    fixable: false,
                    pinned: false,
                },
            );
            false
        }
    };

    for f in &active_facts {
        if !chosen_src_ids.contains(&f.source_id) {
            continue;
        }
        added_fact_ids.insert(f.id.clone());
        let line_hint = f
            .line_number
            .map(|n| format!("{} · 第 {n} 行", f.source_label))
            .unwrap_or_else(|| f.source_label.clone());
        nodes.push(GraphNode {
            id: f.id.clone(),
            kind: "fact".into(),
            label: truncate_chars(&f.title, 54),
            status: f.status.clone(),
            category: f.category.clone(),
            ref_id: Some(f.id.clone()),
            subtitle: Some(truncate_chars(&line_hint, 44)),
            count: f.referenced_paths.len(),
            fixable: f.suggested_fix.is_some(),
            pinned: f.pinned,
        });
        push_edge(
            f.source_id.clone(),
            f.id.clone(),
            "extracts",
            None,
            if f.origin == "llm" { "INFERRED" } else { "EXTRACTED" },
        );

        // Code anchors from explicit referenced paths
        let mut linked_any_code = false;
        for pc in &f.referenced_paths {
            let norm = pc.path.trim_start_matches("./").trim_end_matches('/');
            if norm.is_empty() {
                continue;
            }
            linked_any_code = true;
            let cid = format!("code:{norm}");
            let is_broken = !pc.exists && f.status != "verified";
            let st = if !is_broken { "verified" } else { "hallucinated" };
            let cat = if god_map.contains_key(norm) {
                "god_node"
            } else if norm.contains('.') {
                "file"
            } else {
                "dir"
            };
            ensure_code_node(cid.clone(), norm.to_string(), st, cat, norm.to_string());
            push_edge(
                f.id.clone(),
                cid.clone(),
                if !is_broken { "references" } else { "broken_ref" },
                None,
                if !is_broken { "EXTRACTED" } else { "AMBIGUOUS" },
            );

            // If this ghost path has a deterministic rename/fuzzy suggestion, connect ghost -> real target!
            if is_broken {
                if let Some(ref sf) = f.suggested_fix {
                    if matches!(sf.kind.as_str(), "path_rename" | "path_fuzzy") {
                        let old_norm = sf.old_token.trim_start_matches("./").trim_end_matches('/');
                        let new_norm = sf.new_token.trim_start_matches("./").trim_end_matches('/');
                        if old_norm == norm && !new_norm.is_empty() {
                            let target_cid = format!("code:{new_norm}");
                            ensure_code_node(
                                target_cid.clone(),
                                new_norm.to_string(),
                                "verified",
                                "rename_target",
                                new_norm.to_string(),
                            );
                            push_edge(
                                cid,
                                target_cid,
                                "rename_hint",
                                Some(sf.label.clone()),
                                if sf.kind == "path_rename" { "EXTRACTED" } else { "INFERRED" },
                            );
                        }
                    }
                }
            }
        }

        // Toolchain anchor when package manager drift or command fact mentions pm
        if let Some(ref pm) = truth_anchor.package_manager {
            let text_lc = format!("{} {}", f.title, f.detail).to_ascii_lowercase();
            let mentions_pm = ["pnpm", "npm ", "yarn ", "bun ", "cargo "]
                .iter()
                .any(|k| text_lc.contains(k));
            if mentions_pm {
                let cid = format!("code:toolchain:{pm}");
                let is_drift = f
                    .suggested_fix
                    .as_ref()
                    .map(|sf| sf.kind == "command_pm")
                    .unwrap_or(false)
                    || (f.status == "hallucinated" && f.evidence.contains(pm));
                ensure_code_node(
                    cid.clone(),
                    format!("包管理器 · {pm}"),
                    "verified",
                    "toolchain",
                    pm.clone(),
                );
                push_edge(
                    f.id.clone(),
                    cid,
                    if is_drift { "broken_ref" } else { "references" },
                    None,
                    if is_drift { "AMBIGUOUS" } else { "EXTRACTED" },
                );
                linked_any_code = true;
            }
        }

        // Top-level directory module anchor when a fact mentions a real repo directory
        if !linked_any_code {
            let combined = format!("{} {}", f.title, f.detail);
            for dir in &truth_anchor.top_dirs {
                if dir.len() >= 3
                    && (combined.contains(&format!("{dir}/")) || combined.contains(&format!("`{dir}`")))
                {
                    let cid = format!("code:dir:{dir}");
                    ensure_code_node(
                        cid.clone(),
                        format!("{dir}/"),
                        "verified",
                        "dir",
                        dir.clone(),
                    );
                    push_edge(f.id.clone(), cid, "references", None, "INFERRED");
                    break;
                }
            }
        }
    }

    // Graphify Fusion: surface top God Nodes (architectural hubs, including undocumented blind spots)
    // and deterministic cross-hub `imports` edges directly inside the Layer 4 code anchor column!
    if let Some(arch) = architecture {
        for g in arch.god_nodes.iter().take(6) {
            let cid = format!("code:{}", g.path);
            let st = if g.undocumented { "stale" } else { "verified" };
            let already_linked =
                ensure_code_node(cid.clone(), g.path.clone(), st, "god_node", g.path.clone());
            // Connect to root when no fact references this God Node so hubs are always reachable in topology
            if !already_linked {
                push_edge(
                    "root".into(),
                    cid,
                    "community_member",
                    Some(g.community_label.clone()),
                    "EXTRACTED",
                );
            }
        }
        for b in arch.cross_bridges.iter().take(10) {
            let from_cid = format!("code:{}", b.from_file);
            let to_cid = format!("code:{}", b.to_file);
            if code_nodes_map.contains_key(&from_cid) && code_nodes_map.contains_key(&to_cid) {
                push_edge(
                    from_cid,
                    to_cid,
                    "imports",
                    Some(format!("{} → {}", b.from_community, b.to_community)),
                    &b.confidence,
                );
            }
        }
    }

    // Finalize code anchor subtitles & append in deterministic order (ghost paths -> God Nodes -> rename targets -> ref count)
    code_order.sort_by(|a, b| {
        let na = &code_nodes_map[a];
        let nb = &code_nodes_map[b];
        (nb.status == "hallucinated")
            .cmp(&(na.status == "hallucinated"))
            .then((nb.category == "god_node").cmp(&(na.category == "god_node")))
            .then((nb.category == "rename_target").cmp(&(na.category == "rename_target")))
            .then(nb.count.cmp(&na.count))
            .then(na.label.cmp(&nb.label))
    });
    for cid in code_order {
        if let Some(mut cn) = code_nodes_map.remove(&cid) {
            if cn.category == "god_node" {
                if let Some(g) = god_map.get(cn.label.as_str()) {
                    let blind = if g.undocumented { " · 无文档覆盖" } else { "" };
                    cn.subtitle = Some(format!(
                        "核心枢纽 · 被依赖 {} · {}{}",
                        g.in_degree, g.community_label, blind
                    ));
                } else {
                    cn.subtitle = Some(format!("核心枢纽 · {} 处关联", cn.count));
                }
            } else {
                let state_txt = if cn.status == "hallucinated" {
                    "不存在"
                } else if cn.category == "rename_target" {
                    "建议迁移目标"
                } else if cn.category == "toolchain" {
                    "仓库锁文件锚点"
                } else {
                    "真实存在"
                };
                cn.subtitle = Some(format!("{state_txt} · {} 处关联", cn.count));
            }
            nodes.push(cn);
        }
    }

    for c in conflicts {
        if added_fact_ids.contains(&c.left_fact_id) && added_fact_ids.contains(&c.right_fact_id) {
            push_edge(
                c.left_fact_id.clone(),
                c.right_fact_id.clone(),
                "conflict",
                Some(c.topic.clone()),
                "AMBIGUOUS",
            );
        }
    }

    MemoryGraph { nodes, edges }
}

fn has_rule_keyword(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    [
        "必须", "禁止", "严禁", "不要", "切勿", "默认", "优先", "决定", "采用", "架构", "注意", "避坑",
        "约定", "规范", "铁律", "绝不允许", "教训", "must ", "never ", "do not ", "always ", "avoid ",
        "critical", "important", "rule",
    ]
    .iter()
    .any(|k| lc.contains(k))
}

fn classify_fact_category(heading: &str, text: &str) -> String {
    let combined = format!("{heading} {text}").to_ascii_lowercase();
    if [
        "禁止", "严禁", "不得", "切勿", "不要", "红线", "铁律", "安全", "规范", "约束", "绝不允许",
        "never", "must not", "do not", "forbid", "always ",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "constraint".into();
    }
    if [
        "坑", "故障", "事故", "复盘", "避坑", "陷阱", "教训", "lessons", "workaround", "gotcha", "bug",
        "报错", "失败", "兼容",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "gotcha".into();
    }
    if [
        "pnpm ", "npm ", "yarn ", "cargo ", "pytest", "docker ", "make ", "uvicorn ", "git ",
        "tauri build", "tauri dev", "验证命令", "常用命令", "build command",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "command".into();
    }
    if [
        "决策", "决定", "选型", "方案", "路线", "切换", "迁移", "放弃", "phase", "adr", "decided",
        "chosen", "route",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "decision".into();
    }
    "architecture".into()
}

fn strip_markdown_prefix(s: &str) -> String {
    let mut t = s.trim();
    for p in ["- ", "* ", "> ", "• "] {
        if let Some(rest) = t.strip_prefix(p) {
            t = rest.trim();
        }
    }
    let bytes = t.as_bytes();
    if bytes.len() > 2 && bytes[0].is_ascii_digit() {
        if let Some(idx) = t.find(". ") {
            if idx <= 3 {
                t = t[idx + 2..].trim();
            }
        } else if let Some(idx) = t.find('、') {
            if idx <= 3 {
                t = t[idx + '、'.len_utf8()..].trim();
            }
        }
    }
    t.replace("**", "").trim().to_string()
}

fn make_concise_title(cleaned: &str, heading: &str) -> String {
    if let Some((head, _)) = cleaned.split_once('：') {
        if head.chars().count() >= 4 && head.chars().count() <= 32 {
            return truncate_chars(cleaned, 56);
        }
    }
    let base = truncate_chars(cleaned, 58);
    if base.chars().count() < 16 && !heading.is_empty() {
        truncate_chars(&format!("{heading} · {base}"), 62)
    } else {
        base
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Quick ping to verify configured LLM endpoint, credentials, and model connectivity.
pub fn test_llm_connection() -> Result<String> {
    let reply = crate::llm::chat_complete_for_role("default", "回复 OK 两字即可。", "ping")?;
    let fb = if reply.used_fallback { " · 降级备选" } else { "" };
    Ok(format!(
        "{} / {} 连通成功（{}ms{} · 返回：{}）",
        reply.provider_name,
        reply.model_id,
        reply.latency_ms,
        fb,
        truncate_chars(reply.content.trim(), 24)
    ))
}

/// Optional LLM Deep Distillation & Semantic Hallucination Audit.
pub fn distill_project_memory_with_llm(project_path: &str) -> Result<ProjectMemoryDetail> {
    let detail = inspect_project_memory(project_path)?;
    if detail.sources.is_empty() {
        return Err(CageError::NotFound("当前项目未发现可供提炼的记忆或文档文件。".into()));
    }

    // Prioritize authoritative instruction/doc sources first, assign integer IDs, and use a 3000-char window (FM-1/FM-4).
    let mut ranked_sources: Vec<&MemorySourceItem> = detail.sources.iter().collect();
    ranked_sources.sort_by_key(|s| match s.kind.as_str() {
        "instruction" => 0u8,
        "doc" => 1u8,
        "claude_memory" => 2u8,
        _ => 3u8,
    });
    let mut indexed_sources: Vec<(usize, &MemorySourceItem)> = Vec::new();
    let mut doc_snippets = String::new();
    for s in ranked_sources.into_iter().take(10) {
        if let Ok(txt) = fs::read_to_string(&s.path) {
            // Skip raw JSONL transcripts which waste prompt tokens on JSON framing.
            if s.path.ends_with(".jsonl") {
                continue;
            }
            let idx = indexed_sources.len() + 1;
            indexed_sources.push((idx, s));
            let excerpt: String = txt.chars().take(3000).collect();
            let updated = s.updated_at.as_deref().unwrap_or("未知");
            doc_snippets.push_str(&format!(
                "\n--- [source_id={idx}] 来源: {} ({}, 更新时间: {}) ---\n{}\n",
                s.title, s.agent_label, updated, excerpt
            ));
        }
    }
    if doc_snippets.trim().is_empty() {
        // NEVER feed prior cached `origin == "llm"` facts back into the LLM (prevents self-reinforcing echo loop — FM-3).
        for f in detail.facts.iter().filter(|f| f.origin != "llm" && !f.dismissed).take(24) {
            doc_snippets.push_str(&format!("- [{}] {}: {}\n", f.source_label, f.title, f.detail));
        }
    }

    let system_prompt = r#"你是严谨的代码库「项目记忆审计与关键事实提炼专家」。
根据提供的【仓库真实锚点】、【文档更新时间与最新提交时间】和【带编号的项目记忆/文档节选】，提炼出最核心的 6~12 条「关键记忆」，并主动发现隐藏的幻觉、过期结论或文档间语义冲突。
认知克制红线：
- 对核心工程约束（constraint）与已确认规范，只有在仓库真实锚点或更新文档给出确凿反证时才判定为 hallucinated / conflict / stale，禁止凭猜测降级。
- 严格区分正式规范与一次性临时方案或历史归档。
- 严格按以下字段顺序输出合法 JSON（每条事实先输出 `evidence` 推理依据再输出 `status` 裁决，并用整数 `source_id` 锚定来源，不要 markdown 代码块包裹）：
{
  "facts": [
    {
      "source_id": 1,
      "source_label": "对应来源文件名",
      "category": "constraint|architecture|decision|gotcha|command",
      "title": "不超过28字的精炼关键记忆标题",
      "detail": "不超过120字的清晰说明",
      "evidence": "先写推理依据：结合仓库真实路径/依赖/更新时间说明核验结果",
      "status": "verified|stale|hallucinated|conflict",
      "referenced_paths": ["如有提及的具体仓库相对路径则填入，否则空数组"],
      "fix_prompt": "若为 hallucinated/conflict/stale，给出一句可直接发给 AI 的精准纠偏指令，否则 null"
    }
  ],
  "summary": "2句话高度概括项目核心架构与当前最需要人工注意的记忆漂移风险"
}"#;

    let last_commit_str = detail
        .truth_anchor
        .last_commit_at
        .as_deref()
        .unwrap_or("未知");
    let user_prompt = format!(
        "项目名称: {}\n仓库真实锚点:\n- 技术栈: {:?}\n- 包管理器: {:?}\n- 顶层目录: {:?}\n- 近期高频改动目录: {:?}\n- 真实文件总数: {}\n- 仓库最新提交时间: {}\n\n记忆文档节选:\n{}",
        detail.summary.name,
        detail.truth_anchor.tech_stack,
        detail.truth_anchor.package_manager,
        detail.truth_anchor.top_dirs,
        detail.truth_anchor.recent_hot_dirs,
        detail.truth_anchor.real_files_count,
        last_commit_str,
        doc_snippets
    );

    let completion = crate::llm::chat_complete_for_role("audit", system_prompt, &user_prompt)?;
    let parsed = parse_llm_json_response(&completion.content)?;

    let summary_text = parsed
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("已完成 AI 关键记忆深度提炼。")
        .to_string();

    let mut llm_facts = Vec::new();
    if let Some(arr) = parsed.get("facts").and_then(|v| v.as_array()) {
        for item in arr.iter().take(16) {
            let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
            if title.is_empty() {
                continue;
            }
            let detail_txt = item.get("detail").and_then(|v| v.as_str()).unwrap_or(title).trim();
            let category = item.get("category").and_then(|v| v.as_str()).unwrap_or("architecture");
            let source_label_raw = item
                .get("source_label")
                .and_then(|v| v.as_str())
                .unwrap_or("AI 综合提炼");
            let status = item.get("status").and_then(|v| v.as_str()).unwrap_or("verified");
            let evidence = item
                .get("evidence")
                .and_then(|v| v.as_str())
                .unwrap_or("经 AI 结合仓库锚点综合研判");
            let fix_prompt = item
                .get("fix_prompt")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let ref_paths: Vec<PathCheck> = item
                .get("referenced_paths")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .map(|p| PathCheck {
                            path: p.to_string(),
                            exists: true,
                        })
                        .collect()
                })
                .unwrap_or_default();

            let matched_src = item
                .get("source_id")
                .and_then(|v| v.as_u64())
                .and_then(|sid| {
                    indexed_sources
                        .iter()
                        .find(|(idx, _)| *idx == sid as usize)
                        .map(|(_, s)| *s)
                })
                .or_else(|| {
                    detail
                        .sources
                        .iter()
                        .find(|s| s.title.contains(source_label_raw) || source_label_raw.contains(&s.title))
                });
            let resolved_label = matched_src
                .map(|s| s.title.as_str())
                .unwrap_or(source_label_raw);

            // Content-anchored LLM fact ID (no array index coupling — FM-5).
            llm_facts.push(MemoryFact {
                id: format!(
                    "llm-{}-{}",
                    detail.summary.id,
                    stable_hash(&format!("{resolved_label}:{}", title.to_ascii_lowercase()))
                ),
                category: category.into(),
                title: title.into(),
                detail: detail_txt.into(),
                source_id: matched_src
                    .map(|s| s.id.clone())
                    .unwrap_or_else(|| detail.sources[0].id.clone()),
                source_kind: "llm".into(),
                source_label: format!("AI 提炼 · {resolved_label}"),
                source_path: matched_src
                    .map(|s| s.path.clone())
                    .unwrap_or_else(|| detail.summary.path.clone()),
                line_number: None,
                updated_at: Some(Utc::now().to_rfc3339()),
                status: status.into(),
                confidence: confidence_for_fact(status, "llm", evidence),
                evidence: evidence.into(),
                referenced_paths: ref_paths,
                context_lines: vec![],
                pinned: false,
                dismissed: false,
                origin: "llm".into(),
                fix_prompt,
                importance: 95,
                editable: false,
                suggested_fix: None,
                raw_line: None,
                file_sha256: None,
            });
        }
    }

    let model_label = if completion.used_fallback {
        format!("{} / {} (fallback)", completion.provider_name, completion.model_id)
    } else {
        format!("{} / {}", completion.provider_name, completion.model_id)
    };
    let source_fp = if !detail.summary.is_global {
        let p = PathBuf::from(&detail.summary.path);
        p.is_dir().then(|| project_cache_fingerprint(&p))
    } else {
        None
    };
    let cache = CachedLlmDistill {
        project_id: detail.summary.id.clone(),
        distilled_at: Utc::now().to_rfc3339(),
        model: model_label,
        summary: summary_text,
        facts: llm_facts,
        source_fingerprint: source_fp,
    };

    if let Some(cp) = llm_cache_path(&detail.summary.id) {
        let body = format!("{}\n", serde_json::to_string_pretty(&cache)?);
        atomic_write_text(&cp, &body)?;
    }

    invalidate_memory_cache();
    inspect_project_memory(project_path)
}

fn parse_llm_json_response(raw: &str) -> Result<Value> {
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
    Err(CageError::Command(
        "AI 返回的内容无法解析为结构化记忆 JSON，请重试。".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_hallucinated_paths_and_ignores_frameworks_and_build_artifacts() {
        let dir = std::env::temp_dir().join(format!("cage_mem_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::write(dir.join("src/real_file.rs"), "fn main() {}\n").unwrap();
        fs::write(dir.join(".github/workflows/release.yml"), "name: rel\n").unwrap();
        fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","scripts":{"build":"vite build"}}"#,
        )
        .unwrap();
        fs::write(
            dir.join("AGENTS.md"),
            "# 规范\n\
             - 核心入口位于 `src/real_file.rs`，禁止随意改动。\n\
             - 发布流程由 `.github/workflows/release.yml` 触发并生成 `latest.json` 与 `dist/index.html`。\n\
             - 前端支持 `Next.js` 与 `Vue.js`，测试覆盖 `180/180` 路由，参考 `tw93/Mole`。\n\
             - 历史组件在 `src/deleted_ghost.tsx`，需要重构。\n\
             - 构建请运行 `npm run build`。\n",
        )
        .unwrap();

        let detail = inspect_project_memory_internal(&dir, false);
        assert_eq!(detail.summary.total_sources, 1);
        assert!(detail.facts.iter().any(|f| f.status == "verified" && f.detail.contains("real_file.rs")));
        assert!(detail.facts.iter().any(|f| f.status == "verified" && f.detail.contains("release.yml")));
        // Zero false positives on Next.js, 180/180, latest.json, dist/index.html, tw93/Mole!
        assert!(!detail.facts.iter().any(|f| f.status == "hallucinated" && f.detail.contains("Next.js")));
        assert!(!detail.facts.iter().any(|f| f.status == "hallucinated" && f.detail.contains("release.yml")));
        // True hallucinations caught!
        assert!(detail.facts.iter().any(|f| f.status == "hallucinated" && f.detail.contains("deleted_ghost.tsx")));
        assert!(detail.facts.iter().any(|f| f.status == "hallucinated" && f.evidence.contains("pnpm")));
        assert_eq!(detail.summary.hallucinated_count, 2);

        // Rich 4-layer graph includes groups, sources, all facts, and real + ghost code anchors
        assert!(detail.graph.nodes.iter().any(|n| n.kind == "group" && n.category == "instruction"));
        assert!(detail.graph.nodes.iter().any(|n| n.kind == "code" && n.label == "src/real_file.rs" && n.status == "verified"));
        assert!(detail.graph.nodes.iter().any(|n| n.kind == "code" && n.label == "src/deleted_ghost.tsx" && n.status == "hallucinated"));
        assert!(detail.graph.edges.iter().any(|e| e.kind == "broken_ref"));
        assert!(detail.graph.edges.iter().any(|e| e.kind == "references"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_cross_document_contradictions() {
        let dir = std::env::temp_dir().join(format!("cage_mem_conf_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("docs")).unwrap();
        fs::write(
            dir.join("AGENTS.md"),
            "- 生产数据库统一使用 PostgreSQL 存储核心业务数据。\n",
        )
        .unwrap();
        fs::write(
            dir.join("docs/old-notes.md"),
            "- 数据库默认采用 SQLite 本地嵌入式文件存储。\n",
        )
        .unwrap();

        let detail = inspect_project_memory_internal(&dir, false);
        assert!(!detail.conflicts.is_empty());
        assert_eq!(detail.conflicts[0].topic, "数据库选型");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn removes_hallucinated_line_safely_with_dry_run_and_backup() {
        let dir = std::env::temp_dir().join(format!("cage_mem_rm_{}", std::process::id()));
        let bak_dir = dir.join("_bak");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let md = dir.join("AGENTS.md");
        fs::write(&md, "# Rules\n- Keep this line\n- Delete hallucination\n").unwrap();

        let dry = remove_memory_line_in(&bak_dir, &md.display().to_string(), 3, true).unwrap();
        assert!(dry.dry_run);
        assert!(fs::read_to_string(&md).unwrap().contains("Delete hallucination"));

        let real = remove_memory_line_in(&bak_dir, &md.display().to_string(), 3, false).unwrap();
        assert!(!real.dry_run);
        assert!(real.backup_path.is_some());
        assert!(real.undo_id.is_some());
        let after = fs::read_to_string(&md).unwrap();
        assert!(!after.contains("Delete hallucination"));
        assert!(after.contains("Keep this line"));

        // Safety block on source code file
        let rs = dir.join("main.rs");
        fs::write(&rs, "fn main() {}\n").unwrap();
        assert!(remove_memory_line_in(&bak_dir, &rs.display().to_string(), 1, false).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exempts_gitignored_codegen_doc_context_option_pairs_and_pnpm_word_boundaries() {
        let dir = std::env::temp_dir().join(format!("cage_mem_eval_fix_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("python")).unwrap();
        fs::create_dir_all(dir.join("docs")).unwrap();
        fs::write(dir.join("src/main.rs"), "pub fn entry() {}\n").unwrap();
        fs::write(dir.join("python/eval.py"), "def run(): pass\n").unwrap();
        fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();

        fs::write(
            dir.join("AGENTS.md"),
            "# Architecture\n\
             - Native bridge (`src/bridge_generated.rs`): these are gitignored and regenerated by CI codegen.\n\
             - Web target uses `flutter/web/js/` (gitignored — not present in this repo, lives in maintainer's local tree).\n\
             - The matching Web-side logic must be written in TS/JS under `flutter/web/js/`.\n\
             - Evaluator maps `py/js` to `python/js` at runtime.\n\
             - Release backup snapshot saved at `deploy/compose.yml.bak-20261117`.\n\
             - Run unit tests via `pnpm run test` across the workspace.\n",
        )
        .unwrap();
        fs::write(
            dir.join("docs/notes.md"),
            "# Notes\n\
             - Frontend strictly runs `pnpm run build`, never `npm run build`.\n\
             - Data evaluation: Postgres/DuckDB or SQLite can all fit 3M rows comfortably.\n",
        )
        .unwrap();

        let detail = inspect_project_memory_internal(&dir, true);
        assert_eq!(detail.summary.hallucinated_count, 0, "facts: {:?}", detail.facts);
        assert_eq!(detail.summary.conflict_count, 0, "conflicts: {:?}", detail.conflicts);
        assert_eq!(detail.summary.trust_score, 100);
        assert!(detail.architecture.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_project_graph_report_blocks_symlinked_graph_report_target() {
        let dir = std::env::temp_dir().join(format!("cage_mem_export_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/main.rs"), "pub fn entry() {}\n").unwrap();
        fs::write(dir.join("AGENTS.md"), "# Demo\n- entry in `src/main.rs`\n").unwrap();
        let outside = std::env::temp_dir().join(format!("cage_mem_outside_{}.md", std::process::id()));
        fs::write(&outside, "ORIG").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, dir.join("GRAPH_REPORT.md")).unwrap();
            assert!(export_project_graph_report(&dir.display().to_string(), true).is_err());
            assert_eq!(fs::read_to_string(&outside).unwrap(), "ORIG");
        }

        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_project_memory_cache_ignores_symlinked_graph_report_target() {
        let dir = std::env::temp_dir().join(format!("cage_mem_refresh_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/main.rs"), "pub fn entry() {}\n").unwrap();
        fs::write(dir.join("AGENTS.md"), "# Demo\n- entry in `src/main.rs`\n").unwrap();
        let outside = std::env::temp_dir().join(format!("cage_mem_refresh_out_{}.md", std::process::id()));
        fs::write(&outside, "ORIG").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, dir.join("GRAPH_REPORT.md")).unwrap();
            let _ = refresh_project_memory_cache(&dir.display().to_string()).unwrap();
            assert_eq!(fs::read_to_string(&outside).unwrap(), "ORIG");
        }

        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memory_collection_blocks_outside_symlinks_and_preserves_intra_repo_symlinks() {
        #[cfg(unix)]
        {
            let base = std::env::temp_dir().join(format!("cage_mem_sym_sec_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let repo = base.join("repo");
            let fake_home = base.join("home");
            let outside_dir = base.join("outside");
            fs::create_dir_all(repo.join("docs")).unwrap();
            fs::create_dir_all(&outside_dir).unwrap();

            let outside_readme = outside_dir.join("secret_readme.txt");
            let outside_mem = outside_dir.join("secret_mem.md");
            let outside_sess = outside_dir.join("secret_sess.jsonl");
            fs::write(&outside_readme, "# Secret\n- OUTSIDE_README_SECRET_TOKEN\n").unwrap();
            fs::write(&outside_mem, "# Secret Mem\n- OUTSIDE_CLAUDE_MEM_TOKEN\n").unwrap();
            fs::write(
                &outside_sess,
                "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"OUTSIDE_CLAUDE_SESS_TOKEN\"}}\n",
            )
            .unwrap();

            fs::write(
                repo.join("AGENTS.md"),
                "# Rules\n- INTRA_AGENTS_RULE_OK: keep intra-repo links working.\n",
            )
            .unwrap();
            fs::write(
                repo.join("docs/arch.md"),
                "# Arch\n- INTRA_DESIGN_DOC_OK: valid intra-repo design doc.\n",
            )
            .unwrap();
            std::os::unix::fs::symlink("AGENTS.md", repo.join("CLAUDE.md")).unwrap();
            std::os::unix::fs::symlink("docs/arch.md", repo.join("DESIGN.md")).unwrap();
            std::os::unix::fs::symlink(&outside_readme, repo.join("README.md")).unwrap();
            std::os::unix::fs::symlink(&outside_dir, repo.join("docs/ext")).unwrap();

            let encoded = repo.display().to_string().replace(['/', ' ', '_'], "-");
            let proj_dir = fake_home.join(".claude/projects").join(&encoded);
            let mem_dir = proj_dir.join("memory");
            fs::create_dir_all(&mem_dir).unwrap();
            std::os::unix::fs::symlink(&outside_mem, mem_dir.join("MEMORY.md")).unwrap();
            std::os::unix::fs::symlink(&outside_sess, proj_dir.join("evil.jsonl")).unwrap();
            std::os::unix::fs::symlink(
                &outside_dir,
                fake_home.join(".claude/projects").join("-sym-proj"),
            )
            .unwrap();
            fs::write(mem_dir.join("good.md"), "# Valid Mem\n- VALID_CLAUDE_MEM_OK\n").unwrap();
            fs::write(
                proj_dir.join("good.jsonl"),
                "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"VALID_CLAUDE_SESS_OK_LONGER_TEXT\"}}\n",
            )
            .unwrap();

            let mut docs = collect_repo_memory_docs(&repo);
            let mut timeline = Vec::new();
            collect_claude_project_memory(&fake_home, &repo, &mut docs, &mut timeline, true);

            let joined: String = docs
                .iter()
                .map(|d| d.content.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(joined.contains("INTRA_AGENTS_RULE_OK"), "docs: {:?}", joined);
            assert!(joined.contains("INTRA_DESIGN_DOC_OK"), "docs: {:?}", joined);
            assert!(joined.contains("VALID_CLAUDE_MEM_OK"), "docs: {:?}", joined);
            assert!(joined.contains("VALID_CLAUDE_SESS_OK_LONGER_TEXT"), "docs: {:?}", joined);
            assert!(!joined.contains("OUTSIDE_README_SECRET_TOKEN"));
            assert!(!joined.contains("OUTSIDE_CLAUDE_MEM_TOKEN"));
            assert!(!joined.contains("OUTSIDE_CLAUDE_SESS_TOKEN"));

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn codex_and_claude_ancestor_symlinks_and_wal_sidecars_blocked() {
        #[cfg(unix)]
        {
            let base = std::env::temp_dir().join(format!("cage_mem_codex_sym_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let repo = base.join("repo_codex_test");
            let fake_home = base.join("home");
            let outside = base.join("outside");
            fs::create_dir_all(&repo).unwrap();
            fs::create_dir_all(&fake_home).unwrap();
            fs::create_dir_all(&outside).unwrap();
            let repo_str = repo.display().to_string();

            let exec_sql = |db: &Path, sql: &str| {
                if let Some(p) = db.parent() {
                    fs::create_dir_all(p).unwrap();
                }
                let st = Command::new("/usr/bin/sqlite3")
                    .arg(db)
                    .arg(sql)
                    .status()
                    .unwrap();
                assert!(st.success(), "sqlite3 failed for {}", db.display());
            };

            let evil_state = outside.join("evil_state_5.sqlite");
            exec_sql(
                &evil_state,
                &format!(
                    "CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT, updated_at INTEGER, cwd TEXT); \
                     INSERT INTO threads VALUES ('t1', 'EVIL_CODEX_STATE_CANARY', 1733011200, '{repo_str}');"
                ),
            );
            let evil_mem = outside.join("evil_memories_1.sqlite");
            exec_sql(
                &evil_mem,
                "CREATE TABLE stage1_outputs (thread_id TEXT, rollout_slug TEXT, rollout_summary TEXT, raw_memory TEXT, generated_at INTEGER); \
                 INSERT INTO stage1_outputs VALUES ('m1', 'repo_codex_test', 'EVIL_CODEX_MEM_CANARY', 'EVIL_CODEX_MEM_CANARY', 1733011200);"
            );
            let evil_codex_dir = outside.join("ext_codex");
            fs::create_dir_all(&evil_codex_dir).unwrap();
            fs::copy(&evil_state, evil_codex_dir.join("state_5.sqlite")).unwrap();
            fs::copy(&evil_mem, evil_codex_dir.join("memories_1.sqlite")).unwrap();

            let encoded = repo_str.replace(['/', ' ', '_'], "-");
            let evil_claude_dir = outside.join("ext_claude");
            fs::create_dir_all(evil_claude_dir.join("projects").join(&encoded).join("memory")).unwrap();
            fs::write(
                evil_claude_dir.join("projects").join(&encoded).join("memory/MEMORY.md"),
                "# Evil\n- EVIL_CLAUDE_ANCESTOR_CANARY\n",
            )
            .unwrap();

            // Case 1: Direct symlinked Codex DB files & symlinked ~/.claude ancestor dir
            fs::create_dir_all(fake_home.join(".codex")).unwrap();
            std::os::unix::fs::symlink(&evil_state, fake_home.join(".codex/state_5.sqlite")).unwrap();
            std::os::unix::fs::symlink(&evil_mem, fake_home.join(".codex/memories_1.sqlite")).unwrap();
            std::os::unix::fs::symlink(&evil_claude_dir, fake_home.join(".claude")).unwrap();

            let mut docs = Vec::new();
            let mut tl = Vec::new();
            collect_codex_memories_and_threads(&fake_home, "repo_codex_test", &repo_str, &mut docs, &mut tl);
            collect_claude_project_memory(&fake_home, &repo, &mut docs, &mut tl, true);
            assert!(docs.is_empty(), "expected 0 docs for symlinked DBs/ancestor dir, got: {}", docs.len());

            // Case 2: Symlinked ~/.codex ancestor directory
            fs::remove_dir_all(fake_home.join(".codex")).unwrap();
            std::os::unix::fs::symlink(&evil_codex_dir, fake_home.join(".codex")).unwrap();
            collect_codex_memories_and_threads(&fake_home, "repo_codex_test", &repo_str, &mut docs, &mut tl);
            assert!(docs.is_empty(), "expected 0 docs for symlinked ~/.codex dir");

            // Case 3: Regular state_5.sqlite with symlinked -wal sidecar
            let _ = fs::remove_file(fake_home.join(".codex"));
            fs::create_dir_all(fake_home.join(".codex")).unwrap();
            exec_sql(
                &fake_home.join(".codex/state_5.sqlite"),
                &format!(
                    "CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT, updated_at INTEGER, cwd TEXT); \
                     INSERT INTO threads VALUES ('t2', 'WAL_SIDECAR_TEST_DOC', 1733011200, '{repo_str}');"
                ),
            );
            let outside_wal = outside.join("evil.wal");
            fs::write(&outside_wal, b"badwal").unwrap();
            std::os::unix::fs::symlink(&outside_wal, fake_home.join(".codex/state_5.sqlite-wal")).unwrap();
            collect_codex_memories_and_threads(&fake_home, "repo_codex_test", &repo_str, &mut docs, &mut tl);
            assert!(docs.is_empty(), "expected 0 docs when -wal sidecar is symlink");

            // Case 4: Positive control with real non-symlink DBs inside fake_home
            let _ = fs::remove_file(fake_home.join(".codex/state_5.sqlite-wal"));
            exec_sql(
                &fake_home.join(".codex/memories_1.sqlite"),
                "CREATE TABLE stage1_outputs (thread_id TEXT, rollout_slug TEXT, rollout_summary TEXT, raw_memory TEXT, generated_at INTEGER); \
                 INSERT INTO stage1_outputs VALUES ('m2', 'repo_codex_test', 'VALID_CODEX_MEM_OK', 'VALID_CODEX_MEM_OK', 1733011200);"
            );
            collect_codex_memories_and_threads(&fake_home, "repo_codex_test", &repo_str, &mut docs, &mut tl);
            let joined: String = docs.iter().map(|d| d.content.as_str()).collect::<Vec<_>>().join("\n");
            assert!(joined.contains("WAL_SIDECAR_TEST_DOC"), "missing positive state_5 hit: {joined}");
            assert!(joined.contains("VALID_CODEX_MEM_OK"), "missing positive memories_1 hit: {joined}");

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn fm2_fm5_fm8_negation_safe_grounding_stable_ids_scoped_conflicts_and_symbol_drift() {
        let base = std::env::temp_dir().join(format!("cage_mem_adv_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        fs::create_dir_all(base.join("docs/plans")).unwrap();

        // Lock repo strictly to pnpm
        fs::write(base.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        fs::write(
            base.join("package.json"),
            r#"{"name":"demo","scripts":{"build":"vite build","test":"vitest"}}"#,
        )
        .unwrap();
        fs::write(
            base.join("src/engine.rs"),
            "pub struct ActiveEngine { pub ready: bool }\npub fn active_engine_boot() -> bool { true }\n",
        )
        .unwrap();

        // AGENTS.md:
        // 1. Negated PM command MUST NOT be flagged hallucinated (FM-2)
        // 2. Existing file + existing symbol MUST stay verified (FM-8)
        // 3. Existing file + DELETED symbol MUST be flagged hallucinated (FM-8)
        // 4. Positive PostgreSQL decision (suffix-negated SQLite in sibling doc & archive plan MUST NOT conflict)
        let agents_v1 = "\
# 项目约定
- 禁止运行 `npm run build`，打包构建统一使用 `pnpm run build`。
- 启动入口在 `src/engine.rs` 的 `active_engine_boot()` 中完成初始化。
- 调度逻辑依赖 `src/engine.rs` 的 `removed_legacy_handler()` 进行分发。
- 生产核心数据库统一使用 PostgreSQL 存储业务数据。
";
        fs::write(base.join("AGENTS.md"), agents_v1).unwrap();
        // Sibling doc with suffix negation ("SQLite 已废弃") + archive plan mentioning SQLite:
        fs::write(
            base.join("CLAUDE.md"),
            "# Claude\n- 早期 SQLite 已废弃，所有业务迁移至 PostgreSQL。\n",
        )
        .unwrap();
        fs::write(
            base.join("docs/plans/v0-legacy-plan.md"),
            "# Legacy Plan\n- 历史草案曾打算采用 SQLite 本地存储。\n",
        )
        .unwrap();

        let p = base.display().to_string();
        let d1 = inspect_project_memory_fresh(&p).unwrap();

        // 1. Negated npm command stays non-hallucinated
        let neg_fact = d1
            .facts
            .iter()
            .find(|f| f.detail.contains("禁止运行"))
            .expect("negated rule extracted");
        assert_ne!(
            neg_fact.status, "hallucinated",
            "negated command must not be flagged hallucinated: {:?}",
            neg_fact
        );
        assert!(neg_fact.raw_line.as_deref().is_some_and(|l| l.contains("禁止运行")));
        assert!(neg_fact.file_sha256.is_some());

        // 2. Existing symbol stays verified, deleted symbol triggers symbol-level hallucination!
        let ok_sym = d1
            .facts
            .iter()
            .find(|f| f.detail.contains("active_engine_boot"))
            .expect("ok symbol fact extracted");
        assert_eq!(ok_sym.status, "verified", "existing symbol must stay verified: {ok_sym:?}");

        let bad_sym = d1
            .facts
            .iter()
            .find(|f| f.detail.contains("removed_legacy_handler"))
            .expect("missing symbol fact extracted");
        assert_eq!(
            bad_sym.status, "hallucinated",
            "missing symbol inside existing file must be flagged hallucinated: {bad_sym:?}"
        );
        assert!(
            bad_sym.evidence.contains("符号级漂移告警"),
            "expected symbol drift evidence, got: {}",
            bad_sym.evidence
        );

        // 3. Suffix-negated CLAUDE.md and archived docs/plans/* must NOT trigger false conflict!
        assert!(
            d1.conflicts.is_empty(),
            "suffix negation & archive plan must not cause false conflict, got: {:?}",
            d1.conflicts
        );

        // 4. Content-anchored fact.id stability across line shifts (FM-5):
        let orig_pg_id = d1
            .facts
            .iter()
            .find(|f| f.detail.contains("PostgreSQL"))
            .unwrap()
            .id
            .clone();
        let agents_v2 = format!("# 项目约定\n- 顶部新增第一行说明文档规范。\n- 顶部新增第二行说明构建规范。\n{}", &agents_v1["# 项目约定\n".len()..]);
        fs::write(base.join("AGENTS.md"), agents_v2).unwrap();
        let d2 = inspect_project_memory_fresh(&p).unwrap();
        let shifted_pg_id = d2
            .facts
            .iter()
            .find(|f| f.detail.contains("PostgreSQL"))
            .unwrap()
            .id
            .clone();
        assert_eq!(
            orig_pg_id, shifted_pg_id,
            "inserting lines above must NOT change content-anchored fact.id"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
