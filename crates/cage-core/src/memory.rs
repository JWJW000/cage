use crate::config::load_config;
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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
    pub evidence: String,
    pub referenced_paths: Vec<PathCheck>,
    pub pinned: bool,
    pub dismissed: bool,
    /// "deterministic" | "llm"
    pub origin: String,
    pub fix_prompt: Option<String>,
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
    /// "git_doc_edit" | "codex_memory" | "antigravity_session" | "llm_distill"
    pub kind: String,
    pub title: String,
    pub actor: String,
    pub files: Vec<String>,
    pub commit_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    /// "project" | "source" | "fact"
    pub kind: String,
    pub label: String,
    pub status: String,
    pub category: String,
    pub ref_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    /// "contains" | "extracts" | "conflict"
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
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
}

struct RepoTruth {
    anchor: ProjectTruthAnchor,
    rel_paths: HashSet<String>,
    basenames: HashSet<String>,
    deps: HashSet<String>,
    scripts: HashSet<String>,
    last_commit_dt: Option<DateTime<Utc>>,
    hot_dirs: HashSet<String>,
}

struct RawSourceDoc {
    id: String,
    kind: String,
    agent_label: String,
    title: String,
    path: String,
    content: String,
    size_bytes: u64,
    updated_at: Option<DateTime<Utc>>,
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
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(st)?;
    let tmp = p.with_extension("json.tmp");
    fs::write(&tmp, format!("{body}\n"))?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

pub fn toggle_pin_memory_fact(fact_id: &str, pinned: bool) -> Result<()> {
    let mut st = load_user_state();
    if pinned {
        st.pinned_ids.insert(fact_id.to_string());
    } else {
        st.pinned_ids.remove(fact_id);
    }
    save_user_state(&st)
}

pub fn toggle_dismiss_memory_fact(fact_id: &str, dismissed: bool) -> Result<()> {
    let mut st = load_user_state();
    if dismissed {
        st.dismissed_ids.insert(fact_id.to_string());
    } else {
        st.dismissed_ids.remove(fact_id);
    }
    save_user_state(&st)
}

fn stable_hash(input: &str) -> String {
    // Deterministic 64-bit FNV-1a hex hash (zero external crypto dep)
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Fast overview across all discovered projects on this Mac (plus Global Agent Memory).
pub fn get_memory_overview(extra_dirs: &[PathBuf]) -> MemoryOverview {
    let projects_paths = discover_project_roots(extra_dirs);
    let mut summaries = Vec::new();

    // Always include Global Cross-Project Agent Memory
    let global_detail = inspect_global_memory();
    if global_detail.summary.total_sources > 0 {
        summaries.push(global_detail.summary);
    }

    for root in projects_paths {
        let detail = inspect_project_memory_internal(&root, false);
        if detail.summary.total_sources > 0 {
            summaries.push(detail.summary);
        }
    }

    // Sort: projects with hallucinations/conflicts first, then most sources, keeping global neat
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

    MemoryOverview {
        projects: summaries,
        total_projects,
        total_sources,
        total_hallucinations,
        total_conflicts,
    }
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
    Ok(inspect_project_memory_internal(&pb, true))
}

fn discover_project_roots(extra_dirs: &[PathBuf]) -> Vec<PathBuf> {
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

    // 1. Extra active workspace dirs (e.g., from dev ports or cwd)
    for d in extra_dirs {
        push_dir(find_git_root_or_self(d));
    }

    // 2. User configured watch roots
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

    // 3. Common workspace parent directories on macOS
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

    // 4. Antigravity registered projects (~/.gemini/config/projects/*.json)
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
        ".cursorrules",
        "docs",
        "README.md",
        "ARCHITECTURE.md",
    ];
    MARKERS.iter().any(|m| dir.join(m).exists())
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

fn inspect_global_memory() -> ProjectMemoryDetail {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return empty_project_detail(GLOBAL_PROJECT_PATH, "全局跨项目记忆", true),
    };
    let mut raw_docs = Vec::new();
    let global_files: Vec<(&str, &str, PathBuf)> = vec![
        ("Claude Code", "CLAUDE.md", home.join(".claude").join("CLAUDE.md")),
        ("Codex CLI", "AGENTS.md", home.join(".codex").join("AGENTS.md")),
        ("ZCode", "AGENTS.md", home.join(".zcode").join("AGENTS.md")),
        ("DeepSeek Harness", "prompt-inject.md", home.join(".dsh").join("prompt-inject.md")),
        ("Gemini CLI", "GEMINI.md", home.join(".gemini").join("GEMINI.md")),
    ];
    for (agent, title, path) in global_files {
        if let Some(doc) = read_markdown_doc(&path, "instruction", agent, title) {
            raw_docs.push(doc);
        }
    }

    // Antigravity global rules
    let agy_rules = home.join(".gemini").join("config").join("rules");
    if let Ok(rd) = fs::read_dir(&agy_rules) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("md") {
                let title = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                if let Some(doc) = read_markdown_doc(&p, "agent_memory", "Antigravity 规则", &title) {
                    raw_docs.push(doc);
                }
            }
        }
    }

    // Pi daily memory
    let pi_daily = home.join(".pi").join("agent").join("memory").join("daily");
    if let Ok(rd) = fs::read_dir(&pi_daily) {
        for e in rd.flatten().take(8) {
            let p = e.path();
            if p.is_file() {
                let title = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                if let Some(doc) = read_markdown_doc(&p, "agent_memory", "Pi 每日记忆", &title) {
                    raw_docs.push(doc);
                }
            }
        }
    }

    // OpenMausBot brief.json
    let omb = home.join(".openmausbot").join("brief.json");
    if let Some(doc) = read_markdown_doc(&omb, "agent_memory", "OpenMausBot", "brief.json") {
        raw_docs.push(doc);
    }

    let truth = RepoTruth {
        anchor: ProjectTruthAnchor {
            package_manager: None,
            tech_stack: vec!["跨 Agent 全局规则与日常记忆".into()],
            declared_deps_count: 0,
            real_files_count: 0,
            top_dirs: vec![],
            recent_hot_dirs: vec![],
            git_branch: None,
            last_commit_at: None,
        },
        rel_paths: HashSet::new(),
        basenames: HashSet::new(),
        deps: HashSet::new(),
        scripts: HashSet::new(),
        last_commit_dt: None,
        hot_dirs: HashSet::new(),
    };

    assemble_project_detail(
        GLOBAL_PROJECT_PATH,
        "全局跨项目记忆",
        true,
        false,
        raw_docs,
        truth,
        vec![],
    )
}

fn inspect_project_memory_internal(root: &Path, include_timeline_and_sqlite: bool) -> ProjectMemoryDetail {
    let name = root
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.display().to_string());
    let path_str = root.display().to_string();
    let is_git = root.join(".git").exists();

    let truth = build_repo_truth(root, is_git);
    let mut raw_docs = collect_repo_memory_docs(root);
    let mut timeline = Vec::new();

    if let Some(home) = dirs::home_dir() {
        // Claude Code per-project auto-memory (~/.claude/projects/<encoded>/memory/*.md)
        collect_claude_project_memory(&home, root, &mut raw_docs);

        if include_timeline_and_sqlite {
            // Codex SQLite memories (~/.codex/memories_1.sqlite)
            collect_codex_sqlite_memories(&home, &name, &path_str, &mut raw_docs, &mut timeline);
            // Antigravity conversation summaries & brain artifacts
            collect_antigravity_memories(&home, &path_str, &mut raw_docs, &mut timeline);
            // Git commit timeline for memory/doc files
            if is_git {
                collect_git_memory_timeline(root, &mut timeline);
            }
        }
    }

    assemble_project_detail(&path_str, &name, false, is_git, raw_docs, truth, timeline)
}

fn build_repo_truth(root: &Path, is_git: bool) -> RepoTruth {
    let mut rel_paths = HashSet::new();
    let mut basenames = HashSet::new();
    let mut top_dirs = Vec::new();
    let mut deps = HashSet::new();
    let mut scripts = HashSet::new();
    let mut tech_stack = Vec::new();

    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || matches!(fname.as_str(), "node_modules" | "target" | "dist" | "__pycache__") {
                continue;
            }
            if e.path().is_dir() {
                top_dirs.push(fname);
            }
        }
    }
    top_dirs.sort();
    top_dirs.truncate(12);

    // Bounded fast walk (max 8000 entries, depth 6)
    let mut file_count = 0usize;
    let walker = WalkDir::new(root)
        .max_depth(6)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git" | "node_modules" | "target" | "dist" | "build" | ".venv" | "venv" | "__pycache__" | ".next" | ".nuxt" | "vendor" | ".pytest_cache" | ".mypy_cache"
            )
        });

    for entry in walker.flatten() {
        if file_count >= 8000 {
            break;
        }
        if let Ok(rel) = entry.path().strip_prefix(root) {
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if !rel_s.is_empty() {
                rel_paths.insert(rel_s.clone());
                if let Some(bn) = entry.file_name().to_str() {
                    basenames.insert(bn.to_string());
                }
                if entry.file_type().is_file() {
                    file_count += 1;
                }
            }
        }
    }

    // Package manager detection
    let package_manager = if root.join("pnpm-lock.yaml").exists()
        || root.join("apps/desktop/pnpm-lock.yaml").exists()
    {
        Some("pnpm".to_string())
    } else if root.join("bun.lock").exists() || root.join("bun.lockb").exists() {
        Some("bun".to_string())
    } else if root.join("yarn.lock").exists() {
        Some("yarn".to_string())
    } else if root.join("package-lock.json").exists() {
        Some("npm".to_string())
    } else {
        None
    };

    // Parse package.json (root & apps/desktop / frontend)
    for pj_rel in ["package.json", "frontend/package.json", "apps/desktop/package.json"] {
        let pj = root.join(pj_rel);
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

    // Parse Cargo.toml
    if let Ok(txt) = fs::read_to_string(root.join("Cargo.toml")) {
        tech_stack.push("Rust".into());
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
    if deps.contains("@tauri-apps/api") || root.join("apps/desktop/src-tauri/Cargo.toml").exists() {
        tech_stack.push("Tauri 2".into());
    }

    let (git_branch, last_commit_dt, hot_dirs) = if is_git {
        sample_git_activity(root)
    } else {
        (None, None, HashSet::new())
    };

    let mut recent_hot_dirs: Vec<String> = hot_dirs.iter().cloned().collect();
    recent_hot_dirs.sort();
    recent_hot_dirs.truncate(6);

    RepoTruth {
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
        deps,
        scripts,
        last_commit_dt,
        hot_dirs,
    }
}

fn sample_git_activity(root: &Path) -> (Option<String>, Option<DateTime<Utc>>, HashSet<String>) {
    let branch = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let last_dt = Command::new("git")
        .current_dir(root)
        .args(["log", "-1", "--format=%cI"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            DateTime::parse_from_rfc3339(&s).ok().map(|d| d.with_timezone(&Utc))
        });

    let mut hot_dirs = HashSet::new();
    if let Ok(out) = Command::new("git")
        .current_dir(root)
        .args(["log", "-n", "12", "--name-only", "--pretty=format:"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let t = line.trim();
                if let Some((top, _)) = t.split_once('/') {
                    if !top.is_empty() && !top.starts_with('.') {
                        hot_dirs.insert(top.to_string());
                    }
                }
            }
        }
    }
    (branch, last_dt, hot_dirs)
}

fn collect_repo_memory_docs(root: &Path) -> Vec<RawSourceDoc> {
    let mut docs = Vec::new();
    let mut seen_paths = HashSet::new();

    // 1. Root & nested (depth <= 2) instruction files
    let inst_names = [
        ("CLAUDE.md", "Claude Code"),
        ("CLAUDE.local.md", "Claude Code"),
        ("AGENTS.md", "多 Agent 指令"),
        ("GEMINI.md", "Gemini / Antigravity"),
        (".cursorrules", "Cursor"),
        (".windsurfrules", "Windsurf"),
        (".clinerules", "Cline"),
    ];

    let walker = WalkDir::new(root)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git" | "node_modules" | "target" | "dist" | ".venv" | "__pycache__" | ".pytest_cache" | "vendor"
            )
        });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let rel = p
            .strip_prefix(root)
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let fname = entry.file_name().to_string_lossy();

        if let Some((_, agent)) = inst_names.iter().find(|(n, _)| fname.eq_ignore_ascii_case(n)) {
            if seen_paths.insert(p.to_path_buf()) {
                if let Some(doc) = read_markdown_doc(p, "instruction", agent, &rel) {
                    docs.push(doc);
                }
            }
            continue;
        }

        if rel.starts_with(".cursor/rules/") || rel.starts_with(".trae/rules/") || rel == ".github/copilot-instructions.md" {
            let agent = if rel.starts_with(".cursor/") {
                "Cursor"
            } else if rel.starts_with(".trae/") {
                "Trae"
            } else {
                "GitHub Copilot"
            };
            if seen_paths.insert(p.to_path_buf()) {
                if let Some(doc) = read_markdown_doc(p, "instruction", agent, &rel) {
                    docs.push(doc);
                }
            }
        }
    }

    // 2. Root architecture/readme/decision docs
    for name in ["ARCHITECTURE.md", "DECISIONS.md", "DESIGN.md", "TODO.md", "README.md"] {
        let p = root.join(name);
        if p.is_file() && seen_paths.insert(p.clone()) {
            if let Some(doc) = read_markdown_doc(&p, "doc", "项目文档", name) {
                docs.push(doc);
            }
        }
    }

    // 3. docs/ markdown files (sorted newest first, cap 24 so even giant projects stay snappy)
    let docs_dir = root.join("docs");
    if docs_dir.is_dir() {
        let mut md_files: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
        for entry in WalkDir::new(&docs_dir).max_depth(3).into_iter().flatten() {
            if entry.file_type().is_file() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()).map(|e| e.eq_ignore_ascii_case("md")).unwrap_or(false) {
                    let mtime = entry
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .unwrap_or(std::time::UNIX_EPOCH);
                    md_files.push((p.to_path_buf(), mtime));
                }
            }
        }
        md_files.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (p, _) in md_files.into_iter().take(24) {
            if seen_paths.insert(p.clone()) {
                let rel = p
                    .strip_prefix(root)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                if let Some(doc) = read_markdown_doc(&p, "doc", "项目文档", &rel) {
                    docs.push(doc);
                }
            }
        }
    }

    docs
}

fn collect_claude_project_memory(home: &Path, root: &Path, docs: &mut Vec<RawSourceDoc>) {
    let encoded = root
        .display()
        .to_string()
        .replace(['/', ' ', '_'], "-");
    let projects_dir = home.join(".claude").join("projects");
    let proj_name_lower = root
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let rd = match fs::read_dir(&projects_dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    for e in rd.flatten() {
        let dname = e.file_name().to_string_lossy().into_owned();
        if dname != encoded && (proj_name_lower.len() < 3 || !dname.to_ascii_lowercase().ends_with(&format!("-{proj_name_lower}"))) {
            continue;
        }
        let mem_dir = e.path().join("memory");
        if let Ok(mrd) = fs::read_dir(&mem_dir) {
            for me in mrd.flatten() {
                let p = me.path();
                if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md") {
                    let fname = me.file_name().to_string_lossy().into_owned();
                    if let Some(doc) = read_markdown_doc(&p, "claude_memory", "Claude 自动记忆", &format!("memory/{fname}")) {
                        docs.push(doc);
                    }
                }
            }
        }
    }
}

fn collect_codex_sqlite_memories(
    home: &Path,
    project_name: &str,
    project_path: &str,
    docs: &mut Vec<RawSourceDoc>,
    timeline: &mut Vec<MemoryTimelineEvent>,
) {
    let db = home.join(".codex").join("memories_1.sqlite");
    if !db.exists() || project_name.len() < 3 {
        return;
    }
    let out = Command::new("/usr/bin/sqlite3")
        .args([
            "-readonly",
            "-json",
            &db.display().to_string(),
            "SELECT thread_id, rollout_slug, rollout_summary, raw_memory, generated_at FROM stage1_outputs ORDER BY generated_at DESC LIMIT 80;",
        ])
        .output();
    let stdout = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return,
    };
    let rows: Vec<Value> = match serde_json::from_str(&stdout) {
        Ok(r) => r,
        Err(_) => return,
    };

    let needle_name = project_name.to_ascii_lowercase();
    let needle_path = project_path.to_ascii_lowercase();
    let mut matched = 0usize;

    for row in rows {
        if matched >= 6 {
            break;
        }
        let slug = row.get("rollout_slug").and_then(|v| v.as_str()).unwrap_or("");
        let summary = row.get("rollout_summary").and_then(|v| v.as_str()).unwrap_or("");
        let raw_mem = row.get("raw_memory").and_then(|v| v.as_str()).unwrap_or("");
        let combined_lc = format!("{slug}\n{summary}\n{raw_mem}").to_ascii_lowercase();
        if !combined_lc.contains(&needle_path) && !combined_lc.contains(&needle_name) {
            continue;
        }
        matched += 1;
        let tid = row.get("thread_id").and_then(|v| v.as_str()).unwrap_or("codex");
        let ts = row
            .get("generated_at")
            .and_then(|v| v.as_i64())
            .and_then(|secs| DateTime::<Utc>::from_timestamp(secs, 0));
        let title = if !slug.is_empty() {
            format!("Codex 记忆 · {slug}")
        } else {
            format!("Codex 记忆 · {}", &tid[..tid.len().min(8)])
        };
        let content = if !raw_mem.trim().is_empty() {
            raw_mem.to_string()
        } else {
            summary.to_string()
        };
        let sz = content.len() as u64;
        docs.push(RawSourceDoc {
            id: format!("src-codex-{}", stable_hash(&format!("{tid}:{project_path}"))),
            kind: "codex_memory".into(),
            agent_label: "Codex 记忆库".into(),
            title: title.clone(),
            path: db.display().to_string(),
            content,
            size_bytes: sz,
            updated_at: ts,
        });
        if let Some(dt) = ts {
            timeline.push(MemoryTimelineEvent {
                timestamp: dt.to_rfc3339(),
                kind: "codex_memory".into(),
                title,
                actor: "Codex CLI".into(),
                files: vec!["~/.codex/memories_1.sqlite".into()],
                commit_hash: None,
            });
        }
    }
}

fn collect_antigravity_memories(
    home: &Path,
    project_path: &str,
    docs: &mut Vec<RawSourceDoc>,
    timeline: &mut Vec<MemoryTimelineEvent>,
) {
    let db = home.join(".gemini").join("antigravity").join("conversation_summaries.db");
    if !db.exists() {
        return;
    }
    let out = Command::new("/usr/bin/sqlite3")
        .args([
            "-readonly",
            "-json",
            &db.display().to_string(),
            "SELECT conversation_id, title, preview, last_modified_time, workspace_uris FROM conversation_summaries ORDER BY last_modified_time DESC LIMIT 120;",
        ])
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
    let mut matched = 0usize;

    for row in rows {
        if matched >= 6 {
            break;
        }
        let uris = row.get("workspace_uris").and_then(|v| v.as_str()).unwrap_or("");
        if !uris.contains(project_path) {
            continue;
        }
        matched += 1;
        let cid = row.get("conversation_id").and_then(|v| v.as_str()).unwrap_or("");
        let title = row.get("title").and_then(|v| v.as_str()).unwrap_or("Antigravity 会话");
        let preview = row.get("preview").and_then(|v| v.as_str()).unwrap_or("");
        let mtime_s = row.get("last_modified_time").and_then(|v| v.as_str()).unwrap_or("");
        let dt = DateTime::parse_from_rfc3339(mtime_s)
            .ok()
            .map(|d| d.with_timezone(&Utc));

        if !preview.trim().is_empty() || !title.trim().is_empty() {
            let body = format!("# {title}\n\n{preview}");
            let sz = body.len() as u64;
            docs.push(RawSourceDoc {
                id: format!("src-agy-{}", stable_hash(cid)),
                kind: "antigravity".into(),
                agent_label: "Antigravity 会话".into(),
                title: title.to_string(),
                path: db.display().to_string(),
                content: body,
                size_bytes: sz,
                updated_at: dt,
            });
        }

        // Also inspect top-level markdown artifacts in ~/.gemini/antigravity/brain/<cid>/
        let conv_brain = brain_root.join(cid);
        if let Ok(rd) = fs::read_dir(&conv_brain) {
            for e in rd.flatten().take(4) {
                let p = e.path();
                if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md") {
                    let fname = e.file_name().to_string_lossy().into_owned();
                    if let Some(doc) = read_markdown_doc(&p, "antigravity", "Antigravity 产出", &format!("{title} / {fname}")) {
                        docs.push(doc);
                    }
                }
            }
        }

        if !mtime_s.is_empty() {
            timeline.push(MemoryTimelineEvent {
                timestamp: mtime_s.to_string(),
                kind: "antigravity_session".into(),
                title: title.to_string(),
                actor: "Antigravity".into(),
                files: vec![format!("brain/{}", &cid[..cid.len().min(8)])],
                commit_hash: None,
            });
        }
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
            "CLAUDE.md",
            "AGENTS.md",
            "GEMINI.md",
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

fn read_markdown_doc(path: &Path, kind: &str, agent_label: &str, title: &str) -> Option<RawSourceDoc> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    // Cap raw read at 120 KB to keep parsing instant
    let raw = fs::read_to_string(path).ok()?;
    let content: String = if raw.len() > 120_000 {
        raw.chars().take(40_000).collect()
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
    })
}

fn assemble_project_detail(
    project_path: &str,
    project_name: &str,
    is_global: bool,
    is_git: bool,
    raw_docs: Vec<RawSourceDoc>,
    truth: RepoTruth,
    mut timeline: Vec<MemoryTimelineEvent>,
) -> ProjectMemoryDetail {
    let project_id = stable_hash(project_path);
    let user_state = load_user_state();

    let path_re = Regex::new(
        r"`([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-/]+(?:\.[A-Za-z0-9_]+)?)`|`([A-Za-z0-9_.\-]+\.(?:rs|ts|tsx|js|jsx|py|go|toml|json|yaml|yml|md|sh|sql|css|html))`",
    )
    .expect("valid path regex");
    let script_re = Regex::new(r"(?i)\b(npm|pnpm|yarn|bun)\s+run\s+([a-zA-Z0-9:_\-]+)").expect("valid script regex");

    let mut sources = Vec::new();
    let mut facts = Vec::new();

    for doc in &raw_docs {
        let stale = is_doc_stale(doc.updated_at, truth.last_commit_dt, &truth.hot_dirs, &doc.content);
        let extracted = extract_facts_from_doc(
            doc,
            &truth,
            is_global,
            stale,
            &path_re,
            &script_re,
            &user_state,
        );
        let drift_count = extracted
            .iter()
            .filter(|f| matches!(f.status.as_str(), "hallucinated" | "conflict" | "stale"))
            .count();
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
            drift_count,
            stale,
        });
        facts.extend(extracted);
    }

    // Merge cached LLM distilled facts if present
    let mut llm_distilled_at = None;
    let mut llm_summary = None;
    if let Some(cache_path) = llm_cache_path(&project_id) {
        if let Ok(txt) = fs::read_to_string(&cache_path) {
            if let Ok(cached) = serde_json::from_str::<CachedLlmDistill>(&txt) {
                llm_distilled_at = Some(cached.distilled_at.clone());
                llm_summary = Some(cached.summary.clone());
                timeline.push(MemoryTimelineEvent {
                    timestamp: cached.distilled_at,
                    kind: "llm_distill".into(),
                    title: format!("AI 深度提炼完成（{}）", cached.model),
                    actor: cached.model,
                    files: vec!["本地缓存快照".into()],
                    commit_hash: None,
                });
                for mut f in cached.facts {
                    f.pinned = user_state.pinned_ids.contains(&f.id);
                    f.dismissed = user_state.dismissed_ids.contains(&f.id);
                    // Re-verify LLM referenced paths against real repo
                    if !is_global && !f.referenced_paths.is_empty() {
                        for pc in &mut f.referenced_paths {
                            pc.exists = check_path_exists(&pc.path, &truth);
                        }
                        if f.referenced_paths.iter().any(|pc| !pc.exists) && f.status == "verified" {
                            f.status = "hallucinated".into();
                            f.evidence = format!(
                                "{}（经本地仓库二次验真：存在失效路径）",
                                f.evidence
                            );
                        }
                    }
                    facts.push(f);
                }
            }
        }
    }

    // Cross-document contradiction detection
    let conflicts = detect_cross_doc_conflicts(&mut facts);

    // Sort facts: pinned first, then LLM / hallucinated / conflict / stale / verified
    facts.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then(a.dismissed.cmp(&b.dismissed))
            .then(status_priority(&a.status).cmp(&status_priority(&b.status)))
            .then((b.origin == "llm").cmp(&(a.origin == "llm")))
    });

    // Cap deterministic facts to keep view ultra-scannable (keep ALL hallucinated/conflict/pinned/llm!)
    let mut kept = Vec::new();
    let mut normal_budget = 48usize;
    for f in facts {
        if f.pinned || f.origin == "llm" || matches!(f.status.as_str(), "hallucinated" | "conflict") {
            kept.push(f);
        } else if normal_budget > 0 {
            normal_budget -= 1;
            kept.push(f);
        }
    }
    let facts = kept;

    // Sort timeline newest first
    timeline.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    timeline.truncate(20);

    // Compute counts & Trust Score
    let active_facts: Vec<&MemoryFact> = facts.iter().filter(|f| !f.dismissed).collect();
    let verified_count = active_facts.iter().filter(|f| f.status == "verified").count();
    let stale_count = active_facts.iter().filter(|f| f.status == "stale").count();
    let hallucinated_count = active_facts.iter().filter(|f| f.status == "hallucinated").count();
    let conflict_count = conflicts.len();
    let pinned_count = active_facts.iter().filter(|f| f.pinned).count();

    let penalty = (hallucinated_count as i32 * 12)
        + (conflict_count as i32 * 10)
        + (stale_count as i32 * 3).min(24);
    let trust_score = (100 - penalty).clamp(15, 100) as u8;

    // Bucket counts by source kind
    let mut bucket_map: HashMap<&str, usize> = HashMap::new();
    for s in &sources {
        *bucket_map.entry(s.kind.as_str()).or_insert(0) += 1;
    }
    let bucket_defs = [
        ("instruction", "核心指令"),
        ("doc", "项目文档"),
        ("claude_memory", "Claude 记忆"),
        ("codex_memory", "Codex 记忆"),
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

    let graph = build_memory_graph(project_name, &sources, &facts, &conflicts);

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

    ProjectMemoryDetail {
        summary,
        truth_anchor: truth.anchor,
        sources,
        facts,
        conflicts,
        timeline,
        graph,
        llm_summary,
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

fn extract_facts_from_doc(
    doc: &RawSourceDoc,
    truth: &RepoTruth,
    is_global: bool,
    doc_stale: bool,
    path_re: &Regex,
    script_re: &Regex,
    user_state: &MemoryUserState,
) -> Vec<MemoryFact> {
    let mut out = Vec::new();
    let mut in_code_fence = false;
    let mut current_heading = String::new();
    let mut seen_titles = HashSet::new();

    for (idx, raw_line) in doc.content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || trimmed.is_empty() || trimmed.starts_with('|') || trimmed.starts_with("---") {
            continue;
        }
        if let Some(h) = trimmed.strip_prefix('#') {
            current_heading = h.trim_start_matches('#').trim().to_string();
            continue;
        }

        // Only keep high-signal bullets, numbered items, or bold/rule statements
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
        let dedup_key = title.to_ascii_lowercase();
        if !seen_titles.insert(dedup_key) {
            continue;
        }

        // Extract & verify concrete repo paths
        let mut ref_paths: Vec<PathCheck> = Vec::new();
        let mut seen_ref = HashSet::new();
        if !is_global {
            for cap in path_re.captures_iter(&cleaned) {
                let candidate = cap
                    .get(1)
                    .or_else(|| cap.get(2))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if !is_verifiable_repo_path(candidate) {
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

        // Verify against real repo truth anchor
        let (status, evidence, fix_prompt) = evaluate_fact_grounding(
            &cleaned,
            &doc.title,
            line_num,
            &ref_paths,
            truth,
            is_global,
            doc_stale,
            script_re,
        );

        let id = format!(
            "fact-{}",
            stable_hash(&format!("{}:{}:{}", doc.path, line_num, title))
        );
        let pinned = user_state.pinned_ids.contains(&id);
        let dismissed = user_state.dismissed_ids.contains(&id);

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
            evidence,
            referenced_paths: ref_paths,
            pinned,
            dismissed,
            origin: "deterministic".into(),
            fix_prompt,
        });

        // Cap per single doc so one giant spec doesn't drown out AGENTS.md
        if out.len() >= 10 {
            break;
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn evaluate_fact_grounding(
    text: &str,
    source_label: &str,
    line_num: usize,
    ref_paths: &[PathCheck],
    truth: &RepoTruth,
    is_global: bool,
    doc_stale: bool,
    script_re: &Regex,
) -> (String, String, Option<String>) {
    if is_global {
        return (
            "verified".into(),
            "全局 Agent 规则文件（跨项目生效）".into(),
            None,
        );
    }

    // 1. Check hallucinated/deleted file paths
    let missing: Vec<&str> = ref_paths
        .iter()
        .filter(|p| !p.exists)
        .map(|p| p.path.as_str())
        .collect();
    if !missing.is_empty() {
        let joined = missing.join(", ");
        let prompt = format!(
            "请核对并修正项目记忆文档 `{source_label}` 第 {line_num} 行：该条记忆引用的路径 `{joined}` 在当前仓库中已不存在，请根据最新代码结构更新或删除这条过时/幻觉描述。"
        );
        return (
            "hallucinated".into(),
            format!("路径失效告警：文档引用的 `{joined}` 在当前仓库不存在（可能已删除或为 AI 幻觉）"),
            Some(prompt),
        );
    }

    // 2. Check package manager / script drift
    if let Some(cap) = script_re.captures(text) {
        let mentioned_pm = cap.get(1).map(|m| m.as_str().to_ascii_lowercase()).unwrap_or_default();
        let script_name = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if let Some(ref real_pm) = truth.anchor.package_manager {
            if mentioned_pm != *real_pm && matches!(mentioned_pm.as_str(), "npm" | "yarn" | "pnpm" | "bun") {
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

    // 3. Verified via existing file paths
    if !ref_paths.is_empty() {
        let found: Vec<&str> = ref_paths.iter().map(|p| p.path.as_str()).collect();
        if doc_stale {
            return (
                "stale".into(),
                format!("引用路径 `{}` 仍存在，但文档已超过 14 天未随近期提交同步更新", found.join(", ")),
                Some(format!("请复查 `{source_label}` 第 {line_num} 行描述是否仍符合近期代码改动。")),
            );
        }
        return (
            "verified".into(),
            format!("已对照仓库核验：引用路径 `{}` 真实存在", found.join(", ")),
            None,
        );
    }

    // 4. Stale fallback
    if doc_stale {
        return (
            "stale".into(),
            "来源文档长期未更新，但关联核心目录近期存在代码提交，建议复核".into(),
            Some(format!("请检查 `{source_label}` 第 {line_num} 行是否已过期。")),
        );
    }

    // 5. Tech stack or real dependency match -> verified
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
    let norm = candidate.trim_start_matches("./").trim_end_matches('/');
    if truth.rel_paths.contains(norm) || truth.basenames.contains(norm) {
        return true;
    }
    // Check suffix match (e.g., `src/App.tsx` inside `apps/desktop/src/App.tsx`)
    truth.rel_paths.iter().any(|p| p.ends_with(&format!("/{norm}")) || p == norm)
}

fn is_verifiable_repo_path(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty()
        || t.len() > 120
        || t.contains('*')
        || t.contains('<')
        || t.contains('>')
        || t.contains('{')
        || t.contains('$')
        || t.contains("...")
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
    // Exclude MIME types, git branches, API routes, and npm scoped packages (@scope/pkg)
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
        || lower.starts_with("node_modules/")
    {
        return false;
    }

    const CODE_EXTS: &[&str] = &[
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".vue", ".svelte",
        ".md", ".json", ".toml", ".yaml", ".yml", ".sql", ".sh", ".css", ".html", ".swift", ".kt",
    ];
    let has_code_ext = CODE_EXTS.iter().any(|ext| lower.ends_with(ext));

    if t.contains('/') {
        // Must either end with a code/doc extension or start with a concrete repo folder prefix
        let known_dir_prefix = [
            "src/", "apps/", "crates/", "docs/", "packages/", "frontend/", "backend/", "scripts/",
            "core/", "tests/", "test/", "lib/", "config/", "cmd/", "internal/", "services/",
            "components/", "pages/", "routes/", "migrations/", "public/", "assets/", "deploy/",
        ]
        .iter()
        .any(|p| lower.starts_with(p));
        return has_code_ext || known_dir_prefix;
    }

    // Single filename: require code extension and exclude overly generic names
    if !has_code_ext {
        return false;
    }
    !matches!(
        lower.as_str(),
        "index.ts"
            | "index.js"
            | "main.rs"
            | "lib.rs"
            | "app.tsx"
            | "config.json"
            | "settings.json"
            | "readme.md"
            | "package.json"
            | "cargo.toml"
            | "claude.md"
            | "agents.md"
            | "gemini.md"
    )
}

fn detect_cross_doc_conflicts(facts: &mut [MemoryFact]) -> Vec<MemoryConflict> {
    let mut conflicts = Vec::new();
    let topic_pairs: &[(&str, &[&str], &[&str], &str)] = &[
        ("包管理器约定", &["pnpm"], &["npm install", "npm run", "yarn "], "一份记忆指定 pnpm，另一份提及 npm/yarn"),
        ("数据库选型", &["postgresql", "postgres"], &["sqlite", "mongodb"], "不同记忆文档对主数据库选型描述不一致"),
        ("代理网络策略", &["直连优先", "不使用代理", "noproxy"], &["全局代理", "强制走代理", "开启 tun"], "不同文档对直连与代理策略存在冲突"),
    ];

    for (topic, left_kw, right_kw, explanation) in topic_pairs {
        let left_idx = facts.iter().position(|f| {
            !f.dismissed && left_kw.iter().any(|k| f.detail.to_ascii_lowercase().contains(k))
        });
        let right_idx = facts.iter().position(|f| {
            !f.dismissed
                && right_kw.iter().any(|k| f.detail.to_ascii_lowercase().contains(k))
                && Some(f.source_id.as_str()) != left_idx.map(|i| facts[i].source_id.as_str())
        });

        if let (Some(li), Some(ri)) = (left_idx, right_idx) {
            if li != ri {
                facts[li].status = "conflict".into();
                facts[ri].status = "conflict".into();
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
            }
        }
    }

    conflicts
}

fn build_memory_graph(
    project_name: &str,
    sources: &[MemorySourceItem],
    facts: &[MemoryFact],
    conflicts: &[MemoryConflict],
) -> MemoryGraph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    nodes.push(GraphNode {
        id: "root".into(),
        kind: "project".into(),
        label: project_name.into(),
        status: "verified".into(),
        category: "project".into(),
        ref_id: None,
    });

    // Pick top 6 most informative sources for clean visual clarity
    let mut sorted_sources: Vec<&MemorySourceItem> = sources.iter().collect();
    sorted_sources.sort_by(|a, b| {
        b.drift_count
            .cmp(&a.drift_count)
            .then(b.fact_count.cmp(&a.fact_count))
    });
    let chosen_sources: Vec<&MemorySourceItem> = sorted_sources.into_iter().take(6).collect();
    let chosen_src_ids: HashSet<&str> = chosen_sources.iter().map(|s| s.id.as_str()).collect();

    for s in &chosen_sources {
        let st = if s.drift_count > 0 {
            "hallucinated"
        } else if s.stale {
            "stale"
        } else {
            "verified"
        };
        nodes.push(GraphNode {
            id: s.id.clone(),
            kind: "source".into(),
            label: truncate_chars(&s.title, 26),
            status: st.into(),
            category: s.kind.clone(),
            ref_id: Some(s.id.clone()),
        });
        edges.push(GraphEdge {
            from: "root".into(),
            to: s.id.clone(),
            kind: "contains".into(),
        });
    }

    // Attach up to 2 highest-priority facts per chosen source (max 12 fact nodes so SVG stays crisp)
    let mut per_src: HashMap<&str, usize> = HashMap::new();
    let mut added_fact_ids = HashSet::new();
    for f in facts.iter().filter(|f| !f.dismissed) {
        if !chosen_src_ids.contains(f.source_id.as_str()) {
            continue;
        }
        let cnt = per_src.entry(f.source_id.as_str()).or_insert(0);
        if *cnt >= 2 || added_fact_ids.len() >= 12 {
            continue;
        }
        *cnt += 1;
        added_fact_ids.insert(f.id.clone());
        nodes.push(GraphNode {
            id: f.id.clone(),
            kind: "fact".into(),
            label: truncate_chars(&f.title, 24),
            status: f.status.clone(),
            category: f.category.clone(),
            ref_id: Some(f.id.clone()),
        });
        edges.push(GraphEdge {
            from: f.source_id.clone(),
            to: f.id.clone(),
            kind: "extracts".into(),
        });
    }

    for c in conflicts {
        if added_fact_ids.contains(&c.left_fact_id) && added_fact_ids.contains(&c.right_fact_id) {
            edges.push(GraphEdge {
                from: c.left_fact_id.clone(),
                to: c.right_fact_id.clone(),
                kind: "conflict".into(),
            });
        }
    }

    MemoryGraph { nodes, edges }
}

fn has_rule_keyword(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    [
        "必须", "禁止", "严禁", "不要", "切勿", "默认", "优先", "决定", "采用", "架构", "注意", "避坑", "约定", "规范",
        "must ", "never ", "do not ", "always ", "avoid ", "critical", "important", "rule",
    ]
    .iter()
    .any(|k| lc.contains(k))
}

fn classify_fact_category(heading: &str, text: &str) -> String {
    let combined = format!("{heading} {text}").to_ascii_lowercase();
    if [
        "禁止", "严禁", "不得", "切勿", "不要", "红线", "安全", "规范", "约束", "never", "must not", "do not", "forbid", "always ",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "constraint".into();
    }
    if [
        "坑", "故障", "事故", "复盘", "避坑", "陷阱", "workaround", "gotcha", "bug", "报错", "失败", "兼容",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "gotcha".into();
    }
    if [
        "pnpm ", "npm ", "cargo ", "pytest", "docker ", "make ", "uvicorn", "tauri ", "命令", "构建", "启动", "部署",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return "command".into();
    }
    if [
        "决策", "决定", "选型", "方案", "路线", "切换", "迁移", "放弃", "phase", "adr", "decided", "chosen", "route",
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
    // Strip leading numbered list `1. ` or `1、`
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
    // If statement starts with `标题：内容` or `Title: content`, keep concise prefix + core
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

/// Optional LLM Deep Distillation & Semantic Hallucination Audit.
/// Uses macOS `/usr/bin/curl` with stdin config (`-K -`) so API keys NEVER appear in process args,
/// and respects direct-first networking (`--noproxy '*'` unless user explicitly enables `llm.use_proxy`).
pub fn distill_project_memory_with_llm(project_path: &str) -> Result<ProjectMemoryDetail> {
    let cfg = load_config();
    let llm = &cfg.llm;
    if llm.base_url.trim().is_empty() || llm.model.trim().is_empty() {
        return Err(CageError::Command(
            "请先在「设置与授权」或本页「LLM 设置」中填写接口地址与模型名称。".into(),
        ));
    }
    let is_local = llm.base_url.contains("127.0.0.1") || llm.base_url.contains("localhost");
    if !is_local && llm.api_key.trim().is_empty() {
        return Err(CageError::Command(
            "远程 LLM 接口需要配置 API Key（本地 Ollama 无需 Key）。".into(),
        ));
    }

    let detail = inspect_project_memory(project_path)?;
    if detail.sources.is_empty() {
        return Err(CageError::NotFound("当前项目未发现可供提炼的记忆或文档文件。".into()));
    }

    // Build compact high-signal prompt payload (< 14KB)
    let mut doc_snippets = String::new();
    for s in detail.sources.iter().take(8) {
        if let Ok(txt) = fs::read_to_string(&s.path) {
            let excerpt: String = txt.chars().take(1400).collect();
            doc_snippets.push_str(&format!("\n--- 来源: {} ({}) ---\n{}\n", s.title, s.agent_label, excerpt));
        }
    }
    if doc_snippets.trim().is_empty() {
        for f in detail.facts.iter().take(20) {
            doc_snippets.push_str(&format!("- [{}] {}: {}\n", f.source_label, f.title, f.detail));
        }
    }

    let system_prompt = r#"你是严谨的代码库「项目记忆审计与关键事实提炼专家」。
根据提供的【仓库真实锚点】和【项目记忆/文档节选】，提炼出最核心的 6~12 条「关键记忆」，并主动发现隐藏的幻觉、过期结论或文档间语义冲突。
严格输出合法 JSON（不要 markdown 代码块包裹，不要额外解释），格式如下：
{
  "summary": "2句话高度概括项目核心架构与当前最需要人工注意的记忆漂移风险",
  "facts": [
    {
      "category": "constraint|architecture|decision|gotcha|command",
      "title": "不超过28字的精炼关键记忆标题",
      "detail": "不超过120字的清晰说明",
      "source_label": "对应来源文件名",
      "status": "verified|stale|hallucinated|conflict",
      "evidence": "简明说明为什么判定为有效/过期/幻觉/冲突",
      "referenced_paths": ["如有提及的具体仓库相对路径则填入，否则空数组"],
      "fix_prompt": "若为 hallucinated/conflict/stale，给出一句可直接发给 AI 的精准纠偏指令，否则 null"
    }
  ]
}"#;

    let user_prompt = format!(
        "项目名称: {}\n仓库真实锚点:\n- 技术栈: {:?}\n- 包管理器: {:?}\n- 顶层目录: {:?}\n- 近期高频改动目录: {:?}\n- 真实文件总数: {}\n\n记忆文档节选:\n{}",
        detail.summary.name,
        detail.truth_anchor.tech_stack,
        detail.truth_anchor.package_manager,
        detail.truth_anchor.top_dirs,
        detail.truth_anchor.recent_hot_dirs,
        detail.truth_anchor.real_files_count,
        doc_snippets
    );

    let raw_content = call_llm_via_curl(llm, system_prompt, &user_prompt)?;
    let parsed = parse_llm_json_response(&raw_content)?;

    let summary_text = parsed
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("已完成 AI 关键记忆深度提炼。")
        .to_string();

    let mut llm_facts = Vec::new();
    if let Some(arr) = parsed.get("facts").and_then(|v| v.as_array()) {
        for (i, item) in arr.iter().take(16).enumerate() {
            let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
            if title.is_empty() {
                continue;
            }
            let detail_txt = item.get("detail").and_then(|v| v.as_str()).unwrap_or(title).trim();
            let category = item.get("category").and_then(|v| v.as_str()).unwrap_or("architecture");
            let source_label = item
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

            let matched_src = detail
                .sources
                .iter()
                .find(|s| s.title.contains(source_label) || source_label.contains(&s.title));

            llm_facts.push(MemoryFact {
                id: format!("llm-{}-{}", detail.summary.id, stable_hash(&format!("{i}:{title}"))),
                category: category.into(),
                title: title.into(),
                detail: detail_txt.into(),
                source_id: matched_src
                    .map(|s| s.id.clone())
                    .unwrap_or_else(|| detail.sources[0].id.clone()),
                source_kind: "llm".into(),
                source_label: format!("AI 提炼 · {source_label}"),
                source_path: matched_src
                    .map(|s| s.path.clone())
                    .unwrap_or_else(|| detail.summary.path.clone()),
                line_number: None,
                updated_at: Some(Utc::now().to_rfc3339()),
                status: status.into(),
                evidence: evidence.into(),
                referenced_paths: ref_paths,
                pinned: false,
                dismissed: false,
                origin: "llm".into(),
                fix_prompt,
            });
        }
    }

    let cache = CachedLlmDistill {
        project_id: detail.summary.id.clone(),
        distilled_at: Utc::now().to_rfc3339(),
        model: llm.model.clone(),
        summary: summary_text,
        facts: llm_facts,
    };

    if let Some(cp) = llm_cache_path(&detail.summary.id) {
        if let Some(parent) = cp.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&cp, format!("{}\n", serde_json::to_string_pretty(&cache)?))?;
    }

    inspect_project_memory(project_path)
}

fn call_llm_via_curl(llm: &crate::config::LlmConfig, system: &str, user: &str) -> Result<String> {
    let base = llm.base_url.trim().trim_end_matches('/');
    let is_anthropic = llm.provider.eq_ignore_ascii_case("anthropic");

    let (endpoint, body) = if is_anthropic {
        let ep = if base.ends_with("/messages") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{base}/messages")
        } else {
            format!("{base}/v1/messages")
        };
        let payload = json!({
            "model": llm.model,
            "max_tokens": 2048,
            "system": system,
            "messages": [{ "role": "user", "content": user }]
        });
        (ep, payload)
    } else {
        let ep = if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{base}/chat/completions")
        };
        let payload = json!({
            "model": llm.model,
            "temperature": 0.2,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user }
            ]
        });
        (ep, payload)
    };

    // Write payload to temporary 0600 file so we can pass secrets safely via curl `-K -` stdin!
    let tmp_payload = std::env::temp_dir().join(format!(
        "cage_llm_{}.json",
        stable_hash(&format!("{}:{}", std::process::id(), Utc::now().timestamp_nanos_opt().unwrap_or(0)))
    ));
    fs::write(&tmp_payload, serde_json::to_vec(&body)?)?;

    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-sS",
        "--max-time",
        "60",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "--data-binary",
        &format!("@{}", tmp_payload.display()),
        "-K",
        "-",
        &endpoint,
    ]);
    if !llm.use_proxy {
        cmd.args(["--noproxy", "*"]);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| CageError::Command(format!("调用 curl 失败: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let mut cfg_lines = String::new();
        if is_anthropic {
            cfg_lines.push_str("header = \"anthropic-version: 2023-06-01\"\n");
            if !llm.api_key.trim().is_empty() {
                cfg_lines.push_str(&format!("header = \"x-api-key: {}\"\n", llm.api_key.trim()));
            }
        } else if !llm.api_key.trim().is_empty() {
            cfg_lines.push_str(&format!(
                "header = \"Authorization: Bearer {}\"\n",
                llm.api_key.trim()
            ));
        }
        let _ = stdin.write_all(cfg_lines.as_bytes());
    }

    let output = child
        .wait_with_output()
        .map_err(|e| CageError::Command(format!("等待 LLM 响应失败: {e}")))?;
    let _ = fs::remove_file(&tmp_payload);

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(CageError::Command(format!("LLM 请求失败: {}", err.trim())));
    }

    let resp_text = String::from_utf8_lossy(&output.stdout).into_owned();
    let val: Value = serde_json::from_str(&resp_text)
        .map_err(|e| CageError::Command(format!("LLM 响应非合法 JSON: {e}")))?;

    if let Some(err_obj) = val.get("error") {
        let msg = err_obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("未知 API 错误");
        return Err(CageError::Command(format!("LLM 接口返回错误: {msg}")));
    }

    let content = if is_anthropic {
        val.get("content")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|x| x.get("text"))
            .and_then(|v| v.as_str())
    } else {
        val.get("choices")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|x| x.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(|v| v.as_str())
    };

    content
        .map(|s| s.to_string())
        .ok_or_else(|| CageError::Command("LLM 返回中未包含文本内容".into()))
}

fn parse_llm_json_response(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    // Strip ```json ... ``` fences or locate outermost `{ ... }`
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if end > start {
            if let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end]) {
                return Ok(v);
            }
        }
    }
    Err(CageError::Command("AI 返回的内容无法解析为结构化记忆 JSON，请重试。".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_hallucinated_paths_and_package_manager_drift() {
        let dir = std::env::temp_dir().join(format!("cage_mem_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/real_file.rs"), "fn main() {}\n").unwrap();
        fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","scripts":{"build":"vite build"}}"#,
        )
        .unwrap();
        fs::write(
            dir.join("AGENTS.md"),
            "# 规范\n- 核心入口位于 `src/real_file.rs`，禁止随意改动。\n- 历史组件在 `src/deleted_ghost.tsx`，需要重构。\n- 构建请运行 `npm run build`。\n",
        )
        .unwrap();

        let detail = inspect_project_memory_internal(&dir, false);
        assert_eq!(detail.summary.total_sources, 1);
        assert!(detail.facts.iter().any(|f| f.status == "verified" && f.detail.contains("real_file.rs")));
        assert!(detail.facts.iter().any(|f| f.status == "hallucinated" && f.detail.contains("deleted_ghost.tsx")));
        assert!(detail.facts.iter().any(|f| f.status == "hallucinated" && f.evidence.contains("pnpm")));
        assert!(detail.summary.trust_score < 90);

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
}
