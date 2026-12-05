use crate::mcp;
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const CONTEXT_WINDOW_TOKENS: usize = 200_000;
const MAX_INSTRUCTION_READ_BYTES: u64 = 2 * 1024 * 1024;
const LARGE_FILE_THRESHOLD_BYTES: u64 = 512 * 1024;
const MAX_WALK_ENTRIES: usize = 6_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietInstructionFile {
    pub path: String,
    pub relative_path: String,
    /// "repo" | "global"
    pub scope: String,
    pub lines: usize,
    pub bytes: u64,
    pub tokens_est: usize,
    pub over_budget: bool,
    pub duplicate_of: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietMcpItem {
    pub source: String,
    #[serde(default)]
    pub source_id: String,
    pub name: String,
    pub estimated_tokens: u32,
    pub measured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietAgentBreakdown {
    pub agent_id: String,
    pub agent_name: String,
    pub instruction_tokens: usize,
    pub mcp_schema_tokens: usize,
    pub skills_tokens: usize,
    pub total_tokens: usize,
    pub budget_pct: f64,
    pub grade: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietLargeFile {
    pub relative_path: String,
    pub bytes: u64,
    pub suggested_pattern: String,
    pub already_ignored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietRecommendation {
    pub id: String,
    /// "high" | "medium" | "low"
    pub priority: String,
    pub title: String,
    pub detail: String,
    pub estimated_savings_tokens: usize,
    /// "claudeignore" | "gateway" | "trim_instructions" | "dedup_instructions"
    pub action_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextDietReport {
    pub generated_at: DateTime<Utc>,
    pub project_path: String,
    pub cold_start_tokens_total: usize,
    pub instruction_tokens: usize,
    pub mcp_schema_tokens: usize,
    pub mcp_raw_tokens: usize,
    pub skills_tokens: usize,
    pub context_window_tokens: usize,
    pub context_budget_pct: f64,
    /// "A" | "B" | "C" | "D" | "F"
    pub grade: String,
    pub tool_search_enabled: bool,
    pub instruction_files: Vec<DietInstructionFile>,
    pub heavy_mcp_servers: Vec<DietMcpItem>,
    pub large_unignored_files: Vec<DietLargeFile>,
    pub suggested_claudeignore_patterns: Vec<String>,
    pub recommendations: Vec<DietRecommendation>,
    #[serde(default)]
    pub by_agent: Vec<DietAgentBreakdown>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeIgnoreApplyResult {
    pub file_path: String,
    pub dry_run: bool,
    pub added_patterns: Vec<String>,
    pub skipped_patterns: Vec<String>,
}

/// CJK-aware rough token estimator (~4 ASCII chars/token, ~1.5 CJK chars/token).
pub fn estimate_text_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut ascii_chars = 0usize;
    let mut non_ascii_chars = 0usize;
    for ch in text.chars() {
        if ch.is_ascii() {
            ascii_chars += 1;
        } else {
            non_ascii_chars += 1;
        }
    }
    let est = (ascii_chars / 4) + (non_ascii_chars * 2 / 3);
    est.max(1)
}

fn is_instruction_filename(name: &str) -> bool {
    matches!(
        name,
        "CLAUDE.md"
            | "CLAUDE.local.md"
            | "AGENTS.md"
            | "GEMINI.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | "copilot-instructions.md"
    )
}

fn is_instruction_relpath(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let file_name = norm.rsplit('/').next().unwrap_or("");
    if is_instruction_filename(file_name) {
        return true;
    }
    if (norm.starts_with(".claude/rules/") || norm.starts_with(".claude/commands/"))
        && norm.ends_with(".md")
    {
        return true;
    }
    if norm.starts_with(".cursor/rules/") && (norm.ends_with(".mdc") || norm.ends_with(".md")) {
        return true;
    }
    if norm.starts_with(".claude/skills/") && file_name == "SKILL.md" {
        return true;
    }
    if norm.starts_with(".agent/rules/") && norm.ends_with(".md") {
        return true;
    }
    false
}

fn should_skip_walk_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".next"
            | ".nuxt"
            | ".turbo"
            | ".cache"
            | ".pnpm-store"
    )
}

const MAX_IGNORE_BYTES: u64 = 256 * 1024;

fn open_and_read_confined_file(
    path: &Path,
    allowed_root_canon: &Path,
    max_bytes: u64,
) -> Option<(PathBuf, u64, String)> {
    use std::io::Read;
    let canon = fs::canonicalize(path).ok()?;
    if !canon.starts_with(allowed_root_canon) {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts.open(&canon).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    if f.take(max_bytes + 1).read_to_end(&mut buf).is_err() || buf.len() as u64 > max_bytes {
        return None;
    }
    let text = String::from_utf8(buf).ok()?;
    Some((canon, meta.len(), text))
}

fn read_existing_ignore_patterns(root: &Path) -> Vec<String> {
    let mut patterns = Vec::new();
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    for file in [".claudeignore", ".cursorignore"] {
        let p = root.join(file);
        let Some((_, _, raw)) = open_and_read_confined_file(&p, &root_canon, MAX_IGNORE_BYTES)
        else {
            continue;
        };
        let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                patterns.push(t.to_string());
            }
        }
    }
    patterns
}

fn wildcard_glob_match(pat: &str, text: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return text == pat;
    }
    let last_idx = parts.len() - 1;
    let mut rest = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if idx == last_idx {
            if !rest.ends_with(part) {
                return false;
            }
            rest = "";
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

fn pattern_matches_rel_single(raw_pattern: &str, rel: &str) -> bool {
    let mut p = raw_pattern.trim();
    if let Some(unescaped) = p.strip_prefix("\\#") {
        p = unescaped;
        let full = format!("#{p}");
        return pattern_matches_rel_core(&full, rel);
    }
    if let Some(unescaped) = p.strip_prefix("\\!") {
        p = unescaped;
        let full = format!("!{p}");
        return pattern_matches_rel_core(&full, rel);
    }
    pattern_matches_rel_core(p, rel)
}

fn pattern_matches_rel_core(raw_pattern: &str, rel: &str) -> bool {
    let rel = rel.trim_start_matches("./");
    let p = raw_pattern
        .trim()
        .trim_start_matches("./")
        .trim_end_matches('/');
    if p.is_empty() {
        return false;
    }
    if let Some(rest) = p.strip_prefix("**/") {
        if pattern_matches_rel_core(rest, rel) {
            return true;
        }
        for (idx, _) in rel.match_indices('/') {
            let suffix = &rel[idx + 1..];
            if pattern_matches_rel_core(rest, suffix) {
                return true;
            }
        }
        return false;
    }
    if p.contains('*') {
        if p.contains('/') {
            return wildcard_glob_match(p, rel);
        }
        let fname = rel.rsplit('/').next().unwrap_or(rel);
        return wildcard_glob_match(p, rel) || wildcard_glob_match(p, fname);
    }
    rel == p || rel.starts_with(&format!("{p}/"))
}

fn is_rel_ignored_by_patterns(patterns: &[String], rel: &str) -> bool {
    let mut ignored = false;
    for pat in patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('!') {
            if pattern_matches_rel_single(neg, rel) {
                ignored = false;
            }
        } else if pattern_matches_rel_single(trimmed, rel) {
            ignored = true;
        }
    }
    ignored
}

fn suggest_ignore_pattern_for_rel(rel: &str) -> String {
    let parts: Vec<&str> = rel.split('/').collect();
    if let Some(&top) = parts.first() {
        if matches!(
            top,
            "dist"
                | "build"
                | "out"
                | "coverage"
                | "storybook-static"
                | "vendor"
                | "third_party"
                | "logs"
                | "tmp"
                | "data"
                | "datasets"
                | "snapshots"
                | "artifacts"
        ) && parts.len() > 1
        {
            return format!("{top}/");
        }
    }
    if rel.ends_with(".min.js") {
        return "*.min.js".into();
    }
    if rel.ends_with(".map") {
        return "*.map".into();
    }
    if rel.ends_with(".jsonl") {
        return "*.jsonl".into();
    }
    if rel.ends_with(".log") {
        return "*.log".into();
    }
    if rel.starts_with('#') || rel.starts_with('!') {
        return format!("\\{rel}");
    }
    rel.to_string()
}

fn normalize_for_dedup(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_generated_or_vendor_prefix(rel: &str) -> bool {
    let first = rel.split('/').next().unwrap_or("");
    matches!(
        first,
        "dist" | "build" | "out" | "vendor" | "third_party" | ".worktrees" | "coverage"
    )
}

fn instruction_owner_agents(rel: &str) -> &'static [&'static str] {
    let norm = rel.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let file_name = norm.rsplit('/').next().unwrap_or("");
    if lower.starts_with("~/.claude/")
        || lower.starts_with(".claude/")
        || file_name == "CLAUDE.md"
        || file_name == "CLAUDE.local.md"
    {
        &["claude"]
    } else if lower.starts_with("~/.config/opencode/") {
        &["opencode"]
    } else if lower.starts_with("~/.codex/") {
        &["codex"]
    } else if file_name == "AGENTS.md" {
        &["codex", "opencode"]
    } else if lower.starts_with(".cursor/") || file_name == ".cursorrules" {
        &["cursor"]
    } else if lower.starts_with(".agent/rules/") {
        &["antigravity"]
    } else if lower.starts_with("~/.gemini/") || file_name == "GEMINI.md" {
        &["gemini", "antigravity"]
    } else {
        &["claude", "codex", "cursor", "gemini", "opencode", "antigravity"]
    }
}

fn mcp_source_to_agent(source_id: &str) -> Option<&'static str> {
    let s = source_id.to_ascii_lowercase();
    if s.contains("claude") || s == "project-mcp" {
        Some("claude")
    } else if s.contains("codex") {
        Some("codex")
    } else if s.contains("cursor") {
        Some("cursor")
    } else if s.contains("antigravity") {
        Some("antigravity")
    } else if s.contains("opencode") {
        Some("opencode")
    } else if s.contains("gemini") {
        Some("gemini")
    } else {
        None
    }
}

fn grade_for_tokens(tokens: usize, has_over_budget: bool) -> String {
    if tokens < 8_000 && !has_over_budget {
        "A"
    } else if tokens < 18_000 {
        "B"
    } else if tokens < 32_000 {
        "C"
    } else if tokens < 55_000 {
        "D"
    } else {
        "F"
    }
    .to_string()
}

fn git_ignored_set(root: &Path, rel_paths: &[String]) -> HashSet<String> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    if rel_paths.is_empty() || !root.join(".git").exists() {
        return HashSet::new();
    }
    let Ok(mut child) = Command::new("git")
        .current_dir(root)
        .args(["check-ignore", "-z", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return HashSet::new();
    };
    let stdin_opt = child.stdin.take();
    let stdout_opt = child.stdout.take();
    // Write stdin and drain stdout concurrently to eliminate POSIX pipe buffer deadlocks
    // when inspecting repositories with hundreds or thousands of large files.
    let stdout_bytes = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            if let Some(mut stdin) = stdin_opt {
                for p in rel_paths {
                    if stdin.write_all(p.as_bytes()).is_err() || stdin.write_all(&[0]).is_err() {
                        break;
                    }
                }
            }
        });
        let mut buf = Vec::new();
        if let Some(mut stdout) = stdout_opt {
            let _ = stdout.read_to_end(&mut buf);
        }
        let _ = writer.join();
        buf
    });
    let _ = child.wait();
    stdout_bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).replace('\\', "/"))
        .collect()
}

fn build_diet_recommendations(
    mcp_schema_tokens: usize,
    instruction_files: &[DietInstructionFile],
    large_files: &[DietLargeFile],
    suggested_claudeignore_patterns: &[String],
) -> Vec<DietRecommendation> {
    let over_budget_files: Vec<&DietInstructionFile> =
        instruction_files.iter().filter(|f| f.over_budget).collect();
    let dup_files: Vec<&DietInstructionFile> = instruction_files
        .iter()
        .filter(|f| f.duplicate_of.is_some())
        .collect();

    let mut recommendations: Vec<DietRecommendation> = Vec::new();
    if mcp_schema_tokens >= 6_000 {
        let savings = (mcp_schema_tokens as f64 * 0.85) as usize;
        recommendations.push(DietRecommendation {
            id: "DIET-MCP-GATEWAY".into(),
            priority: "high".into(),
            title: "接入 MCP 按需代理网关".into(),
            detail: format!(
                "当前已启用 MCP 占用约 {} Token · 切换为按需网关可压缩至约 1.2K",
                mcp_schema_tokens
            ),
            estimated_savings_tokens: savings,
            action_kind: "gateway".into(),
        });
    }
    if !over_budget_files.is_empty() {
        let excess: usize = over_budget_files
            .iter()
            .map(|f| f.tokens_est.saturating_sub(1_800))
            .sum();
        let top_name = over_budget_files[0].relative_path.clone();
        recommendations.push(DietRecommendation {
            id: "DIET-TRIM-INSTRUCTIONS".into(),
            priority: if excess > 4_000 { "high" } else { "medium" }.into(),
            title: "精简超长项目规范文件".into(),
            detail: format!(
                "{} 等 {} 个文件超过 200 行 · 建议拆分到按需加载的模块化文档",
                top_name,
                over_budget_files.len()
            ),
            estimated_savings_tokens: excess,
            action_kind: "trim_instructions".into(),
        });
    }
    if !dup_files.is_empty() {
        let dup_tokens: usize = dup_files.iter().map(|f| f.tokens_est).sum();
        recommendations.push(DietRecommendation {
            id: "DIET-DEDUP-INSTRUCTIONS".into(),
            priority: "medium".into(),
            title: "合并重复的规范副本".into(),
            detail: format!(
                "检测到 {} 份内容重复的规范文件 · 建议使用软链接或 cage memory sync 统一维护",
                dup_files.len()
            ),
            estimated_savings_tokens: dup_tokens,
            action_kind: "dedup_instructions".into(),
        });
    }
    if !suggested_claudeignore_patterns.is_empty() {
        let unignored_cnt = large_files.iter().filter(|f| !f.already_ignored).count();
        recommendations.push(DietRecommendation {
            id: "DIET-CLAUDEIGNORE".into(),
            priority: if unignored_cnt >= 3 { "medium" } else { "low" }.into(),
            title: "生成 .claudeignore 屏蔽大文件".into(),
            detail: format!(
                "发现 {} 个大于 512 KB 的未忽略文件 · 写入 .claudeignore 可避免无效检索与误读",
                unignored_cnt
            ),
            estimated_savings_tokens: unignored_cnt * 1_500,
            action_kind: "claudeignore".into(),
        });
    }
    recommendations
}

/// Analyze a workspace's cold-start context token tax across instruction files,
/// enabled MCP tool schemas, local skills, and large unignored files polluting grep/glob.
pub fn analyze_context_diet(project_path: &str) -> Result<ContextDietReport> {
    analyze_context_diet_for_agent(project_path, None)
}

/// Analyze context diet optionally filtered to a single coding agent
/// (`claude` | `codex` | `cursor` | `gemini` | `opencode` | `antigravity`).
pub fn analyze_context_diet_for_agent(
    project_path: &str,
    agent_filter: Option<&str>,
) -> Result<ContextDietReport> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{}",
            root.display()
        )));
    }
    let home = dirs::home_dir();
    let (mut rep, inst_owners) = analyze_context_diet_with_mcp_and_owners(&root, home.as_deref(), true)?;
    if let Some(af) = agent_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all")
    {
        if let Some(bd) = rep.by_agent.iter().find(|b| b.agent_id == af).cloned() {
            rep.instruction_files = rep
                .instruction_files
                .into_iter()
                .zip(inst_owners)
                .filter(|(_, owners)| owners.contains(&af.as_str()))
                .map(|(f, _)| f)
                .collect();
            rep.heavy_mcp_servers
                .retain(|m| mcp_source_to_agent(&m.source_id) == Some(af.as_str()));
            rep.instruction_tokens = bd.instruction_tokens;
            rep.mcp_schema_tokens = bd.mcp_schema_tokens;
            rep.mcp_raw_tokens = if af == "claude" && rep.tool_search_enabled {
                ((bd.mcp_schema_tokens as f64) / 0.30).round() as usize
            } else {
                bd.mcp_schema_tokens
            };
            rep.skills_tokens = bd.skills_tokens;
            rep.cold_start_tokens_total = bd.total_tokens;
            rep.context_budget_pct = bd.budget_pct;
            rep.grade = bd.grade;
            rep.recommendations = build_diet_recommendations(
                rep.mcp_schema_tokens,
                &rep.instruction_files,
                &rep.large_unignored_files,
                &rep.suggested_claudeignore_patterns,
            );
        } else {
            return Err(CageError::Command(format!(
                "不支持的 --agent 参数 `{af}`，可选：claude | codex | cursor | gemini | opencode | antigravity | all"
            )));
        }
    }
    Ok(rep)
}

#[cfg(test)]
fn analyze_context_diet_with_mcp(
    root: &Path,
    home: Option<&Path>,
    include_global_mcp: bool,
) -> Result<ContextDietReport> {
    analyze_context_diet_with_mcp_and_owners(root, home, include_global_mcp).map(|(r, _)| r)
}

fn analyze_context_diet_with_mcp_and_owners(
    root: &Path,
    home: Option<&Path>,
    include_global_mcp: bool,
) -> Result<(ContextDietReport, Vec<Vec<&'static str>>)> {
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let home_canon = home.map(|h| fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf()));
    let mut instruction_files: Vec<DietInstructionFile> = Vec::new();
    let mut instruction_owners: Vec<Vec<&'static str>> = Vec::new();
    let mut canon_to_inst_idx: HashMap<PathBuf, usize> = HashMap::new();
    let mut seen_canon_paths: HashSet<PathBuf> = HashSet::new();
    let mut normalized_hashes: HashMap<String, String> = HashMap::new();

    let mut inspect_instruction = |path: &Path, rel: String, scope: &str| {
        let allowed_root = if scope == "global" {
            match home_canon.as_deref() {
                Some(hc) => hc,
                None => return,
            }
        } else {
            root_canon.as_path()
        };
        let Ok(canon) = fs::canonicalize(path) else {
            return;
        };
        if !canon.starts_with(allowed_root) {
            return;
        }
        let owners = instruction_owner_agents(&rel);
        if let Some(&idx) = canon_to_inst_idx.get(&canon) {
            // Merge owner agents across symlinked duplicates (e.g. CLAUDE.md -> AGENTS.md)
            // so per-agent breakdowns never zero out one agent depending on WalkDir order!
            for &ag in owners {
                if !instruction_owners[idx].contains(&ag) {
                    instruction_owners[idx].push(ag);
                }
            }
            return;
        }
        let Some((_, byte_len, text)) =
            open_and_read_confined_file(&canon, allowed_root, MAX_INSTRUCTION_READ_BYTES)
        else {
            return;
        };
        seen_canon_paths.insert(canon.clone());
        let lines = text.lines().count();
        let tokens_est = estimate_text_tokens(&text);
        let norm = normalize_for_dedup(&text);
        let duplicate_of = if norm.len() >= 120 {
            let hash = crate::mcp_security::sha256_hex(norm.as_bytes());
            if let Some(first_rel) = normalized_hashes.get(&hash) {
                Some(first_rel.clone())
            } else {
                normalized_hashes.insert(hash, rel.clone());
                None
            }
        } else {
            None
        };
        let idx = instruction_files.len();
        canon_to_inst_idx.insert(canon, idx);
        instruction_owners.push(owners.to_vec());
        instruction_files.push(DietInstructionFile {
            path: path.display().to_string(),
            relative_path: rel,
            scope: scope.into(),
            lines,
            bytes: byte_len,
            tokens_est,
            over_budget: lines > 200 || tokens_est > 2_500,
            duplicate_of,
        });
    };

    // 1. Walk repository for instruction files & large unignored files
    let existing_ignores = read_existing_ignore_patterns(root);
    let mut large_files: Vec<DietLargeFile> = Vec::new();
    let mut walked = 0usize;

    let walker = WalkDir::new(root)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                if let Some(name) = e.file_name().to_str() {
                    return !should_skip_walk_dir(name);
                }
            }
            true
        });

    for entry in walker.flatten() {
        walked += 1;
        if walked > MAX_WALK_ENTRIES {
            break;
        }
        if !entry.file_type().is_file() && !entry.file_type().is_symlink() {
            continue;
        }
        let Ok(rel_path) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if is_instruction_relpath(&rel) && !is_generated_or_vendor_prefix(&rel) {
            inspect_instruction(entry.path(), rel, "repo");
            continue;
        }
        if entry.file_type().is_symlink() {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.len() >= LARGE_FILE_THRESHOLD_BYTES {
                let already_ignored = is_rel_ignored_by_patterns(&existing_ignores, &rel);
                large_files.push(DietLargeFile {
                    suggested_pattern: suggest_ignore_pattern_for_rel(&rel),
                    relative_path: rel,
                    bytes: meta.len(),
                    already_ignored,
                });
            }
        }
    }

    // Also respect `.gitignore` via `git check-ignore -z --stdin` when inside a Git repository
    let unignored_candidates: Vec<String> = large_files
        .iter()
        .filter(|lf| !lf.already_ignored)
        .map(|lf| lf.relative_path.clone())
        .collect();
    if !unignored_candidates.is_empty() {
        let git_ignored = git_ignored_set(root, &unignored_candidates);
        if !git_ignored.is_empty() {
            for lf in &mut large_files {
                if git_ignored.contains(&lf.relative_path) {
                    lf.already_ignored = true;
                }
            }
        }
    }

    // 2. Global user instruction files (also injected on every cold start)
    if let Some(h) = home {
        for (sub, label) in [
            (".claude/CLAUDE.md", "~/.claude/CLAUDE.md"),
            (".codex/AGENTS.md", "~/.codex/AGENTS.md"),
            (".config/opencode/AGENTS.md", "~/.config/opencode/AGENTS.md"),
            (".gemini/GEMINI.md", "~/.gemini/GEMINI.md"),
        ] {
            let p = h.join(sub);
            if p.is_file() {
                inspect_instruction(&p, label.into(), "global");
            }
        }
    }

    // Sort instruction_files and instruction_owners together by tokens_est descending
    let mut paired_inst: Vec<(DietInstructionFile, Vec<&'static str>)> = instruction_files
        .into_iter()
        .zip(instruction_owners)
        .collect();
    paired_inst.sort_by_key(|(f, _)| std::cmp::Reverse(f.tokens_est));
    let (instruction_files, instruction_owners): (Vec<_>, Vec<_>) = paired_inst.into_iter().unzip();

    // Sort unignored large files first so gitignored build artifacts never evict real unignored bloat!
    large_files.sort_by_key(|f| (f.already_ignored, std::cmp::Reverse(f.bytes)));
    large_files.truncate(12);

    let existing_ignore_keys: HashSet<String> = existing_ignores
        .iter()
        .filter(|p| !p.starts_with('!'))
        .map(|p| p.trim().trim_start_matches("./").trim_end_matches('/').to_string())
        .collect();
    let mut suggested_claudeignore_patterns: Vec<String> = Vec::new();
    let mut seen_pat: HashSet<String> = HashSet::new();
    for lf in &large_files {
        let key = lf
            .suggested_pattern
            .trim()
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_string();
        if !lf.already_ignored
            && !existing_ignore_keys.contains(&key)
            && seen_pat.insert(lf.suggested_pattern.clone())
        {
            suggested_claudeignore_patterns.push(lf.suggested_pattern.clone());
        }
    }

    // 3. MCP & Skills overhead (pass explicit turn hint so we NEVER trigger a hidden 30-day cost scan!)
    let mut agent_mcp_tokens: HashMap<&'static str, usize> = HashMap::new();
    let mut agent_skill_tokens: HashMap<&'static str, usize> = HashMap::new();
    let (mcp_schema_tokens, mcp_raw_tokens, skills_tokens, tool_search_enabled, heavy_mcp_servers) =
        if include_global_mcp {
            let ov = mcp::get_mcp_overview_with_turns(Some(400), None);
            let mut seen_heavy: HashSet<(String, String)> = HashSet::new();
            let mut heavy: Vec<DietMcpItem> = Vec::new();
            for s in &ov.servers {
                if !s.enabled {
                    continue;
                }
                if let Some(aid) = mcp_source_to_agent(&s.source_id) {
                    *agent_mcp_tokens.entry(aid).or_insert(0) += s.estimated_tokens as usize;
                }
                if s.estimated_tokens >= 1_200
                    && seen_heavy.insert((s.source_id.clone(), s.name.clone()))
                {
                    heavy.push(DietMcpItem {
                        source: s.source.clone(),
                        source_id: s.source_id.clone(),
                        name: s.name.clone(),
                        estimated_tokens: s.estimated_tokens,
                        measured: s.tokens_measured,
                    });
                }
            }
            heavy.sort_by_key(|m| std::cmp::Reverse(m.estimated_tokens));
            heavy.truncate(8);

            // Deduplicate synced/symlinked skills by canonical path so 6 synced agent copies count ONCE,
            // and never double-count global instruction files already counted in Step 2!
            let instruction_canon_paths = seen_canon_paths.clone();
            let mut skills_tok = 0usize;
            let mut per_agent_seen_skills: HashMap<&'static str, HashSet<PathBuf>> = HashMap::new();
            for sk in &ov.skills {
                let canon = fs::canonicalize(&sk.path).unwrap_or_else(|_| PathBuf::from(&sk.path));
                if instruction_canon_paths.contains(&canon) {
                    continue;
                }
                if let Some(aid) = mcp_source_to_agent(&sk.source) {
                    if per_agent_seen_skills
                        .entry(aid)
                        .or_default()
                        .insert(canon.clone())
                    {
                        *agent_skill_tokens.entry(aid).or_insert(0) += sk.estimated_tokens as usize;
                    }
                }
                if seen_canon_paths.insert(canon) {
                    skills_tok += sk.estimated_tokens as usize;
                }
            }

            (
                ov.effective_tokens as usize,
                ov.total_raw_tokens as usize,
                skills_tok,
                ov.tool_search_enabled,
                heavy,
            )
        } else {
            (0, 0, 0, false, Vec::new())
        };

    // Per-agent breakdown across all 6 primary coding agents
    let by_agent: Vec<DietAgentBreakdown> = [
        ("claude", "Claude Code"),
        ("codex", "Codex CLI"),
        ("cursor", "Cursor"),
        ("gemini", "Gemini CLI"),
        ("opencode", "OpenCode"),
        ("antigravity", "Antigravity"),
    ]
    .into_iter()
    .map(|(aid, name)| {
        let inst_tok: usize = instruction_files
            .iter()
            .zip(instruction_owners.iter())
            .filter(|(_, owners)| owners.contains(&aid))
            .map(|(f, _)| f.tokens_est)
            .sum();
        let has_over = instruction_files
            .iter()
            .zip(instruction_owners.iter())
            .any(|(f, owners)| f.over_budget && owners.contains(&aid));
        let raw_mcp_tok = *agent_mcp_tokens.get(aid).unwrap_or(&0);
        let eff_mcp_tok = if aid == "claude" && tool_search_enabled {
            (raw_mcp_tok as f64 * 0.30).round() as usize
        } else {
            raw_mcp_tok
        };
        let sk_tok = *agent_skill_tokens.get(aid).unwrap_or(&0);
        let tot = inst_tok + eff_mcp_tok + sk_tok;
        let pct = (((tot as f64 / CONTEXT_WINDOW_TOKENS as f64) * 1000.0).round() / 10.0).min(100.0);
        DietAgentBreakdown {
            agent_id: aid.into(),
            agent_name: name.into(),
            instruction_tokens: inst_tok,
            mcp_schema_tokens: eff_mcp_tok,
            skills_tokens: sk_tok,
            total_tokens: tot,
            budget_pct: pct,
            grade: grade_for_tokens(tot, has_over),
        }
    })
    .collect();

    let instruction_tokens: usize = instruction_files.iter().map(|f| f.tokens_est).sum();
    let cold_start_tokens_total = instruction_tokens + mcp_schema_tokens + skills_tokens;
    let context_budget_pct =
        ((cold_start_tokens_total as f64 / CONTEXT_WINDOW_TOKENS as f64) * 1000.0).round() / 10.0;
    let context_budget_pct = context_budget_pct.min(100.0);

    let has_over_budget = instruction_files.iter().any(|f| f.over_budget);
    let grade = grade_for_tokens(cold_start_tokens_total, has_over_budget);

    // 4. Actionable recommendations
    let recommendations = build_diet_recommendations(
        mcp_schema_tokens,
        &instruction_files,
        &large_files,
        &suggested_claudeignore_patterns,
    );

    Ok((
        ContextDietReport {
            generated_at: Utc::now(),
            project_path: root.display().to_string(),
            cold_start_tokens_total,
            instruction_tokens,
            mcp_schema_tokens,
            mcp_raw_tokens,
            skills_tokens,
            context_window_tokens: CONTEXT_WINDOW_TOKENS,
            context_budget_pct,
            grade,
            tool_search_enabled,
            instruction_files,
            heavy_mcp_servers,
            large_unignored_files: large_files,
            suggested_claudeignore_patterns,
            recommendations,
            by_agent,
        },
        instruction_owners,
    ))
}

/// Safely append sanitized ignore patterns into `<project_path>/.claudeignore` using
/// `O_NOFOLLOW` bounded read and atomic temp-file rename.
pub fn apply_claudeignore_diet(
    project_path: &str,
    patterns: &[String],
    dry_run: bool,
) -> Result<ClaudeIgnoreApplyResult> {
    use std::io::{Read, Write};
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{}",
            root.display()
        )));
    }
    let ignore_path = root.join(".claudeignore");
    let mut existing_raw = String::new();
    #[cfg(unix)]
    let mut existing_mode: Option<u32> = None;

    match fs::symlink_metadata(&ignore_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(
                    "拒绝写入符号链接形态的 .claudeignore".into(),
                ));
            }
            if !meta.is_file() {
                return Err(CageError::SafetyBlocked(
                    "拒绝写入非普通文件形态的 .claudeignore".into(),
                ));
            }
            let mut opts = fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let f = opts.open(&ignore_path)?;
            let fmeta = f.metadata()?;
            if !fmeta.is_file() {
                return Err(CageError::SafetyBlocked(
                    "拒绝写入非普通文件形态的 .claudeignore".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                existing_mode = Some(fmeta.permissions().mode() & 0o777);
            }
            let mut bytes = Vec::new();
            f.take(MAX_IGNORE_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_IGNORE_BYTES {
                return Err(CageError::SafetyBlocked(
                    ".claudeignore 体积超过 256 KB 安全上限，已中止写入".into(),
                ));
            }
            existing_raw = String::from_utf8(bytes).map_err(|_| {
                CageError::Command(
                    ".claudeignore 包含非 UTF-8 字节，已中止写入以防覆盖原有规则".into(),
                )
            })?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CageError::Io(e)),
    }

    let existing_set: HashSet<String> = existing_raw
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&existing_raw)
        .lines()
        .map(|l| {
            l.trim()
                .trim_start_matches("./")
                .trim_end_matches('/')
                .to_string()
        })
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    let mut added_patterns = Vec::new();
    let mut skipped_patterns = Vec::new();
    let mut seen_new = HashSet::new();

    for raw in patterns {
        let trimmed = raw.trim().trim_start_matches("./");
        let stripped_wildcards = trimmed.trim_matches(|c| matches!(c, '*' | '/' | '.'));
        if trimmed.is_empty()
            || stripped_wildcards.is_empty()
            || trimmed.contains('\n')
            || trimmed.contains('\r')
            || trimmed.contains('\0')
            || trimmed.starts_with('/')
            || trimmed.contains("..")
        {
            skipped_patterns.push(raw.clone());
            continue;
        }
        let pat = if trimmed.starts_with('#') || trimmed.starts_with('!') {
            format!("\\{trimmed}")
        } else {
            trimmed.to_string()
        };
        let norm_key = pat.trim_start_matches("./").trim_end_matches('/').to_string();
        if existing_set.contains(&norm_key) || !seen_new.insert(norm_key) {
            skipped_patterns.push(pat);
            continue;
        }
        added_patterns.push(pat);
    }

    if !dry_run && !added_patterns.is_empty() {
        let mut next = existing_raw;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        if !next.contains("# Added by cage diet") {
            if !next.is_empty() {
                next.push('\n');
            }
            next.push_str("# Added by cage diet\n");
        }
        for pat in &added_patterns {
            next.push_str(pat);
            next.push('\n');
        }

        // Atomic sibling temp write + rename (refusing symlink target)
        let tmp_name = format!(
            ".claudeignore.cage.{}.{}.tmp",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = root.join(tmp_name);
        let mut w_opts = fs::OpenOptions::new();
        w_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            w_opts.mode(existing_mode.unwrap_or(0o644)).custom_flags(libc::O_NOFOLLOW);
        }
        let mut tmp_file = w_opts.open(&tmp_path)?;
        if let Err(e) = tmp_file.write_all(next.as_bytes()).and_then(|_| tmp_file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CageError::Io(e));
        }
        drop(tmp_file);
        if let Ok(meta) = fs::symlink_metadata(&ignore_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                let _ = fs::remove_file(&tmp_path);
                return Err(CageError::SafetyBlocked(
                    "拒绝覆盖符号链接形态的 .claudeignore".into(),
                ));
            }
        }
        if let Err(e) = fs::rename(&tmp_path, &ignore_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CageError::Io(e));
        }
    }

    Ok(ClaudeIgnoreApplyResult {
        file_path: ignore_path.display().to_string(),
        dry_run,
        added_patterns,
        skipped_patterns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_overlong_duplicates_and_writes_claudeignore() {
        let base = std::env::temp_dir().join(format!(
            "cage-diet-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(base.join("dist")).unwrap();

        let big_md = (0..240)
            .map(|i| format!("- Rule line {i}: always keep modules clean and tested"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(base.join("CLAUDE.md"), &big_md).unwrap();
        fs::write(base.join("AGENTS.md"), &big_md).unwrap();
        // Large unignored file > 512 KB
        fs::write(base.join("dist/bundle.min.js"), vec![b'a'; 600 * 1024]).unwrap();

        let rep = analyze_context_diet_with_mcp(&base, None, false).unwrap();
        assert_eq!(rep.instruction_files.len(), 2);
        assert!(rep.instruction_files.iter().all(|f| f.over_budget));
        assert!(rep.instruction_files.iter().any(|f| f.duplicate_of.is_some()));
        assert!(rep
            .suggested_claudeignore_patterns
            .iter()
            .any(|p| p == "dist/"));
        assert!(rep.instruction_tokens > 2_000);

        let dry = apply_claudeignore_diet(
            &base.display().to_string(),
            &rep.suggested_claudeignore_patterns,
            true,
        )
        .unwrap();
        assert!(dry.added_patterns.contains(&"dist/".to_string()));
        assert!(!base.join(".claudeignore").exists());

        let applied = apply_claudeignore_diet(
            &base.display().to_string(),
            &rep.suggested_claudeignore_patterns,
            false,
        )
        .unwrap();
        assert!(applied.added_patterns.contains(&"dist/".to_string()));
        assert!(base.join(".claudeignore").is_file());

        // Re-running skips already-present pattern and marks file ignored
        let rep2 = analyze_context_diet_with_mcp(&base, None, false).unwrap();
        assert!(rep2.suggested_claudeignore_patterns.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn wave7_diet_includes_opencode_antigravity_and_prioritizes_unignored_large_files_without_pipe_deadlock() {
        let base = std::env::temp_dir().join(format!(
            "cage-diet-w7-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".agent/rules")).unwrap();
        fs::create_dir_all(base.join("ignored_dir")).unwrap();
        fs::create_dir_all(base.join("unignored_dir")).unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(&base)
            .args(["init"])
            .output()
            .unwrap()
            .status
            .success());
        fs::write(base.join(".gitignore"), "ignored_dir/\n").unwrap();
        fs::write(base.join("AGENTS.md"), "# Agent rules\n").unwrap();
        fs::write(base.join(".agent/rules/style.md"), "# Antigravity rule\n").unwrap();

        // 15 larger gitignored files (2 MB each) vs 1 smaller unignored file (600 KB):
        // unignored file MUST NOT be evicted by ignored files before truncate(12)!
        let big_ign = vec![b'x'; 2 * 1024 * 1024];
        for i in 0..15 {
            fs::write(base.join(format!("ignored_dir/blob_{i}.bin")), &big_ign).unwrap();
        }
        fs::write(base.join("unignored_dir/data.jsonl"), vec![b'a'; 600 * 1024]).unwrap();

        // Stress git_ignored_set with 1,500+ paths (> 64 KiB pipe buffer) to verify zero deadlock
        let many_paths: Vec<String> = (0..1_500)
            .map(|i| format!("ignored_dir/very_long_synthetic_path_segment_for_pipe_buffer_{i}.bin"))
            .collect();
        let ignored = git_ignored_set(&base, &many_paths);
        assert_eq!(ignored.len(), 1_500);

        let rep = analyze_context_diet_with_mcp(&base, None, false).unwrap();
        assert!(
            rep.by_agent.iter().any(|a| a.agent_id == "opencode"),
            "expected opencode in by_agent"
        );
        assert!(
            rep.by_agent.iter().any(|a| a.agent_id == "antigravity"),
            "expected antigravity in by_agent"
        );
        assert!(
            rep.large_unignored_files
                .iter()
                .any(|f| f.relative_path == "unignored_dir/data.jsonl" && !f.already_ignored),
            "unignored large file must survive truncate(12) ahead of gitignored blobs"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adversarial_hardening_preserves_non_utf8_claudeignore_and_escapes_hash_bang_patterns() {
        let base = std::env::temp_dir().join(format!(
            "cage-diet-adv-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // 1. Non-UTF8 `.claudeignore` must return Err and keep original bytes intact
        let orig_bytes = b"secrets/\n# latin1 \xff\nvendor/\n";
        fs::write(base.join(".claudeignore"), orig_bytes).unwrap();
        let err = apply_claudeignore_diet(&base.display().to_string(), &["huge.dat".into()], false);
        assert!(err.is_err(), "non-UTF8 .claudeignore must not be silently truncated");
        assert_eq!(fs::read(base.join(".claudeignore")).unwrap(), orig_bytes);

        // 2. `#` and `!` filenames are escaped and repeated writes are idempotent
        fs::remove_file(base.join(".claudeignore")).unwrap();
        let r1 = apply_claudeignore_diet(
            &base.display().to_string(),
            &["#dump.bin".into(), "!important.bin".into(), "dist/".into()],
            false,
        )
        .unwrap();
        assert_eq!(r1.added_patterns, vec!["\\#dump.bin", "\\!important.bin", "dist/"]);
        let r2 = apply_claudeignore_diet(
            &base.display().to_string(),
            &["#dump.bin".into(), "!important.bin".into(), "dist".into()],
            false,
        )
        .unwrap();
        assert!(r2.added_patterns.is_empty(), "second apply must be idempotent");

        // 3. Unknown `--agent` returns error instead of silently returning unfiltered report
        assert!(analyze_context_diet_for_agent(
            &base.display().to_string(),
            Some("unknown_agent_xyz")
        )
        .is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase9_hardening_escaped_ignore_roundtrip_globs_symlink_owners_and_global_confinement() {
        let root = std::env::temp_dir().join(format!(
            "cage-diet-p9-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&root);
        let repo = root.join("repo");
        let fake_home = root.join("home");
        let outside = root.join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // 1. Escaped `\#dump.bin` round-trips cleanly to `already_ignored == true`
        fs::write(repo.join("#dump.bin"), vec![b'a'; 600 * 1024]).unwrap();
        let rep1 = analyze_context_diet_with_mcp(&repo, None, false).unwrap();
        assert!(rep1.suggested_claudeignore_patterns.contains(&"\\#dump.bin".to_string()));
        let applied = apply_claudeignore_diet(
            &repo.display().to_string(),
            &rep1.suggested_claudeignore_patterns,
            false,
        )
        .unwrap();
        assert_eq!(applied.added_patterns, vec!["\\#dump.bin"]);
        let rep2 = analyze_context_diet_with_mcp(&repo, None, false).unwrap();
        assert!(
            rep2.large_unignored_files
                .iter()
                .all(|f| f.relative_path != "#dump.bin" || f.already_ignored),
            "escaped \\#dump.bin must match #dump.bin after apply: {:?}",
            rep2.large_unignored_files
        );

        // 2. Glob & negation matching + catch-all `*` rejection
        let pats = vec![
            "**/dist/".into(),
            "**/*.log".into(),
            "data/*.bin".into(),
            "!data/keep.bin".into(),
        ];
        assert!(is_rel_ignored_by_patterns(&pats, "packages/web/dist/bundle.js"));
        assert!(is_rel_ignored_by_patterns(&pats, "a/b/debug.log"));
        assert!(is_rel_ignored_by_patterns(&pats, "data/blob.bin"));
        assert!(!is_rel_ignored_by_patterns(&pats, "data/keep.bin"));

        let wild = apply_claudeignore_diet(
            &repo.display().to_string(),
            &["*".into(), "**".into(), "**/*".into()],
            false,
        )
        .unwrap();
        assert!(wild.added_patterns.is_empty(), "catch-all wildcards must be rejected");

        // 3. Symlinked CLAUDE.md -> AGENTS.md keeps BOTH claude and codex instruction tokens non-zero
        // AND global symlink escaping $HOME is blocked
        #[cfg(unix)]
        {
            fs::write(repo.join("AGENTS.md"), "# Shared engineering rules\n".repeat(40)).unwrap();
            std::os::unix::fs::symlink(repo.join("AGENTS.md"), repo.join("CLAUDE.md")).unwrap();
            fs::write(outside.join("secret.md"), "# OUTSIDE_SECRET_DOC\n".repeat(30)).unwrap();
            std::os::unix::fs::symlink(
                outside.join("secret.md"),
                fake_home.join(".claude/CLAUDE.md"),
            )
            .unwrap();

            let rep3 = analyze_context_diet_with_mcp(&repo, Some(&fake_home), false).unwrap();
            assert_eq!(rep3.instruction_files.len(), 1, "global escaping symlink must be excluded and repo symlink deduplicated");
            let claude_tok = rep3
                .by_agent
                .iter()
                .find(|a| a.agent_id == "claude")
                .unwrap()
                .instruction_tokens;
            let codex_tok = rep3
                .by_agent
                .iter()
                .find(|a| a.agent_id == "codex")
                .unwrap()
                .instruction_tokens;
            assert!(claude_tok > 0, "claude must inherit tokens from CLAUDE.md -> AGENTS.md symlink");
            assert!(codex_tok > 0, "codex must retain tokens from AGENTS.md");
            assert_eq!(claude_tok, codex_tok);
        }

        let _ = fs::remove_dir_all(&root);
    }
}
