use super::ignore::{
    git_ignored_set, is_rel_ignored_by_patterns, open_and_read_confined_file,
    read_existing_ignore_patterns, suggest_ignore_pattern_for_rel,
};
use super::{
    estimate_text_tokens, ContextDietReport, DietAgentBreakdown, DietInstructionFile,
    DietLargeFile, DietMcpItem, DietRecommendation, CONTEXT_WINDOW_TOKENS,
    LARGE_FILE_THRESHOLD_BYTES, MAX_INSTRUCTION_READ_BYTES, MAX_WALK_ENTRIES,
};
use crate::mcp;
use crate::{CageError, Result};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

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

fn skill_source_to_agents(source: &str) -> &'static [&'static str] {
    let s = source.to_ascii_lowercase();
    if s.contains(".agents") || s.contains("shared-agents") || s.contains("agents/skills") {
        return &["claude", "codex", "cursor", "gemini", "opencode", "antigravity"];
    }
    match mcp_source_to_agent(source) {
        Some("claude") => &["claude"],
        Some("codex") => &["codex"],
        Some("cursor") => &["cursor"],
        Some("antigravity") => &["antigravity"],
        Some("opencode") => &["opencode"],
        Some("gemini") => &["gemini"],
        _ => &[],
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
    let (mut rep, inst_owners) =
        analyze_context_diet_with_mcp_and_owners(&root, home.as_deref(), true)?;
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
    rep.heavy_mcp_servers.truncate(8);
    Ok(rep)
}

#[cfg(test)]
pub(super) fn analyze_context_diet_with_mcp(
    root: &Path,
    home: Option<&Path>,
    include_global_mcp: bool,
) -> Result<ContextDietReport> {
    analyze_context_diet_with_mcp_and_owners(root, home, include_global_mcp).map(|(mut r, _)| {
        r.heavy_mcp_servers.truncate(8);
        r
    })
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

    let existing_ignores = read_existing_ignore_patterns(root);
    let mut large_files: Vec<DietLargeFile> = Vec::new();
    let mut walked = 0usize;
    let mut vendor_dir_walked: HashMap<String, usize> = HashMap::new();
    const MAX_VENDOR_DIR_ENTRIES: usize = 256;

    let mut walker = WalkDir::new(root)
        .max_depth(4)
        .follow_links(false)
        .into_iter();

    while let Some(next) = walker.next() {
        let Ok(entry) = next else {
            continue;
        };
        if entry.depth() > 0 && entry.file_type().is_dir() {
            if let Some(name) = entry.file_name().to_str() {
                if should_skip_walk_dir(name) {
                    walker.skip_current_dir();
                    continue;
                }
            }
        }
        let Ok(rel_path) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if !rel.is_empty() && is_generated_or_vendor_prefix(&rel) {
            let top = rel.split('/').next().unwrap_or("").to_string();
            let vc = vendor_dir_walked.entry(top).or_insert(0);
            *vc += 1;
            if *vc > MAX_VENDOR_DIR_ENTRIES {
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }
        } else {
            walked += 1;
            if walked > MAX_WALK_ENTRIES {
                break;
            }
        }
        if !entry.file_type().is_file() && !entry.file_type().is_symlink() {
            continue;
        }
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

    let mut paired_inst: Vec<(DietInstructionFile, Vec<&'static str>)> = instruction_files
        .into_iter()
        .zip(instruction_owners)
        .collect();
    paired_inst.sort_by_key(|(f, _)| std::cmp::Reverse(f.tokens_est));
    let (instruction_files, instruction_owners): (Vec<_>, Vec<_>) = paired_inst.into_iter().unzip();

    large_files.sort_by_key(|f| (f.already_ignored, std::cmp::Reverse(f.bytes)));
    large_files.truncate(12);

    let existing_ignore_keys: HashSet<String> = existing_ignores
        .iter()
        .filter(|p| !p.starts_with('!'))
        .map(|p| {
            p.trim()
                .trim_start_matches("./")
                .trim_end_matches('/')
                .to_string()
        })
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

    let mut agent_mcp_tokens: HashMap<&'static str, usize> = HashMap::new();
    let mut agent_skill_tokens: HashMap<&'static str, usize> = HashMap::new();
    let (mcp_schema_tokens, mcp_raw_tokens, skills_tokens, tool_search_enabled, heavy_mcp_servers) =
        if include_global_mcp {
            let ov = mcp::get_mcp_overview_in(home, Some(root), Some(400), None);
            let mut seen_heavy: HashSet<(String, String)> = HashSet::new();
            let mut seen_agent_mcp: HashSet<(&'static str, String)> = HashSet::new();
            let mut heavy: Vec<DietMcpItem> = Vec::new();
            for s in &ov.servers {
                if !s.enabled {
                    continue;
                }
                if let Some(aid) = mcp_source_to_agent(&s.source_id) {
                    if seen_agent_mcp.insert((aid, s.name.to_ascii_lowercase())) {
                        *agent_mcp_tokens.entry(aid).or_insert(0) += s.estimated_tokens as usize;
                    }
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

            let mut skills_tok = 0usize;
            let mut seen_skill_paths: HashSet<PathBuf> = HashSet::new();
            let mut per_agent_seen_skills: HashMap<&'static str, HashSet<PathBuf>> = HashMap::new();
            for sk in &ov.skills {
                let canon = fs::canonicalize(&sk.path).unwrap_or_else(|_| PathBuf::from(&sk.path));
                if canon_to_inst_idx.contains_key(&canon) {
                    continue;
                }
                for &aid in skill_source_to_agents(&sk.source) {
                    if per_agent_seen_skills
                        .entry(aid)
                        .or_default()
                        .insert(canon.clone())
                    {
                        *agent_skill_tokens.entry(aid).or_insert(0) += sk.estimated_tokens as usize;
                    }
                }
                if seen_skill_paths.insert(canon) {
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
        let pct =
            (((tot as f64 / CONTEXT_WINDOW_TOKENS as f64) * 1000.0).round() / 10.0).min(100.0);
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
