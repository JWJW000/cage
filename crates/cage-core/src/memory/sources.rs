use super::graph::truncate_chars;
use super::{stable_hash, MemoryTimelineEvent, RawSourceDoc};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::BufReader;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

const MAX_MEMORY_DOC_READ_BYTES: usize = 2 * 1024 * 1024;
const MAX_SESSION_SUMMARY_LINE_BYTES: usize = 256 * 1024;

pub(super) fn is_allowed_memory_doc_target(path: &Path) -> bool {
    if is_sensitive_memory_path(path) {
        return false;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(fname.as_str(), ".cursorrules" | ".windsurfrules" | ".clinerules") {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|s| s.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("md" | "mdc" | "markdown" | "txt")
    )
}

pub(super) fn is_sensitive_memory_path(path: &Path) -> bool {
    for comp in path.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        let lc = seg.to_string_lossy().to_ascii_lowercase();
        if matches!(
            lc.as_str(),
            ".git"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".env"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | "credentials"
                | "credentials.toml"
                | "auth.json"
                | "oauth_creds.json"
                | "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
        ) || lc.starts_with(".env.")
            || lc.ends_with(".pem")
            || lc.ends_with(".key")
            || lc.ends_with(".p12")
            || lc.ends_with(".pfx")
        {
            return true;
        }
    }
    false
}

pub(super) fn collect_repo_memory_docs(root: &Path) -> Vec<RawSourceDoc> {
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
        if !canon_p.starts_with(&canon_root)
            || !canon_p.is_file()
            || !is_allowed_memory_doc_target(&canon_p)
        {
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
                && is_allowed_memory_doc_target(&canon_p)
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
                    if !canon_p.starts_with(&canon_root)
                        || !canon_p.is_file()
                        || !is_allowed_memory_doc_target(&canon_p)
                    {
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

pub(crate) fn claude_project_dir_candidates(raw_root: &Path, canon_root: &Path) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    for p in [raw_root, canon_root] {
        let s = p.display().to_string();
        let trimmed = s.trim_end_matches('/');
        for cand in [
            trimmed.replace(['/', ' ', '_'], "-"),
            trimmed.replace(['/', '.', '_', ' '], "-"),
        ] {
            if !cand.is_empty() && !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

pub(super) fn collect_claude_project_memory(
    home: &Path,
    root: &Path,
    docs: &mut Vec<RawSourceDoc>,
    timeline: &mut Vec<MemoryTimelineEvent>,
    include_sessions: bool,
) {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let encoded_candidates = claude_project_dir_candidates(root, &canon_root);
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
    let canon_root_str = canon_root.display().to_string();
    let root_str = root.display().to_string();

    let mut exact_dirs = Vec::new();
    let mut suffix_dirs = Vec::new();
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
        if encoded_candidates.iter().any(|cand| cand == &dname) {
            exact_dirs.push(pdir);
        } else if proj_name_lower.len() >= 3
            && dname
                .to_ascii_lowercase()
                .ends_with(&format!("-{proj_name_lower}"))
        {
            suffix_dirs.push(pdir);
        }
    }
    let matched_dirs = if !exact_dirs.is_empty() {
        exact_dirs
    } else {
        suffix_dirs
            .into_iter()
            .filter(|pdir| claude_project_dir_matches_cwd(pdir, &root_str, &canon_root_str))
            .collect()
    };

    for pdir in matched_dirs {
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
                        full_sha256: None,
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

fn claude_project_dir_matches_cwd(pdir: &Path, root_str: &str, canon_root_str: &str) -> bool {
    let Ok(rd) = fs::read_dir(pdir) else {
        return false;
    };
    let mut saw_any_cwd = false;
    for entry in rd.flatten().take(8) {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("jsonl") {
            continue;
        }
        let Some(f) = crate::system::open_regular_nofollow(&p) else {
            continue;
        };
        let mut reader = BufReader::new(f);
        let mut raw = Vec::new();
        for _ in 0..32 {
            match crate::transcripts::read_bounded_line(&mut reader, &mut raw, MAX_SESSION_SUMMARY_LINE_BYTES) {
                Ok(Some(true)) => {
                    if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                        if let Some(cwd) = v.get("cwd").and_then(|c| c.as_str()) {
                            saw_any_cwd = true;
                            let cwd_clean = cwd.trim_end_matches('/');
                            if cwd_clean == root_str.trim_end_matches('/')
                                || cwd_clean == canon_root_str.trim_end_matches('/')
                            {
                                return true;
                            }
                            if let Ok(cc) = fs::canonicalize(cwd_clean) {
                                if cc.display().to_string().trim_end_matches('/')
                                    == canon_root_str.trim_end_matches('/')
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
                Ok(Some(false)) => continue,
                _ => break,
            }
        }
    }
    !saw_any_cwd
}

pub(super) fn extract_claude_session_summary(path: &Path) -> Option<(String, String)> {
    let file = crate::system::open_regular_nofollow(path)?;
    let mut reader = BufReader::new(file);
    let mut raw = Vec::new();
    let mut user_goals = Vec::new();
    for _ in 0..120 {
        match crate::transcripts::read_bounded_line(&mut reader, &mut raw, MAX_SESSION_SUMMARY_LINE_BYTES) {
            Ok(Some(true)) => {}
            Ok(Some(false)) => continue,
            _ => break,
        }
        let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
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

pub(super) fn collect_codex_memories_and_threads(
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
            let mut cmd = Command::new("/usr/bin/sqlite3");
            cmd.args(["-readonly", "-cmd", ".timeout 1500", "-json"])
                .arg(&mem_db)
                .arg("SELECT thread_id, rollout_slug, SUBSTR(rollout_summary, 1, 8192) AS rollout_summary, SUBSTR(raw_memory, 1, 65536) AS raw_memory, generated_at FROM stage1_outputs ORDER BY generated_at DESC LIMIT 200;");
            if let Ok((stdout, false)) =
                crate::system::run_cmd_stdout_capped(&mut cmd, 2 * 1024 * 1024, "sqlite3")
            {
                if let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&stdout) {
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
                                format!("Codex 记忆 · {}", truncate_chars(tid, 8))
                            };
                            let content = if !raw_mem.trim().is_empty() { raw_mem } else { summary };
                            docs.push(RawSourceDoc {
                                id: format!("src-codexmem-{}", stable_hash(&format!("{tid}:{project_path}"))),
                                kind: "codex_memory".into(),
                                agent_label: "Codex 记忆库".into(),
                                title: title.clone(),
                                path: mem_db.display().to_string(),
                                content: content.to_string(),
                                full_sha256: None,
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

    // 2. Codex real project threads from ~/.codex/state_5.sqlite (90+ real project threads!)
    if let Some(state_db) =
        crate::system::resolve_confined_home_sqlite_db(home, Path::new(".codex/state_5.sqlite"))
    {
        let escaped_path = project_path.replace('\'', "''");
        let like_path = project_path
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
            .replace('\'', "''");
        let sql = format!(
            "SELECT id, title, updated_at FROM threads WHERE (cwd = '{escaped_path}' OR cwd LIKE '{like_path}/%' ESCAPE '\\') AND title != '' AND title NOT LIKE '[Orca:%' AND title != 'Guardian review' ORDER BY updated_at DESC LIMIT 8;"
        );
        let mut cmd = Command::new("/usr/bin/sqlite3");
        cmd.args(["-readonly", "-cmd", ".timeout 1500", "-json"])
            .arg(&state_db)
            .arg(&sql);
        if let Ok((stdout, false)) =
            crate::system::run_cmd_stdout_capped(&mut cmd, 2 * 1024 * 1024, "sqlite3")
        {
            if let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&stdout) {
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
                                full_sha256: None,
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

pub(super) fn collect_antigravity_memories(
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
    let norm_proj = project_path.trim_end_matches('/');
    let escaped = norm_proj
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
        .replace('\'', "''");
    let sql = format!(
        "SELECT conversation_id, title, preview, last_modified_time, workspace_uris FROM conversation_summaries WHERE title != '' AND workspace_uris LIKE '%{escaped}%' ESCAPE '\\' ORDER BY last_modified_time DESC LIMIT 24;"
    );
    let rows = crate::cost::run_sqlite_json(&db, &sql);
    let matches_workspace_uri = |raw_uris: &str| -> bool {
        let uris: Vec<String> = serde_json::from_str::<Vec<String>>(raw_uris)
            .unwrap_or_else(|_| vec![raw_uris.to_string()]);
        uris.into_iter().any(|u| {
            let cleaned = u
                .trim()
                .strip_prefix("file://")
                .unwrap_or(u.trim())
                .trim_end_matches('/');
            cleaned == norm_proj
                || cleaned
                    .strip_prefix(norm_proj)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };
    let rows: Vec<Value> = rows
        .into_iter()
        .filter(|r| {
            r.get("workspace_uris")
                .and_then(|v| v.as_str())
                .map(&matches_workspace_uri)
                .unwrap_or(false)
        })
        .take(8)
        .collect();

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
                    files: vec![format!("brain/{}", cid.chars().take(8).collect::<String>())],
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
            full_sha256: None,
            updated_at: latest_dt,
            is_readme_like: false,
            is_historical_archive: false,
        });
    }
}

pub(super) fn collect_git_memory_timeline(root: &Path, timeline: &mut Vec<MemoryTimelineEvent>) {
    let out = crate::system::safe_git_cmd(root)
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

pub(super) fn read_markdown_doc(
    path: &Path,
    kind: &str,
    agent_label: &str,
    title: &str,
    is_readme_like: bool,
    is_historical_archive: bool,
    allowed_root: &Path,
) -> Option<RawSourceDoc> {
    let canon_path = fs::canonicalize(path).ok()?;
    if !canon_path.starts_with(allowed_root) || !is_allowed_memory_doc_target(&canon_path) {
        return None;
    }
    let meta = fs::symlink_metadata(&canon_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let raw = crate::system::read_file_capped_nofollow(&canon_path, MAX_MEMORY_DOC_READ_BYTES)?;
    let full_sha256 = Some(crate::memory_fix::sha256_text(&raw));
    let content: String = if raw.len() > 260_000 {
        raw.chars().take(100_000).collect()
    } else {
        raw
    };
    let updated_at = meta.modified().ok().map(DateTime::<Utc>::from);
    let canon_display = canon_path.display().to_string();
    Some(RawSourceDoc {
        id: format!("src-{}", stable_hash(&canon_display)),
        kind: kind.into(),
        agent_label: agent_label.into(),
        title: title.into(),
        path: canon_display,
        content,
        full_sha256,
        size_bytes: meta.len(),
        updated_at,
        is_readme_like,
        is_historical_archive,
    })
}

pub(super) fn batch_check_gitignored(root: &Path, paths: &[String]) -> HashSet<String> {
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
    let mut child = match crate::system::safe_git_cmd(root)
        .args(["check-ignore", "--stdin", "--no-index"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return ignored,
    };
    let stdin_opt = child.stdin.take();
    let stdout_opt = child.stdout.take();
    let stdout_bytes = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            use std::io::Write;
            if let Some(mut stdin) = stdin_opt {
                for line in &query_lines {
                    if stdin.write_all(line.as_bytes()).is_err()
                        || stdin.write_all(b"\n").is_err()
                    {
                        break;
                    }
                }
            }
        });
        let mut buf = Vec::new();
        if let Some(mut stdout) = stdout_opt {
            use std::io::Read;
            let _ = stdout.read_to_end(&mut buf);
        }
        let _ = writer.join();
        buf
    });
    let _ = child.wait();
    for line in String::from_utf8_lossy(&stdout_bytes).lines() {
        let trimmed = line.trim().replace('\\', "/");
        if !trimmed.is_empty() {
            ignored.insert(trimmed.clone());
            ignored.insert(trimmed.trim_end_matches('/').to_string());
            ignored.insert(format!("{}/", trimmed.trim_end_matches('/')));
        }
    }
    ignored
}

