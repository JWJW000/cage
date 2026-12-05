use super::graph::truncate_chars;
use super::{stable_hash, MemoryTimelineEvent, RawSourceDoc};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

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

pub(super) fn collect_claude_project_memory(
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

pub(super) fn extract_claude_session_summary(path: &Path) -> Option<(String, String)> {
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

pub(super) fn collect_git_memory_timeline(root: &Path, timeline: &mut Vec<MemoryTimelineEvent>) {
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

