use super::*;

fn read_head_and_tail(path: &Path, head_bytes: u64, tail_bytes: u64) -> Option<String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if len == 0 {
        return None;
    }
    let total_cap = head_bytes.saturating_add(tail_bytes);
    if len <= total_cap {
        let mut buf = Vec::with_capacity(len.min(total_cap) as usize);
        f.by_ref().take(total_cap).read_to_end(&mut buf).ok()?;
        return Some(String::from_utf8_lossy(&buf).into_owned());
    }
    let mut head_buf = Vec::with_capacity(head_bytes as usize);
    f.by_ref().take(head_bytes).read_to_end(&mut head_buf).ok()?;

    f.seek(SeekFrom::End(-(tail_bytes as i64))).ok()?;
    let mut tail_buf = Vec::with_capacity(tail_bytes as usize);
    f.by_ref().take(tail_bytes).read_to_end(&mut tail_buf).ok()?;

    let head_s = String::from_utf8_lossy(&head_buf);
    let tail_s = String::from_utf8_lossy(&tail_buf);
    let head_clean = head_s.rfind('\n').map(|i| &head_s[..i]).unwrap_or(&head_s);
    let tail_clean = tail_s
        .find('\n')
        .map(|i| &tail_s[i + 1..])
        .unwrap_or(&tail_s);
    Some(format!("{head_clean}\n{tail_clean}"))
}

fn read_head_only(path: &Path, head_bytes: u64) -> Option<(String, bool)> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if len == 0 {
        return None;
    }
    let mut buf = Vec::with_capacity(len.min(head_bytes) as usize);
    f.by_ref().take(head_bytes).read_to_end(&mut buf).ok()?;
    let is_complete = len <= head_bytes;
    let s = String::from_utf8_lossy(&buf);
    if is_complete {
        Some((s.into_owned(), true))
    } else {
        let clean = s.rfind('\n').map(|i| &s[..i]).unwrap_or(&s);
        Some((clean.to_string(), false))
    }
}

/// Strip injected XML blocks case-insensitively in linear time per tag, handling optional
/// attributes (`<system-reminder type="...">`, `<SYSTEM_MESSAGE priority="high">`) and nested tags.
pub(crate) fn strip_injected_xml_blocks(raw: &str) -> String {
    if !raw.contains('<') {
        return raw.to_string();
    }
    let mut out = raw.to_string();
    for tag in [
        "system-reminder",
        "user-prompt-submit-hook",
        "environment_context",
        "INSTRUCTIONS",
        "available_skills",
        "claudeMd",
        "telemetry_context",
        "SYSTEM_MESSAGE",
        "ADDITIONAL_METADATA",
    ] {
        let tag_lc = tag.to_ascii_lowercase();
        let open_prefix = format!("<{tag_lc}");
        let close_tag = format!("</{tag_lc}>");
        let lower = out.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut open_stack: Vec<usize> = Vec::new();
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut pos = 0usize;

        while pos < lower.len() {
            let Some(rel_lt) = lower[pos..].find('<') else {
                break;
            };
            let lt = pos + rel_lt;
            if lower[lt..].starts_with(&close_tag) {
                let close_end = lt + close_tag.len();
                if let Some(open_start) = open_stack.pop() {
                    ranges.push((open_start, close_end));
                }
                pos = close_end;
                continue;
            }
            if lower[lt..].starts_with(&open_prefix) {
                let after_name = lt + open_prefix.len();
                let valid_open = bytes
                    .get(after_name)
                    .is_some_and(|&b| b == b'>' || b.is_ascii_whitespace() || b == b'/');
                if valid_open {
                    if let Some(rel_gt) = lower[after_name..].find('>') {
                        let open_end = after_name + rel_gt + 1;
                        if bytes.get(open_end.saturating_sub(2)) == Some(&b'/') {
                            ranges.push((lt, open_end));
                        } else {
                            open_stack.push(lt);
                        }
                        pos = open_end;
                        continue;
                    }
                    break;
                }
            }
            pos = lt + 1;
        }

        if ranges.is_empty() {
            continue;
        }
        ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    if e > last.1 {
                        last.1 = e;
                    }
                    continue;
                }
            }
            merged.push((s, e));
        }

        let mut next = String::with_capacity(out.len());
        let mut cursor = 0usize;
        for (s, e) in merged {
            next.push_str(&out[cursor..s]);
            next.push(' ');
            cursor = e;
        }
        next.push_str(&out[cursor..]);
        out = next;
    }
    out
}

fn path_matches_project_canon(cwd: &str, raw_p: &str, canon_p: Option<&str>) -> bool {
    let raw_c = cwd.trim().trim_end_matches('/');
    if raw_c.is_empty() || raw_p.is_empty() {
        return false;
    }
    if raw_c == raw_p || (raw_c.len() > raw_p.len() && raw_c.starts_with(raw_p) && raw_c.as_bytes()[raw_p.len()] == b'/') {
        return true;
    }
    if let Some(np) = canon_p {
        if raw_c == np || (raw_c.len() > np.len() && raw_c.starts_with(np) && raw_c.as_bytes()[np.len()] == b'/') {
            return true;
        }
    }
    let canon_c = std::fs::canonicalize(raw_c)
        .ok()
        .map(|p| p.display().to_string().trim_end_matches('/').to_string());
    let nc = canon_c.as_deref().unwrap_or(raw_c);
    let np = canon_p.unwrap_or(raw_p);
    nc == np || (nc.len() > np.len() && nc.starts_with(np) && nc.as_bytes()[np.len()] == b'/')
}

pub(super) fn classify_candidate_line(line: &str, is_user: bool) -> Option<(&'static str, &'static str)> {
    let trimmed = line.trim().trim_start_matches(['-', '*', '>', ' ']).trim();
    let chars = trimmed.chars().count();
    if !(14..=240).contains(&chars) {
        return None;
    }
    // Filter out code/log/JSON/system-tag noise
    if trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with('<')
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("```")
        || trimmed.contains("error[E")
        || trimmed.contains("at /Users/")
        || trimmed.starts_with("diff --git")
        || trimmed.starts_with("@@")
    {
        return None;
    }
    let lc = trimmed.to_ascii_lowercase();
    if is_user
        && (trimmed.contains("不对")
            || trimmed.contains("错了")
            || trimmed.contains("不要用")
            || trimmed.contains("别用")
            || trimmed.contains("改用")
            || trimmed.contains("以后记住")
            || trimmed.contains("记住")
            || lc.contains("instead of ")
            || lc.contains("don't use ")
            || lc.contains("stop doing")
            || lc.contains("remember to ")
            || lc.contains("actually,")
            || lc.contains("actually "))
    {
        return Some(("constraint", "high"));
    }
    if trimmed.contains("禁止")
        || trimmed.contains("千万不要")
        || trimmed.contains("千万别")
        || trimmed.contains("严禁")
        || trimmed.contains("必须")
        || trimmed.contains("永远不要")
        || lc.contains("never ")
        || lc.contains("do not ")
        || lc.contains("must ")
        || lc.contains("invariant:")
    {
        // Only explicit user messages receive "high" confidence; assistant prose is demoted to "medium" (FM-3).
        return Some(("constraint", if is_user { "high" } else { "medium" }));
    }
    if trimmed.contains("踩坑")
        || trimmed.contains("避坑")
        || trimmed.contains("注意")
        || trimmed.contains("根因")
        || trimmed.contains("坑点")
        || lc.contains("gotcha")
        || lc.contains("workaround")
        || lc.contains("caveat")
        || lc.contains("pitfall")
    {
        return Some(("gotcha", if is_user { "high" } else { "medium" }));
    }
    if trimmed.contains("默认使用")
        || trimmed.contains("统一使用")
        || trimmed.contains("约定")
        || trimmed.contains("改为使用")
        || trimmed.contains("架构")
        || lc.contains("always use ")
        || lc.contains("architecture")
        || lc.contains("convention")
    {
        return Some(("decision", "medium"));
    }
    if (trimmed.contains('`') || lc.contains("cargo ") || lc.contains("pnpm ") || lc.contains("pytest "))
        && (trimmed.contains("测试")
            || trimmed.contains("构建")
            || trimmed.contains("发布")
            || lc.contains("build")
            || lc.contains("verify")
            || lc.contains("run "))
    {
        return Some(("command", "medium"));
    }
    None
}

#[derive(Debug, Clone)]
pub(super) struct RawSessionSnippet {
    pub(super) agent: String,
    pub(super) session_label: String,
    pub(super) timestamp: Option<String>,
    pub(super) text: String,
    pub(super) is_user: bool,
}

pub(super) fn collect_project_session_snippets(home: &Path, project_path: &str) -> (usize, Vec<RawSessionSnippet>) {
    let mut snippets = Vec::new();
    let mut sessions_scanned = 0usize;
    let raw_proj = project_path.trim().trim_end_matches('/');
    let canon_proj = std::fs::canonicalize(raw_proj)
        .ok()
        .map(|p| p.display().to_string().trim_end_matches('/').to_string());

    // 1. Claude Code sessions (`~/.claude/projects/<encoded>/*.jsonl`)
    let claude_projects = home.join(".claude/projects");
    if let Some(canon_claude_root) =
        crate::system::confined_non_symlink_under(home, &claude_projects, true)
    {
        let mut exact_candidates: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
        let mut fallback_candidates: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
        // Claude encodes `/`, `.`, `_`, and spaces into `-`
        let encoded_full = project_path.replace(['/', '.', '_', ' '], "-");
        let encoded_legacy = project_path.replace(['/', '.'], "-");
        let base_encoded = Path::new(project_path)
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.replace(['.', '_', ' '], "-"))
            .unwrap_or_else(|| "__none__".into());
        if let Ok(rd) = fs::read_dir(&canon_claude_root) {
            for proj_ent in rd.flatten() {
                let pdir = proj_ent.path();
                let Ok(dmeta) = fs::symlink_metadata(&pdir) else {
                    continue;
                };
                if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                    continue;
                }
                let dir_name = proj_ent.file_name().to_string_lossy().into_owned();
                let is_exact = dir_name == encoded_full || dir_name == encoded_legacy;
                let is_suffix = !is_exact
                    && (dir_name == base_encoded
                        || dir_name.ends_with(&format!("-{base_encoded}")));
                if !is_exact && !is_suffix {
                    continue;
                }
                let target_vec = if is_exact {
                    &mut exact_candidates
                } else {
                    &mut fallback_candidates
                };
                if let Ok(files) = fs::read_dir(&pdir) {
                    for f in files.flatten() {
                        let fp = f.path();
                        let Ok(fmeta) = fs::symlink_metadata(&fp) else {
                            continue;
                        };
                        if fmeta.file_type().is_symlink() || !fmeta.is_file() {
                            continue;
                        }
                        if fp.extension().and_then(|e| e.to_str()) == Some("jsonl") {
                            let Ok(canon_fp) = fs::canonicalize(&fp) else {
                                continue;
                            };
                            if !canon_fp.starts_with(&canon_claude_root) {
                                continue;
                            }
                            if let Ok(mt) = fmeta.modified() {
                                target_vec.push((canon_fp, mt));
                            }
                        }
                    }
                }
            }
        }
        exact_candidates.sort_by_key(|a| std::cmp::Reverse(a.1));
        fallback_candidates.sort_by_key(|a| std::cmp::Reverse(a.1));
        let candidates: Vec<_> = if !exact_candidates.is_empty() {
            exact_candidates
        } else {
            fallback_candidates
        };
        for (fp, _) in candidates.into_iter().take(10) {
            let Some(tail) = read_head_and_tail(&fp, 8_192, 180_000) else {
                continue;
            };
            let mut matched_repo = false;
            let mut local_snips = Vec::new();
            let sess_name = fp
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("claude")
                .chars()
                .take(12)
                .collect::<String>();

            for line in tail.lines() {
                let t = line.trim();
                if !t.starts_with('{') {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<Value>(t) else {
                    continue;
                };
                if !matched_repo {
                    if let Some(cwd) = v.get("cwd").and_then(|x| x.as_str()) {
                        if path_matches_project_canon(cwd, raw_proj, canon_proj.as_deref()) {
                            matched_repo = true;
                        }
                    }
                }
                let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
                if etype != "user" && etype != "assistant" {
                    continue;
                }
                let is_user = etype == "user";
                let ts = v
                    .get("timestamp")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string());
                if let Some(msg) = v.get("message") {
                    if let Some(s) = msg.get("content").and_then(|c| c.as_str()) {
                        let cleaned = strip_injected_xml_blocks(s);
                        if !cleaned.trim().is_empty() {
                            local_snips.push((ts.clone(), cleaned, is_user));
                        }
                    } else if let Some(arr) = msg.get("content").and_then(|c| c.as_array()) {
                        for blk in arr {
                            if blk.get("type").and_then(|x| x.as_str()) == Some("text") {
                                if let Some(txt) = blk.get("text").and_then(|x| x.as_str()) {
                                    let cleaned = strip_injected_xml_blocks(txt);
                                    if !cleaned.trim().is_empty() {
                                        local_snips.push((ts.clone(), cleaned, is_user));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if matched_repo {
                sessions_scanned += 1;
                for (ts, txt, is_user) in local_snips {
                    snippets.push(RawSessionSnippet {
                        agent: "Claude Code".into(),
                        session_label: sess_name.clone(),
                        timestamp: ts,
                        text: txt,
                        is_user,
                    });
                }
            }
        }
    }

    // 2. Codex CLI sessions (`~/.codex/sessions/YYYY/MM/DD/*.jsonl`)
    let codex_root = home.join(".codex/sessions");
    if let Some(canon_codex_root) =
        crate::system::confined_non_symlink_under(home, &codex_root, true)
    {
        let mut codex_files: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
        let mut stack = vec![(canon_codex_root.clone(), 0usize)];
        while let Some((curr, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&curr) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() && depth < 4 {
                    stack.push((p, depth + 1));
                } else if meta.is_file()
                    && p.extension().and_then(|e| e.to_str()) == Some("jsonl")
                {
                    let Ok(canon_p) = fs::canonicalize(&p) else {
                        continue;
                    };
                    if !canon_p.starts_with(&canon_codex_root) {
                        continue;
                    }
                    if let Ok(mt) = meta.modified() {
                        codex_files.push((canon_p, mt));
                    }
                }
            }
        }
        codex_files.sort_by_key(|a| std::cmp::Reverse(a.1));
        let mut codex_matched_count = 0usize;
        // Scan up to 120 recent sessions globally and stop once 24 sessions match this repo (FM-1).
        for (fp, _) in codex_files.into_iter().take(120) {
            if codex_matched_count >= 24 {
                break;
            }
            let Some((head_chunk, is_complete)) = read_head_only(&fp, 8_192) else {
                continue;
            };
            let mut head_saw_cwd = false;
            let mut matched_repo = false;
            for line in head_chunk.lines() {
                let t = line.trim();
                if !t.starts_with('{') || !t.contains("\"cwd\"") {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(t) {
                    if let Some(cwd) = v
                        .get("payload")
                        .and_then(|p| p.get("cwd"))
                        .and_then(|x| x.as_str())
                    {
                        head_saw_cwd = true;
                        if path_matches_project_canon(cwd, raw_proj, canon_proj.as_deref()) {
                            matched_repo = true;
                            break;
                        }
                    }
                }
            }
            if head_saw_cwd && !matched_repo {
                continue;
            }
            let tail = if is_complete {
                head_chunk
            } else {
                let Some(full) = read_head_and_tail(&fp, 8_192, 180_000) else {
                    continue;
                };
                full
            };
            let mut raw_snips: Vec<(Option<String>, String, bool)> = Vec::new();
            let sess_name = fp
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("codex")
                .chars()
                .take(16)
                .collect::<String>();
            for line in tail.lines() {
                let t = line.trim();
                if !t.starts_with('{') {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<Value>(t) else {
                    continue;
                };
                let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
                let ts = v
                    .get("timestamp")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string());
                if let Some(payload) = v.get("payload") {
                    if !matched_repo {
                        if let Some(cwd) = payload.get("cwd").and_then(|x| x.as_str()) {
                            if path_matches_project_canon(cwd, raw_proj, canon_proj.as_deref()) {
                                matched_repo = true;
                            }
                        }
                    }
                    if etype == "response_item"
                        && payload.get("type").and_then(|x| x.as_str()) == Some("message")
                    {
                        let is_user = payload.get("role").and_then(|x| x.as_str()) == Some("user");
                        if let Some(arr) = payload.get("content").and_then(|c| c.as_array()) {
                            for blk in arr {
                                if let Some(txt) = blk.get("text").and_then(|x| x.as_str()) {
                                    if !txt.trim().is_empty() {
                                        raw_snips.push((ts.clone(), txt.to_string(), is_user));
                                    }
                                }
                            }
                        }
                    } else if etype == "event_msg"
                        && matches!(
                            payload.get("type").and_then(|x| x.as_str()),
                            Some("user_message" | "agent_message")
                        )
                    {
                        let is_user =
                            payload.get("type").and_then(|x| x.as_str()) == Some("user_message");
                        if let Some(txt) = payload.get("message").and_then(|x| x.as_str()) {
                            if !txt.trim().is_empty() {
                                raw_snips.push((ts.clone(), txt.to_string(), is_user));
                            }
                        }
                    }
                }
            }
            if matched_repo {
                codex_matched_count += 1;
                sessions_scanned += 1;
                for (ts, raw_txt, is_user) in raw_snips {
                    let cleaned = strip_injected_xml_blocks(&raw_txt);
                    if !cleaned.trim().is_empty() {
                        snippets.push(RawSessionSnippet {
                            agent: "Codex CLI".into(),
                            session_label: sess_name.clone(),
                            timestamp: ts,
                            text: cleaned,
                            is_user,
                        });
                    }
                }
            }
        }
    }

    // 3. OpenCode sessions (`~/.local/share/opencode/opencode.db`)
    if let Some(oc_db) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) {
        let escaped_proj = project_path.replace('\'', "''");
        let like_proj = escaped_proj
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let queries = [
            format!(
                "SELECT s.id AS sid, json_extract(m.data, '$.role') AS role, SUBSTR(COALESCE(json_extract(m.data, '$.text'), json_extract(m.data, '$.content'), ''), 1, 8000) AS body FROM session_v2 s JOIN message m ON m.session_id = s.id WHERE s.directory = '{escaped_proj}' OR s.directory LIKE '{like_proj}/%' ESCAPE '\\' ORDER BY m.time_created DESC LIMIT 60;"
            ),
            format!(
                "SELECT s.id AS sid, json_extract(m.data, '$.role') AS role, SUBSTR(COALESCE(json_extract(m.data, '$.text'), json_extract(m.data, '$.content'), ''), 1, 8000) AS body FROM session s JOIN message m ON m.session_id = s.id WHERE s.directory = '{escaped_proj}' OR s.directory LIKE '{like_proj}/%' ESCAPE '\\' ORDER BY m.time_created DESC LIMIT 60;"
            ),
        ];
        for sql in &queries {
            let mut cmd = std::process::Command::new("/usr/bin/sqlite3");
            cmd.arg("-readonly")
                .arg("-json")
                .arg("-cmd")
                .arg(".timeout 1500")
                .arg(&oc_db)
                .arg(sql);
            if let Ok((stdout, truncated)) =
                crate::system::run_cmd_stdout_capped(&mut cmd, 2 * 1024 * 1024, "opencode sqlite3: ")
            {
                if stdout.iter().all(|b| b.is_ascii_whitespace()) {
                    break;
                }
                if truncated {
                    break;
                }
                if let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&stdout) {
                    let mut oc_sids: HashSet<String> = HashSet::new();
                    for row in rows {
                        let sid = row.get("sid").and_then(|v| v.as_str()).unwrap_or("opencode");
                        let is_user = row.get("role").and_then(|v| v.as_str()) == Some("user");
                        let text = row.get("body").and_then(|v| v.as_str()).unwrap_or("");
                        let cleaned = strip_injected_xml_blocks(text);
                        if !cleaned.trim().is_empty() {
                            oc_sids.insert(sid.to_string());
                            snippets.push(RawSessionSnippet {
                                agent: "OpenCode".into(),
                                session_label: sid.chars().take(12).collect(),
                                timestamp: None,
                                text: cleaned,
                                is_user,
                            });
                        }
                    }
                    sessions_scanned += oc_sids.len();
                    break;
                }
            }
        }
    }

    // Prioritize developer user messages (newest first across all agents) before assistant turns (FM-1).
    snippets.sort_by(|a, b| {
        b.is_user
            .cmp(&a.is_user)
            .then_with(|| b.timestamp.cmp(&a.timestamp))
    });
    (sessions_scanned, snippets)
}

