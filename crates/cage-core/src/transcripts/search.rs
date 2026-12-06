use super::*;
use std::collections::HashSet;
use std::time::Instant;

fn extract_search_terms(query: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut seen = HashSet::new();
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return terms;
    }
    for part in trimmed.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '，' | '；')) {
        let lc = part.trim().to_ascii_lowercase();
        if lc.chars().count() >= 2 && seen.insert(lc.clone()) {
            terms.push(lc);
        }
    }
    if terms.is_empty() {
        terms.push(trimmed.to_ascii_lowercase());
    }
    terms
}

pub(super) fn build_focused_snippet(text: &str, terms: &[String], max_chars: usize) -> String {
    // Always redact BEFORE collapsing newlines or slicing so multi-line PEM blocks and boundary
    // secrets can never lose their DLP regex anchors.
    let redacted = redact_secrets_in_text(text);
    let collapsed = redacted
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let lower = collapsed.to_ascii_lowercase();
    let match_byte = terms
        .iter()
        .filter_map(|t| lower.find(t.as_str()))
        .min()
        .unwrap_or(0);
    let chars: Vec<(usize, char)> = collapsed.char_indices().collect();
    let match_ci = chars
        .iter()
        .position(|(b, _)| *b >= match_byte)
        .unwrap_or(0);
    let start_ci = match_ci.saturating_sub(36);
    let end_ci = (start_ci + max_chars).min(chars.len());
    let start_b = chars.get(start_ci).map(|(b, _)| *b).unwrap_or(0);
    let end_b = chars
        .get(end_ci)
        .map(|(b, _)| *b)
        .unwrap_or(collapsed.len());
    let mut out = collapsed[start_b..end_b].trim().to_string();
    if start_ci > 0 {
        out.insert(0, '…');
    }
    if end_ci < chars.len() {
        out.push('…');
    }
    redact_secrets_in_text(&out)
}


fn search_single_jsonl_file(
    cand: &CandidateTranscriptFile,
    terms: &[String],
    project_filter: Option<&str>,
) -> Option<SessionSearchHit> {
    let mut reader = open_transcript_reader(&cand.path).ok()?;

    let mut session_id = cand
        .path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session")
        .to_string();
    let mut project = String::new();
    let mut model: Option<String> = None;
    let mut last_ts: Option<String> = None;
    let mut matched_turns = 0usize;
    let mut score = 0u32;
    let mut best_snippet = String::new();
    let mut best_line_score = 0u32;
    let mut last_matched_clean = String::new();

    let mut line_buf = Vec::new();
    let mut lc_buf: Vec<u8> = Vec::new();
    while let Ok(Some(within_limit)) = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
        if !within_limit {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        if project.is_empty() && (line.contains("\"cwd\"") || line.contains("\"session_meta\"")) {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                if let Some(c) = v
                    .get("cwd")
                    .or_else(|| v.get("payload").and_then(|p| p.get("cwd")))
                    .and_then(|x| x.as_str())
                {
                    if !c.is_empty() {
                        project = c.to_string();
                    }
                }
                if let Some(sid) = v
                    .get("sessionId")
                    .or_else(|| v.get("payload").and_then(|p| p.get("id")))
                    .and_then(|x| x.as_str())
                {
                    if !sid.is_empty() {
                        session_id = sid.to_string();
                    }
                }
            }
        }

        lc_buf.clear();
        lc_buf.extend_from_slice(line.as_bytes());
        lc_buf.make_ascii_lowercase();
        let lc_raw = std::str::from_utf8(&lc_buf).unwrap_or("");
        let raw_hits = terms.iter().filter(|t| lc_raw.contains(t.as_str())).count();
        if raw_hits == 0 {
            continue;
        }

        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(ts) = v.get("timestamp").and_then(|x| x.as_str()) {
            last_ts = Some(ts.to_string());
        }
        if let Some(c) = v
            .get("cwd")
            .or_else(|| v.get("payload").and_then(|p| p.get("cwd")))
            .and_then(|x| x.as_str())
        {
            if !c.is_empty() {
                project = c.to_string();
            }
        }
        if let Some(m) = v
            .get("message")
            .and_then(|m| m.get("model"))
            .or_else(|| v.get("payload").and_then(|p| p.get("model")))
            .and_then(|x| x.as_str())
        {
            if !m.is_empty() && m != "<synthetic>" {
                model = Some(m.to_string());
            }
        }

        let text = if let Some(msg) = v.get("message") {
            let (t, _) =
                extract_claude_content_text_and_tools(msg.get("content").unwrap_or(&Value::Null), true);
            t
        } else if v.get("type").and_then(|x| x.as_str()) == Some("response_item") {
            let p = v.get("payload").unwrap_or(&Value::Null);
            let mut buf = Vec::new();
            if let Some(arr) = p.get("content").and_then(|x| x.as_array()) {
                for item in arr {
                    if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                        buf.push(t.to_string());
                    }
                }
            } else if let Some(args) = p.get("arguments").and_then(|x| x.as_str()) {
                buf.push(args.to_string());
            }
            buf.join("\n")
        } else if v.get("type").and_then(|x| x.as_str()) == Some("event_msg") {
            let p = v.get("payload").unwrap_or(&Value::Null);
            if matches!(
                p.get("type").and_then(|x| x.as_str()),
                Some("user_message" | "agent_message")
            ) {
                p.get("message")
                    .or_else(|| p.get("text"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string()
            } else {
                continue;
            }
        } else {
            continue;
        };

        let cleaned = redact_secrets_in_text(&strip_injected_xml_blocks(&text));
        if !cleaned.is_empty() && cleaned == last_matched_clean {
            continue;
        }
        let lc_clean = cleaned.to_ascii_lowercase();
        let hit_terms = terms
            .iter()
            .filter(|t| lc_clean.contains(t.as_str()))
            .count() as u32;
        if hit_terms == 0 {
            continue;
        }
        last_matched_clean = cleaned.clone();
        matched_turns += 1;
        let line_score = hit_terms * 10 + if hit_terms as usize == terms.len() { 25 } else { 0 };
        score = score.saturating_add(line_score);
        if line_score > best_line_score {
            best_line_score = line_score;
            best_snippet = build_focused_snippet(&cleaned, terms, 200);
        }
    }

    if matched_turns == 0 {
        return None;
    }
    if project.is_empty() {
        project = cand
            .path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
    }
    let project = redact_secrets_in_text(&project);
    if let Some(pf) = project_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        if !project.to_ascii_lowercase().contains(&pf) {
            return None;
        }
    }

    Some(SessionSearchHit {
        session_id: redact_secrets_in_text(&format!("{}:{session_id}", cand.agent_id)),
        agent_id: cand.agent_id.into(),
        agent_name: cand.agent_name.into(),
        project,
        model: model.map(|m| redact_secrets_in_text(&m)),
        timestamp: last_ts.unwrap_or_else(|| cand.mtime.to_rfc3339()),
        matched_turns,
        score,
        snippet: best_snippet,
        source_path: redact_secrets_in_text(&cand.path.display().to_string()),
    })
}

fn search_gemini_json_file(
    cand: &CandidateTranscriptFile,
    terms: &[String],
    project_filter: Option<&str>,
) -> Option<SessionSearchHit> {
    let raw = read_file_to_string_bounded(&cand.path, MAX_GEMINI_JSON_BYTES).ok()?;
    let lc_raw = raw.to_ascii_lowercase();
    if !terms.iter().any(|t| lc_raw.contains(t.as_str())) {
        return None;
    }
    let val: Value = serde_json::from_str(&raw).ok()?;
    let msgs = val.get("messages").and_then(|v| v.as_array())?;
    let mut matched_turns = 0usize;
    let mut score = 0u32;
    let mut best_snippet = String::new();
    for m in msgs {
        let text = m
            .get("content")
            .and_then(|c| c.as_str())
            .unwrap_or("");
        let redacted_text = redact_secrets_in_text(text);
        let lc = redacted_text.to_ascii_lowercase();
        let hits = terms.iter().filter(|t| lc.contains(t.as_str())).count() as u32;
        if hits > 0 {
            matched_turns += 1;
            score = score.saturating_add(hits * 10);
            if best_snippet.is_empty() {
                best_snippet = build_focused_snippet(&redacted_text, terms, 200);
            }
        }
    }
    if matched_turns == 0 {
        return None;
    }
    let project = redact_secrets_in_text(
        val.get("projectHash")
            .or_else(|| val.get("cwd"))
            .and_then(|v| v.as_str())
            .unwrap_or("gemini"),
    );
    if let Some(pf) = project_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        if !project.to_ascii_lowercase().contains(&pf) {
            return None;
        }
    }
    let sid = val
        .get("sessionId")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            cand.path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("gemini")
                .to_string()
        });
    Some(SessionSearchHit {
        session_id: redact_secrets_in_text(&format!("gemini:{sid}")),
        agent_id: "gemini".into(),
        agent_name: "Gemini CLI".into(),
        project,
        model: None,
        timestamp: cand.mtime.to_rfc3339(),
        matched_turns,
        score,
        snippet: best_snippet,
        source_path: redact_secrets_in_text(&cand.path.display().to_string()),
    })
}

pub(super) fn sqlite_tables(db_path: &Path) -> HashSet<String> {
    crate::cost::run_sqlite_json_checked(
        db_path,
        "SELECT name FROM sqlite_master WHERE type='table';",
    )
    .unwrap_or_default()
    .into_iter()
    .filter_map(|v| v.get("name").and_then(|s| s.as_str()).map(|s| s.to_string()))
    .collect()
}

fn build_sql_like_clause(col_expr: &str, terms: &[String]) -> String {
    terms
        .iter()
        .take(6)
        .map(|t| {
            let esc = t
                .replace('\'', "''")
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("{col_expr} LIKE '%{esc}%' ESCAPE '\\'")
        })
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn search_opencode_db(
    home: &Path,
    terms: &[String],
    project_filter: Option<&str>,
    cutoff: Option<DateTime<Utc>>,
) -> Vec<SessionSearchHit> {
    if terms.is_empty() {
        return Vec::new();
    }
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) else {
        return Vec::new();
    };
    let tables = sqlite_tables(&db_path);
    let sess_tbl = if tables.contains("session_v2") {
        "session_v2"
    } else if tables.contains("session") {
        "session"
    } else {
        return Vec::new();
    };
    let msg_tbl = if tables.contains("message") {
        "message"
    } else if tables.contains("session_message") {
        "session_message"
    } else {
        return Vec::new();
    };

    let like_clause = build_sql_like_clause(&format!("lower({OPENCODE_MSG_TEXT_EXPR})"), terms);
    let cutoff_clause = cutoff
        .map(|c| format!(" AND s.time_updated >= {}", c.timestamp_millis()))
        .unwrap_or_default();
    let pos_candidates: Vec<String> = terms
        .iter()
        .take(6)
        .map(|t| {
            let esc = t.replace('\'', "''");
            format!("NULLIF(instr(lower(txt), '{esc}'), 0)")
        })
        .collect();
    let pos_expr = if pos_candidates.is_empty() {
        "1".to_string()
    } else {
        format!("COALESCE({}, 1)", pos_candidates.join(", "))
    };
    let sql = format!(
        "WITH matched AS ( \
           SELECT s.id AS sid, s.directory AS dir, s.time_updated AS tu, \
                  {OPENCODE_MSG_TEXT_EXPR} AS txt, \
                  {OPENCODE_MSG_IS_ARRAY_EXPR} AS content_is_array \
           FROM {sess_tbl} s JOIN {msg_tbl} m ON m.session_id = s.id \
           WHERE ({like_clause}){cutoff_clause} \
           ORDER BY s.time_updated DESC LIMIT 60 \
         ) \
         SELECT sid, dir, tu, content_is_array, \
                max(1, {pos_expr} - 1000) AS start_pos, \
                substr(txt, max(1, {pos_expr} - 1000), 8001) AS content_text \
         FROM matched;"
    );

    let Some(rows) = crate::cost::run_sqlite_json_checked(&db_path, &sql) else {
        return Vec::new();
    };

    let mut by_sid: HashMap<String, SessionSearchHit> = HashMap::new();
    for row in rows {
        let Some(sid) = row.get("sid").and_then(|v| v.as_str()) else {
            continue;
        };
        let dir = row.get("dir").and_then(|v| v.as_str()).unwrap_or("unknown");
        if let Some(pf) = project_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
            if !dir.to_ascii_lowercase().contains(&pf) {
                continue;
            }
        }
        let trim_leading = row
            .get("start_pos")
            .and_then(|v| v.as_i64())
            .unwrap_or(1)
            > 1;
        let visible_text = extract_opencode_row_text(&row, 8000, trim_leading);
        let safe_visible = redact_secrets_in_text(&visible_text);
        let lc = safe_visible.to_ascii_lowercase();
        let hit_terms = terms.iter().filter(|t| lc.contains(t.as_str())).count() as u32;
        if hit_terms == 0 {
            continue;
        }
        let tu = row.get("tu").and_then(|v| v.as_i64()).unwrap_or(0);
        let ts = DateTime::from_timestamp_millis(tu)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();
        let entry = by_sid
            .entry(sid.to_string())
            .or_insert_with(|| SessionSearchHit {
                session_id: redact_secrets_in_text(&format!("opencode:{sid}")),
                agent_id: "opencode".into(),
                agent_name: "OpenCode".into(),
                project: redact_secrets_in_text(dir),
                model: None,
                timestamp: ts.clone(),
                matched_turns: 0,
                score: 0,
                snippet: build_focused_snippet(&safe_visible, terms, 200),
                source_path: redact_secrets_in_text(&db_path.display().to_string()),
            });
        entry.matched_turns += 1;
        entry.score = entry.score.saturating_add(hit_terms * 12);
    }
    by_sid.into_values().collect()
}

fn search_cursor_db(
    home: &Path,
    terms: &[String],
    project_filter: Option<&str>,
) -> Vec<SessionSearchHit> {
    if terms.is_empty() {
        return Vec::new();
    }
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new("Library/Application Support/Cursor/User/globalStorage/state.vscdb"),
    ) else {
        return Vec::new();
    };
    let tables = sqlite_tables(&db_path);
    if !tables.contains("cursorDiskKV") {
        return Vec::new();
    }
    let like_clause = build_sql_like_clause("lower(substr(CAST(value AS TEXT), 1, 16000))", terms);
    // Bounded metadata-first query so >1GB state.vscdb never OOMs stdout.
    let sql = format!(
        "SELECT key, substr(CAST(value AS TEXT), 1, 16001) AS val FROM cursorDiskKV WHERE key LIKE 'composerData:%' AND ({like_clause}) LIMIT 25;"
    );
    let Some(rows) = crate::cost::run_sqlite_json_checked(&db_path, &sql) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    for row in rows {
        let Some(key) = row.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let sid = key.strip_prefix("composerData:").unwrap_or(key);
        let val_str = trim_capped_sql_tail(
            row.get("val").and_then(|v| v.as_str()).unwrap_or(""),
            16000,
        );
        let parsed = serde_json::from_str::<Value>(val_str).ok();
        let name = parsed
            .as_ref()
            .and_then(|v| v.get("name"))
            .and_then(|s| s.as_str())
            .unwrap_or("Cursor Composer");
        let safe_name = redact_secrets_in_text(name);
        let safe_val = redact_secrets_in_text(val_str);
        // Re-check search terms strictly against post-redaction text so secret prefixes cannot act as an oracle.
        let lc_name = safe_name.to_ascii_lowercase();
        let lc_val = safe_val.to_ascii_lowercase();
        let hit_terms = terms
            .iter()
            .filter(|t| lc_name.contains(t.as_str()) || lc_val.contains(t.as_str()))
            .count();
        if hit_terms == 0 {
            continue;
        }
        if let Some(pf) = project_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
            if !lc_name.contains(&pf) && !lc_val.contains(&pf) {
                continue;
            }
        }
        let ts = parsed
            .as_ref()
            .and_then(|v| v.get("lastUpdatedAt").or_else(|| v.get("createdAt")))
            .and_then(|n| n.as_i64())
            .and_then(DateTime::from_timestamp_millis)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();
        hits.push(SessionSearchHit {
            session_id: redact_secrets_in_text(&format!("cursor:{sid}")),
            agent_id: "cursor".into(),
            agent_name: "Cursor".into(),
            project: safe_name,
            model: None,
            timestamp: ts,
            matched_turns: 1,
            score: 12,
            snippet: build_focused_snippet(&safe_val, terms, 200),
            source_path: redact_secrets_in_text(&db_path.display().to_string()),
        });
    }
    hits
}

/// Parallel full-text search across Claude Code, Codex CLI, OpenCode, Gemini CLI, and Cursor
/// session transcripts without duplicating unredacted secrets into an extra index DB.
pub fn search_session_transcripts(
    query: &str,
    agent_filter: Option<&str>,
    project_filter: Option<&str>,
    days: Option<u32>,
    limit: usize,
) -> SessionSearchReport {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    search_session_transcripts_in(&home, query, agent_filter, project_filter, days, limit)
}

pub(crate) fn search_session_transcripts_in(
    home: &Path,
    query: &str,
    agent_filter: Option<&str>,
    project_filter: Option<&str>,
    days: Option<u32>,
    limit: usize,
) -> SessionSearchReport {
    let t0 = Instant::now();
    let terms = extract_search_terms(query);
    if terms.is_empty() {
        return SessionSearchReport {
            query: query.into(),
            total_files_scanned: 0,
            total_hits: 0,
            latency_ms: 0,
            hits: Vec::new(),
        };
    }

    let cutoff = days.map(|d| Utc::now() - chrono::Duration::days(d.clamp(1, 365) as i64));
    let files = collect_transcript_files(home, agent_filter, cutoff);
    let total_files_scanned = files.len();

    let norm_agent = agent_filter
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty() && a != "all");
    let allow_opencode = norm_agent.as_deref().is_none_or(|f| f == "opencode");
    let allow_cursor = norm_agent.as_deref().is_none_or(|f| f == "cursor");

    let chunk_size = (files.len() / 4).max(1);
    let mut hits: Vec<SessionSearchHit> = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for chunk in files.chunks(chunk_size) {
            let terms_ref = &terms;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                for cand in chunk {
                    let hit = if cand.agent_id == "gemini" {
                        search_gemini_json_file(cand, terms_ref, project_filter)
                    } else {
                        search_single_jsonl_file(cand, terms_ref, project_filter)
                    };
                    if let Some(h) = hit {
                        local.push(h);
                    }
                }
                local
            }));
        }
        let h_oc = if allow_opencode {
            let terms_ref = &terms;
            Some(s.spawn(move || search_opencode_db(home, terms_ref, project_filter, cutoff)))
        } else {
            None
        };
        let h_cur = if allow_cursor {
            let terms_ref = &terms;
            Some(s.spawn(move || search_cursor_db(home, terms_ref, project_filter)))
        } else {
            None
        };

        let mut all = Vec::new();
        for h in handles {
            if let Ok(v) = h.join() {
                all.extend(v);
            }
        }
        if let Some(h) = h_oc {
            if let Ok(v) = h.join() {
                all.extend(v);
            }
        }
        if let Some(h) = h_cur {
            if let Ok(v) = h.join() {
                all.extend(v);
            }
        }
        all
    });

    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(b.timestamp.cmp(&a.timestamp))
    });
    let total_hits = hits.len();
    hits.truncate(limit.clamp(1, 50));

    SessionSearchReport {
        query: query.into(),
        total_files_scanned,
        total_hits,
        latency_ms: t0.elapsed().as_millis() as u64,
        hits,
    }
}

/// Match a session's `project_path` against a requested `project_filter` using whole path-component
/// boundaries, never matching empty strings, `/`, `$HOME`, or sibling path prefixes (`/work/app` vs `/work/app-secret`).
pub(crate) fn path_matches_project_boundary(candidate: &str, filter: &str) -> bool {
    let cand_trim = candidate.trim().trim_end_matches('/');
    let filt_trim = filter.trim().trim_end_matches('/');
    if cand_trim.is_empty() || filt_trim.is_empty() {
        return false;
    }
    let norm = |raw: &str| -> PathBuf {
        let p = PathBuf::from(raw);
        let canon = fs::canonicalize(&p).unwrap_or(p);
        if cfg!(target_os = "macos") {
            PathBuf::from(canon.to_string_lossy().to_ascii_lowercase())
        } else {
            canon
        }
    };
    let cand_p = norm(cand_trim);
    let filt_p = norm(filt_trim);
    if cand_p == filt_p {
        return true;
    }
    if cand_p.starts_with(&filt_p) {
        return true;
    }
    if filt_p.starts_with(&cand_p) {
        if cand_p == Path::new("/") {
            return false;
        }
        if let Some(home) = dirs::home_dir() {
            let home_norm = norm(&home.to_string_lossy());
            if cand_p == home_norm || home_norm.starts_with(&cand_p) {
                return false;
            }
        }
        return true;
    }
    false
}

fn extract_transcript_head_meta(cand: &CandidateTranscriptFile) -> Option<(String, String)> {
    let default_sid = cand
        .path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    if cand.agent_id == "gemini" {
        let raw = read_file_to_string_bounded(&cand.path, MAX_GEMINI_JSON_BYTES).ok()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        let sid = val
            .get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or(default_sid);
        let proj = val
            .get("projectPath")
            .or_else(|| val.get("cwd"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        return (!sid.is_empty()).then_some((sid, proj));
    }
    let mut reader = open_transcript_reader(&cand.path).ok()?;
    let mut sid = default_sid;
    let mut found_sid = false;
    let mut proj = String::new();
    let mut line_buf = Vec::new();
    let mut lines_seen = 0usize;
    while lines_seen < 64 {
        match read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
            Ok(Some(true)) => {
                lines_seen += 1;
                let Ok(line) = std::str::from_utf8(&line_buf) else {
                    continue;
                };
                if !line.contains("\"cwd\"")
                    && !line.contains("\"session_meta\"")
                    && !line.contains("\"sessionId\"")
                {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    if proj.is_empty() {
                        if let Some(c) = v
                            .get("cwd")
                            .or_else(|| v.get("payload").and_then(|p| p.get("cwd")))
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                        {
                            proj = c.to_string();
                        }
                    }
                    if !found_sid {
                        if let Some(s) = v
                            .get("sessionId")
                            .or_else(|| v.get("payload").and_then(|p| p.get("id")))
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                        {
                            sid = s.to_string();
                            found_sid = true;
                        }
                    }
                    if !proj.is_empty() && found_sid {
                        break;
                    }
                }
            }
            Ok(Some(false)) => {
                lines_seen += 1;
            }
            _ => break,
        }
    }
    (!sid.is_empty()).then_some((sid, proj))
}

pub(crate) fn find_latest_session_id_for_project(
    project_filter: Option<&str>,
    days: u32,
) -> Option<String> {
    let home = dirs::home_dir()?;
    find_latest_session_id_for_project_in(&home, project_filter, days)
}

pub(crate) fn find_latest_session_id_for_project_in(
    home: &Path,
    project_filter: Option<&str>,
    days: u32,
) -> Option<String> {
    let cutoff = Utc::now() - chrono::Duration::days(days.clamp(1, 365) as i64);
    let files = collect_transcript_files(home, None, Some(cutoff));
    for cand in files.iter().take(200) {
        let Some((sid, proj)) = extract_transcript_head_meta(cand) else {
            continue;
        };
        if let Some(pf) = project_filter {
            if path_matches_project_boundary(&proj, pf) {
                return Some(sid);
            }
        } else {
            return Some(sid);
        }
    }
    None
}

