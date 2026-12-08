use super::*;
use super::search::sqlite_tables;

#[derive(Debug, Clone)]
pub(crate) struct ResolvedSessionContext {
    pub session_id: String,
    pub raw_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub project_path: String,
    pub branch: Option<String>,
    pub user_prompts: Vec<String>,
    pub assistant_summaries: Vec<String>,
    pub touched_files: Vec<String>,
    pub recent_errors: Vec<String>,
}

fn push_unique_capped(vec: &mut Vec<String>, item: String, cap: usize) {
    let clean = item.trim().to_string();
    if clean.is_empty() {
        return;
    }
    if !vec.contains(&clean) {
        if vec.len() >= cap {
            vec.remove(0);
        }
        vec.push(clean);
    }
}

fn looks_like_error_text(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("error:")
        || lower.contains("failed")
        || lower.contains("panicked")
        || lower.contains("exit code")
        || lower.contains("err!")
        || lower.contains("traceback")
}

fn collect_file_paths_from_json(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for key in ["file_path", "path", "target_file", "notebook_path"] {
                if let Some(s) = map.get(key).and_then(|x| x.as_str()) {
                    push_unique_capped(out, s.to_string(), 40);
                }
            }
        }
        Value::String(s) => {
            if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                collect_file_paths_from_json(&parsed, out);
            }
        }
        _ => {}
    }
}

pub(super) fn extract_head_session_id(path: &Path, agent_id: &str) -> Option<String> {
    let f = crate::system::open_regular_nofollow(path)?;
    if agent_id == "gemini" {
        let mut raw = Vec::new();
        let _ = f.take(32 * 1024).read_to_end(&mut raw);
        let buf = String::from_utf8_lossy(&raw);
        if let Ok(v) = serde_json::from_str::<Value>(&buf) {
            return v
                .get("sessionId")
                .or_else(|| v.get("id"))
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
        }
        static GEMINI_SID_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = GEMINI_SID_RE.get_or_init(|| {
            regex::Regex::new(r#""(?:sessionId|id)"\s*:\s*"([^"\\]{1,128})""#)
                .expect("valid gemini session id regex")
        });
        if let Some(caps) = re.captures(&buf) {
            if let Some(m) = caps.get(1) {
                if !m.as_str().is_empty() {
                    return Some(m.as_str().to_string());
                }
            }
        }
        return None;
    }
    let mut reader = BufReader::new(f.take(MAX_TRANSCRIPT_STREAM_BYTES));
    let mut line_buf = Vec::new();
    for _ in 0..25 {
        match read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
            Ok(Some(true)) => {}
            Ok(Some(false)) => continue,
            _ => break,
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str()) {
            if !sid.is_empty() {
                return Some(sid.to_string());
            }
        }
        if v.get("type").and_then(|x| x.as_str()) == Some("session_meta") {
            if let Some(id) = v
                .get("payload")
                .and_then(|p| p.get("id"))
                .and_then(|x| x.as_str())
            {
                if !id.is_empty() {
                    return Some(id.to_string());
                }
            }
        }
    }
    None
}

fn extract_claude_session_context(path: &Path) -> Result<ResolvedSessionContext> {
    let mut reader = open_transcript_reader(path)?;
    let mut raw_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("claude-session")
        .to_string();
    let mut project_path = String::new();
    let mut branch: Option<String> = None;
    let mut user_prompts: Vec<String> = Vec::new();
    let mut assistant_summaries: Vec<String> = Vec::new();
    let mut touched_files: Vec<String> = Vec::new();
    let mut recent_errors: Vec<String> = Vec::new();

    let mut line_buf = Vec::new();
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
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str()) {
            if !sid.is_empty() {
                raw_id = sid.to_string();
            }
        }
        if let Some(c) = v.get("cwd").and_then(|x| x.as_str()) {
            if !c.is_empty() {
                project_path = c.to_string();
            }
        }
        if let Some(b) = v.get("gitBranch").and_then(|x| x.as_str()) {
            if !b.is_empty() {
                branch = Some(b.to_string());
            }
        }
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        if etype == "user" {
            let content = v
                .get("message")
                .and_then(|m| m.get("content"))
                .unwrap_or(&Value::Null);
            if let Some(arr) = content.as_array() {
                let mut text_parts = Vec::new();
                for block in arr {
                    let btype = block.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    if btype == "tool_result" {
                        let is_err = block.get("is_error").and_then(|x| x.as_bool()).unwrap_or(false);
                        let res_text = block
                            .get("content")
                            .and_then(|c| c.as_str())
                            .unwrap_or("");
                        if (is_err || looks_like_error_text(res_text)) && !res_text.trim().is_empty() {
                            let redacted = redact_secrets_in_text(res_text);
                            push_unique_capped(
                                &mut recent_errors,
                                redacted.chars().take(300).collect(),
                                8,
                            );
                        }
                    } else if let Some(t) = block.get("text").and_then(|x| x.as_str()) {
                        if !t.trim().is_empty() {
                            text_parts.push(t.trim().to_string());
                        }
                    }
                }
                if !text_parts.is_empty() {
                    push_unique_capped(&mut user_prompts, text_parts.join("\n"), 12);
                }
            } else if let Some(s) = content.as_str() {
                if !s.trim().is_empty() {
                    push_unique_capped(&mut user_prompts, s.trim().to_string(), 12);
                }
            }
        } else if etype == "assistant" {
            let content = v
                .get("message")
                .and_then(|m| m.get("content"))
                .unwrap_or(&Value::Null);
            if let Some(arr) = content.as_array() {
                let mut text_parts = Vec::new();
                for block in arr {
                    let btype = block.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    if btype == "text" {
                        if let Some(t) = block.get("text").and_then(|x| x.as_str()) {
                            if !t.trim().is_empty() {
                                text_parts.push(t.trim().to_string());
                            }
                        }
                    } else if btype == "tool_use" {
                        if let Some(inp) = block.get("input") {
                            collect_file_paths_from_json(inp, &mut touched_files);
                        }
                    }
                }
                if !text_parts.is_empty() {
                    let redacted = redact_secrets_in_text(&text_parts.join("\n"));
                    push_unique_capped(
                        &mut assistant_summaries,
                        redacted.chars().take(500).collect(),
                        8,
                    );
                }
            }
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("claude:{raw_id}"),
        raw_id,
        agent_id: "claude".into(),
        agent_name: "Claude Code".into(),
        project_path: if project_path.is_empty() {
            "unknown".into()
        } else {
            project_path
        },
        branch,
        user_prompts,
        assistant_summaries,
        touched_files,
        recent_errors,
    })
}

fn extract_codex_session_context(path: &Path) -> Result<ResolvedSessionContext> {
    let mut reader = open_transcript_reader(path)?;
    let mut raw_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("codex-session")
        .to_string();
    let mut project_path = String::new();
    let mut branch: Option<String> = None;
    let mut user_prompts: Vec<String> = Vec::new();
    let mut assistant_summaries: Vec<String> = Vec::new();
    let mut touched_files: Vec<String> = Vec::new();
    let mut recent_errors: Vec<String> = Vec::new();

    let mut line_buf = Vec::new();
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
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload").unwrap_or(&Value::Null);
        match etype {
            "session_meta" => {
                if let Some(id) = payload.get("id").and_then(|x| x.as_str()) {
                    if !id.is_empty() {
                        raw_id = id.to_string();
                    }
                }
                if let Some(c) = payload.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        project_path = c.to_string();
                    }
                }
                if let Some(b) = payload
                    .get("git")
                    .and_then(|g| g.get("branch"))
                    .and_then(|x| x.as_str())
                {
                    if !b.is_empty() {
                        branch = Some(b.to_string());
                    }
                }
            }
            "turn_context" => {
                if let Some(c) = payload.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        project_path = c.to_string();
                    }
                }
            }
            "event_msg" => {
                let ptype = payload.get("type").and_then(|x| x.as_str()).unwrap_or("");
                let txt = payload
                    .get("message")
                    .or_else(|| payload.get("text"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if !txt.trim().is_empty() {
                    if ptype == "user_message" {
                        push_unique_capped(&mut user_prompts, txt.trim().to_string(), 12);
                    } else if ptype == "agent_message" {
                        let redacted = redact_secrets_in_text(txt.trim());
                        push_unique_capped(
                            &mut assistant_summaries,
                            redacted.chars().take(500).collect(),
                            8,
                        );
                    }
                }
            }
            "response_item" => {
                let ptype = payload.get("type").and_then(|x| x.as_str()).unwrap_or("");
                if ptype == "message" {
                    let role = payload.get("role").and_then(|x| x.as_str()).unwrap_or("");
                    let mut parts = Vec::new();
                    if let Some(arr) = payload.get("content").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                                parts.push(t.to_string());
                            }
                        }
                    } else if let Some(t) = payload.get("content").and_then(|x| x.as_str()) {
                        parts.push(t.to_string());
                    }
                    let text = parts.join("\n");
                    if !text.trim().is_empty() {
                        if role == "user" {
                            push_unique_capped(&mut user_prompts, text, 12);
                        } else if role == "assistant" {
                            let redacted = redact_secrets_in_text(&text);
                            push_unique_capped(
                                &mut assistant_summaries,
                                redacted.chars().take(500).collect(),
                                8,
                            );
                        }
                    }
                } else if matches!(ptype, "function_call" | "custom_tool_call") {
                    if let Some(args) = payload.get("arguments").or_else(|| payload.get("input")) {
                        collect_file_paths_from_json(args, &mut touched_files);
                    }
                } else if matches!(ptype, "function_call_output" | "custom_tool_call_output") {
                    let out_txt = payload
                        .get("output")
                        .and_then(|x| x.as_str())
                        .unwrap_or("");
                    if looks_like_error_text(out_txt) {
                        let redacted = redact_secrets_in_text(out_txt);
                        push_unique_capped(
                            &mut recent_errors,
                            redacted.chars().take(300).collect(),
                            8,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("codex:{raw_id}"),
        raw_id,
        agent_id: "codex".into(),
        agent_name: "Codex CLI".into(),
        project_path: if project_path.is_empty() {
            "unknown".into()
        } else {
            project_path
        },
        branch,
        user_prompts,
        assistant_summaries,
        touched_files,
        recent_errors,
    })
}

fn extract_gemini_session_context(path: &Path) -> Result<ResolvedSessionContext> {
    let raw = read_file_to_string_bounded(path, MAX_GEMINI_JSON_BYTES)?;
    let v: Value = serde_json::from_str(&raw)?;
    let raw_id = v
        .get("sessionId")
        .or_else(|| v.get("id"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("gemini-session")
                .to_string()
        });
    let project_path = v
        .get("cwd")
        .or_else(|| v.get("projectPath"))
        .or_else(|| v.get("projectHash"))
        .and_then(|x| x.as_str())
        .unwrap_or("unknown")
        .to_string();

    let mut user_prompts: Vec<String> = Vec::new();
    let mut assistant_summaries: Vec<String> = Vec::new();
    let mut touched_files: Vec<String> = Vec::new();
    let mut recent_errors: Vec<String> = Vec::new();

    if let Some(msgs) = v.get("messages").and_then(|x| x.as_array()) {
        for m in msgs {
            let role = m
                .get("type")
                .or_else(|| m.get("role"))
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let text = m
                .get("content")
                .and_then(|c| c.as_str())
                .unwrap_or("");
            if !text.trim().is_empty() {
                if role.eq_ignore_ascii_case("user") {
                    push_unique_capped(&mut user_prompts, text.trim().to_string(), 12);
                } else {
                    let redacted = redact_secrets_in_text(text.trim());
                    push_unique_capped(
                        &mut assistant_summaries,
                        redacted.chars().take(500).collect(),
                        8,
                    );
                }
            }
            if let Some(tc) = m.get("toolCalls").and_then(|x| x.as_array()) {
                for call in tc {
                    collect_file_paths_from_json(call.get("args").unwrap_or(&Value::Null), &mut touched_files);
                    if let Some(err) = call.get("error").and_then(|x| x.as_str()) {
                        let redacted = redact_secrets_in_text(err);
                        push_unique_capped(&mut recent_errors, redacted.chars().take(300).collect(), 8);
                    }
                }
            }
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("gemini:{raw_id}"),
        raw_id,
        agent_id: "gemini".into(),
        agent_name: "Gemini CLI".into(),
        project_path,
        branch: None,
        user_prompts,
        assistant_summaries,
        touched_files,
        recent_errors,
    })
}

fn extract_opencode_session_context(home: &Path, raw_sid: &str) -> Result<ResolvedSessionContext> {
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) else {
        return Err(CageError::NotFound(
            "未找到 OpenCode 本地会话数据库".into(),
        ));
    };
    let tables = sqlite_tables(&db_path);
    let sess_tbl = if tables.contains("session_v2") {
        "session_v2"
    } else if tables.contains("session") {
        "session"
    } else {
        return Err(CageError::NotFound("OpenCode 会话表不存在".into()));
    };
    let msg_tbl = if tables.contains("message") {
        "message"
    } else if tables.contains("session_message") {
        "session_message"
    } else {
        return Err(CageError::NotFound("OpenCode 消息表不存在".into()));
    };

    let sid = raw_sid.trim();
    if sid.is_empty() {
        return Err(CageError::NotFound("会话 ID 不能为空".into()));
    }
    let escaped = sid.replace('\'', "''");
    let sql = format!(
        "SELECT s.id AS sid, s.directory AS dir, \
         {OPENCODE_MSG_ROLE_EXPR} AS role, \
         substr({OPENCODE_MSG_TEXT_EXPR}, 1, 16001) AS content_text, \
         {OPENCODE_MSG_IS_ARRAY_EXPR} AS content_is_array \
         FROM {sess_tbl} s JOIN {msg_tbl} m ON m.session_id = s.id \
         WHERE s.id = '{escaped}' ORDER BY m.id ASC LIMIT 120;"
    );
    let rows = crate::sqlite::run_sqlite_json_checked(&db_path, &sql)
        .ok_or_else(|| CageError::Command("查询 OpenCode 数据库失败".into()))?;
    if rows.is_empty() {
        return Err(CageError::NotFound(format!(
            "未找到 OpenCode 会话：{sid}"
        )));
    }
    let project_path = rows[0]
        .get("dir")
        .and_then(|x| x.as_str())
        .unwrap_or("unknown")
        .to_string();
    let mut user_prompts = Vec::new();
    let mut assistant_summaries = Vec::new();
    let mut recent_errors = Vec::new();

    for row in rows {
        let role = row
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("assistant");
        let txt = extract_opencode_row_text(&row, 16000, false);
        if !txt.trim().is_empty() {
            if role == "user" {
                push_unique_capped(&mut user_prompts, txt.trim().to_string(), 12);
            } else {
                let redacted = redact_secrets_in_text(txt.trim());
                push_unique_capped(
                    &mut assistant_summaries,
                    redacted.chars().take(500).collect(),
                    8,
                );
            }
            if looks_like_error_text(&txt) {
                let redacted = redact_secrets_in_text(&txt);
                push_unique_capped(&mut recent_errors, redacted.chars().take(300).collect(), 8);
            }
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("opencode:{sid}"),
        raw_id: sid.to_string(),
        agent_id: "opencode".into(),
        agent_name: "OpenCode".into(),
        project_path,
        branch: None,
        user_prompts,
        assistant_summaries,
        touched_files: vec![],
        recent_errors,
    })
}

fn push_cursor_context_item(
    item: &Value,
    user_prompts: &mut Vec<String>,
    assistant_summaries: &mut Vec<String>,
    recent_errors: &mut Vec<String>,
) {
    let is_user = match item.get("type").and_then(|v| v.as_i64()) {
        Some(1) => true,
        Some(2) => false,
        _ => item
            .get("role")
            .and_then(|v| v.as_str())
            .is_some_and(|r| r.eq_ignore_ascii_case("user")),
    };
    let raw_text = item
        .get("text")
        .or_else(|| item.get("rawText"))
        .or_else(|| item.get("content"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if raw_text.is_empty() {
        return;
    }
    let redacted = redact_secrets_in_text(raw_text);
    if is_user {
        push_unique_capped(user_prompts, redacted.chars().take(500).collect(), 12);
    } else {
        push_unique_capped(assistant_summaries, redacted.chars().take(500).collect(), 8);
    }
    if looks_like_error_text(raw_text) {
        push_unique_capped(recent_errors, redacted.chars().take(300).collect(), 8);
    }
}

fn extract_cursor_session_context(home: &Path, raw_sid: &str) -> Result<ResolvedSessionContext> {
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new("Library/Application Support/Cursor/User/globalStorage/state.vscdb"),
    ) else {
        return Err(CageError::NotFound("未找到 Cursor 会话数据库".into()));
    };
    let tables = sqlite_tables(&db_path);
    if !tables.contains("cursorDiskKV") {
        return Err(CageError::NotFound("Cursor 会话表不存在".into()));
    }
    let sid = raw_sid.trim();
    if sid.is_empty() {
        return Err(CageError::NotFound("会话 ID 不能为空".into()));
    }
    let esc_sid = sid.replace('\'', "''");
    let sql = format!(
        "SELECT substr(CAST(value AS TEXT), 1, 2000001) AS val FROM cursorDiskKV WHERE key = 'composerData:{esc_sid}' LIMIT 1;"
    );
    let rows = crate::sqlite::run_sqlite_json_checked(&db_path, &sql)
        .ok_or_else(|| CageError::Command("读取 Cursor 会话失败".into()))?;
    if rows.is_empty() {
        return Err(CageError::NotFound(format!("未找到 Cursor 会话：{sid}")));
    }
    let val_str = trim_capped_sql_tail(
        rows[0].get("val").and_then(|v| v.as_str()).unwrap_or(""),
        2_000_000,
    );
    let parsed = serde_json::from_str::<Value>(val_str).ok();
    let project_path = parsed
        .as_ref()
        .and_then(|v| {
            v.get("workspacePath")
                .or_else(|| v.get("projectPath"))
                .or_else(|| v.get("name"))
                .and_then(|s| s.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Cursor Composer")
        .to_string();

    let mut user_prompts = Vec::new();
    let mut assistant_summaries = Vec::new();
    let mut recent_errors = Vec::new();

    if let Some(conv) = parsed
        .as_ref()
        .and_then(|v| v.get("conversation"))
        .and_then(|v| v.as_array())
    {
        for item in conv.iter().take(120) {
            push_cursor_context_item(
                item,
                &mut user_prompts,
                &mut assistant_summaries,
                &mut recent_errors,
            );
        }
    }

    if user_prompts.is_empty() && assistant_summaries.is_empty() {
        let like_sid = sid
            .replace('\'', "''")
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let bubble_sql = format!(
            "SELECT substr(CAST(value AS TEXT), 1, 32001) AS val FROM cursorDiskKV WHERE key LIKE 'bubbleId:{like_sid}:%' ESCAPE '\\' ORDER BY rowid ASC LIMIT 120;"
        );
        if let Some(b_rows) = crate::sqlite::run_sqlite_json_checked(&db_path, &bubble_sql) {
            for brow in b_rows {
                let b_str = trim_capped_sql_tail(
                    brow.get("val").and_then(|v| v.as_str()).unwrap_or(""),
                    32000,
                );
                if let Ok(b_val) = serde_json::from_str::<Value>(b_str) {
                    push_cursor_context_item(
                        &b_val,
                        &mut user_prompts,
                        &mut assistant_summaries,
                        &mut recent_errors,
                    );
                }
            }
        }
    }

    if user_prompts.is_empty() && assistant_summaries.is_empty() {
        let fallback_raw = parsed
            .as_ref()
            .and_then(|v| {
                v.get("text")
                    .or_else(|| v.get("prompt"))
                    .or_else(|| v.get("name"))
                    .and_then(|s| s.as_str())
            })
            .unwrap_or(val_str)
            .trim();
        if !fallback_raw.is_empty() {
            let redacted = redact_secrets_in_text(fallback_raw);
            push_unique_capped(&mut user_prompts, redacted.chars().take(500).collect(), 12);
            if looks_like_error_text(fallback_raw) {
                push_unique_capped(&mut recent_errors, redacted.chars().take(300).collect(), 8);
            }
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("cursor:{sid}"),
        raw_id: sid.to_string(),
        agent_id: "cursor".into(),
        agent_name: "Cursor".into(),
        project_path: redact_secrets_in_text(&project_path),
        branch: None,
        user_prompts,
        assistant_summaries,
        touched_files: vec![],
        recent_errors,
    })
}

pub(crate) fn resolve_session_context_in(
    home: &Path,
    session_ref: &str,
) -> Result<ResolvedSessionContext> {
    let trimmed = session_ref.trim();
    if trimmed.is_empty() {
        return Err(CageError::NotFound("请提供会话 ID 或受控转录路径".into()));
    }
    if trimmed.starts_with("proc:") || trimmed.starts_with("attn:") {
        return Err(CageError::NotFound(
            "纯进程或通知事件没有持久化的对话转录，无法生成交接摘要".into(),
        ));
    }

    let mut allowed_roots: Vec<(&'static str, PathBuf, PathBuf)> = [
        ("claude", home.join(".claude/projects")),
        ("codex", home.join(".codex/sessions")),
        ("gemini", home.join(".gemini/tmp")),
        ("gemini", home.join(".gemini/sessions")),
    ]
    .into_iter()
    .filter_map(|(agent, raw)| {
        crate::system::confined_non_symlink_under(home, &raw, true)
            .map(|canon| (agent, raw, canon))
    })
    .collect();
    let oc_raw = home.join(".local/share/opencode/opencode.db");
    if let Some(oc_canon) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) {
        allowed_roots.push(("opencode", oc_raw, oc_canon));
    }

    let looks_like_path = Path::new(trimmed).is_absolute()
        || trimmed.contains('/')
        || trimmed.contains('\\');
    if looks_like_path {
        if trimmed.contains("..") || trimmed.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("非法的会话文件路径".into()));
        }
        let p = Path::new(trimmed);
        if fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝读取符号链接会话文件：{trimmed}"
            )));
        }
        let canon = fs::canonicalize(p).map_err(|_| {
            CageError::SafetyBlocked(format!("拒绝读取未授权的会话文件路径：{trimmed}"))
        })?;
        let Some((agent_id, _, _)) = allowed_roots.iter().find(|(_, raw, r_canon)| {
            crate::system::confined_non_symlink_under(raw, p, false).is_some()
                || crate::system::confined_non_symlink_under(r_canon, p, false).is_some()
        }) else {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝读取代理日志目录之外的文件：{trimmed}"
            )));
        };
        return match *agent_id {
            "codex" => extract_codex_session_context(&canon),
            "gemini" => extract_gemini_session_context(&canon),
            "opencode" => Err(CageError::NotFound(
                "OpenCode 会话存储在 SQLite 数据库中，请改用 `opencode:<session_id>` 格式引用会话"
                    .into(),
            )),
            _ => extract_claude_session_context(&canon),
        };
    }

    if let Some(raw_sid) = trimmed.strip_prefix("opencode:") {
        let sid = raw_sid.trim();
        if sid.is_empty() {
            return Err(CageError::NotFound("会话 ID 不能为空".into()));
        }
        return extract_opencode_session_context(home, sid);
    }
    if let Some(raw_sid) = trimmed.strip_prefix("cursor:") {
        let sid = raw_sid.trim();
        if sid.is_empty() {
            return Err(CageError::NotFound("会话 ID 不能为空".into()));
        }
        return extract_cursor_session_context(home, sid);
    }

    let (hint_agent, needle) = if let Some(rest) = trimmed.strip_prefix("claude:") {
        (Some("claude"), rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix("codex:") {
        (Some("codex"), rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix("gemini:") {
        (Some("gemini"), rest.trim())
    } else {
        (None, trimmed)
    };
    let needle = needle.trim();
    if needle.is_empty() {
        return Err(CageError::NotFound("会话 ID 不能为空".into()));
    }

    let files = collect_transcript_files(home, hint_agent, None);
    if let Some(cand) = find_matching_transcript_candidate(&files, &allowed_roots, needle) {
        return match cand.agent_id {
            "codex" => extract_codex_session_context(&cand.path),
            "gemini" => extract_gemini_session_context(&cand.path),
            _ => extract_claude_session_context(&cand.path),
        };
    }

    if hint_agent.is_none() {
        if let Ok(ctx) = extract_opencode_session_context(home, needle) {
            return Ok(ctx);
        }
        if let Ok(ctx) = extract_cursor_session_context(home, needle) {
            return Ok(ctx);
        }
    }

    Err(CageError::NotFound(format!(
        "未找到匹配的会话记录：{trimmed}"
    )))
}

