use super::*;
use super::search::sqlite_tables;
use chrono::DateTime;

const MAX_RAW_ASSISTANT_SLOT_BYTES: usize = 256 * 1024;

pub(super) fn annotate_turn_cache_waste(turns: &mut [ReplayTurn], cfg: &CageConfig) -> (f64, u8) {
    let mut prev_ts: Option<DateTime<Utc>> = None;
    let mut prev_ctx: u64 = 0;
    let mut total_wasted = 0.0f64;
    let mut total_prompt = 0u64;
    let mut total_cr = 0u64;

    for turn in turns.iter_mut() {
        let turn_ctx = turn
            .input_tokens
            .saturating_add(turn.cache_write_tokens)
            .saturating_add(turn.cache_read_tokens);
        if turn_ctx == 0 {
            continue;
        }
        total_prompt = total_prompt.saturating_add(turn_ctx);
        total_cr = total_cr.saturating_add(turn.cache_read_tokens);

        let cur_ts = turn
            .timestamp
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let model = turn.model.as_deref().unwrap_or("claude-sonnet-4-5");
        let rates = lookup_model_rates_with_config(model, cfg);
        let eff_cr_rate = if cfg.disable_cache_discount {
            rates.input
        } else {
            rates.cache_read
        };
        let cw_delta = (rates.cache_write - eff_cr_rate).max(0.0);

        let mut waste = 0.0f64;
        let mut tag: Option<&str> = None;
        let mut hint: Option<String> = None;

        if let (Some(prev), Some(cur)) = (prev_ts, cur_ts) {
            let gap_secs = cur.signed_duration_since(prev).num_seconds();
            let prefix_dropped =
                prev_ctx >= 8_000 && turn.cache_read_tokens < prev_ctx.saturating_mul(7) / 10;
            if prefix_dropped && gap_secs > 300 && turn.cache_write_tokens >= 8_000 {
                waste = ((turn.cache_write_tokens as f64 * cw_delta) / 1_000_000.0)
                    .min(turn.turn_cost_usd);
                tag = Some("ttl_expiry");
                hint = Some(format!(
                    "停顿 {} 分钟后 5m 缓存过期，重写 {}K Token",
                    gap_secs / 60,
                    turn.cache_write_tokens / 1000
                ));
            } else if prefix_dropped
                && (0..=300).contains(&gap_secs)
                && turn.cache_write_tokens >= 20_000
            {
                waste = ((turn.cache_write_tokens as f64 * cw_delta) / 1_000_000.0)
                    .min(turn.turn_cost_usd);
                tag = Some("thrash");
                hint = Some(format!(
                    "短间隔前缀失效重写 {}K Token（疑似动态工具/提示抖动）",
                    turn.cache_write_tokens / 1000
                ));
            }
        }
        if tag.is_none() && turn_ctx >= 120_000 {
            let excess = turn_ctx.saturating_sub(60_000);
            waste = ((excess as f64 * eff_cr_rate) / 1_000_000.0).min(turn.turn_cost_usd);
            tag = Some("uncompacted_tail");
            hint = Some(format!(
                "上下文达 {}K Token 未压缩，建议提前 /compact",
                turn_ctx / 1000
            ));
        }

        if let Some(t) = tag {
            turn.cache_waste_tag = Some(t.into());
            turn.cache_waste_usd = waste;
            turn.cache_waste_hint = hint;
            total_wasted += waste;
        }
        if cur_ts.is_some() {
            prev_ts = cur_ts;
        }
        prev_ctx = turn_ctx;
    }

    let hit_pct = total_cr
        .saturating_mul(100)
        .checked_div(total_prompt)
        .unwrap_or(0)
        .min(100) as u8;
    (total_wasted, hit_pct)
}

fn redact_replay_metadata(
    project: &mut String,
    source_path: &mut String,
    full_sid: &mut String,
    model: &mut Option<String>,
    started_at: &mut Option<String>,
    ended_at: &mut Option<String>,
    turns: &mut [ReplayTurn],
) {
    *project = redact_secrets_in_text(project);
    *source_path = redact_secrets_in_text(source_path);
    *full_sid = redact_secrets_in_text(full_sid);
    *model = model.take().map(|m| redact_secrets_in_text(&m));
    *started_at = started_at.take().map(|s| redact_secrets_in_text(&s));
    *ended_at = ended_at.take().map(|s| redact_secrets_in_text(&s));
    for t in turns {
        t.timestamp = t.timestamp.take().map(|s| redact_secrets_in_text(&s));
        t.model = t.model.take().map(|s| redact_secrets_in_text(&s));
        for tool in &mut t.tools_called {
            *tool = redact_secrets_in_text(tool);
        }
    }
}

fn replay_claude_jsonl(
    path: &Path,
    cfg: &CageConfig,
    redact: bool,
    anonymize: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let mut reader = open_transcript_reader(path)?;

    let mut session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("claude-session")
        .to_string();
    let mut project = String::new();
    let mut last_model: Option<String> = None;
    let mut turns: Vec<ReplayTurn> = Vec::new();
    let mut raw_assistant_texts: Vec<Option<String>> = Vec::new();
    // Coalesce streaming assistant lines sharing the same `message.id` into a single turn.
    let mut msg_id_to_turn_idx: HashMap<String, usize> = HashMap::new();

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
                session_id = sid.to_string();
            }
        }
        if let Some(c) = v.get("cwd").and_then(|x| x.as_str()) {
            if !c.is_empty() {
                project = c.to_string();
            }
        }
        let ts = v
            .get("timestamp")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");

        if etype == "user" {
            let content = v
                .get("message")
                .and_then(|m| m.get("content"))
                .unwrap_or(&Value::Null);
            let (raw_text, _) = extract_claude_content_text_and_tools(content, redact);
            let text = sanitize_turn_text(&raw_text, redact, anonymize, MAX_TURN_TEXT_CHARS);
            if text.is_empty() {
                continue;
            }
            let is_tool_res = content
                .as_array()
                .is_some_and(|arr| arr.iter().all(|b| b.get("type").and_then(|x| x.as_str()) == Some("tool_result")));
            turns.push(ReplayTurn {
                turn_index: turns.len() + 1,
                role: if is_tool_res { "tool".into() } else { "user".into() },
                timestamp: ts,
                model: None,
                text,
                tools_called: Vec::new(),
                input_tokens: 0,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                output_tokens: 0,
                turn_cost_usd: 0.0,
                cache_waste_tag: None,
                cache_waste_usd: 0.0,
                cache_waste_hint: None,
            });
            raw_assistant_texts.push(None);
        } else if etype == "assistant" {
            let Some(msg) = v.get("message") else {
                continue;
            };
            let msg_id = msg.get("id").and_then(|x| x.as_str()).unwrap_or("");
            let model = msg
                .get("model")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty() && *s != "<synthetic>")
                .map(|s| s.to_string());
            if let Some(ref m) = model {
                last_model = Some(m.clone());
            }
            let (raw_text, tools) = extract_claude_content_text_and_tools(
                msg.get("content").unwrap_or(&Value::Null),
                redact,
            );
            let raw_trimmed = raw_text.trim();

            let (inp, out, cr, cw, cost) = if let Some(u) = msg.get("usage") {
                let inp = u.get("input_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                let out = u.get("output_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                let cr = u
                    .get("cache_read_input_tokens")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(0);
                let cw = u
                    .get("cache_creation_input_tokens")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(0);
                let rates = lookup_model_rates_with_config(
                    model
                        .as_deref()
                        .or(last_model.as_deref())
                        .unwrap_or("claude-sonnet-4-5"),
                    cfg,
                );
                let c = (inp as f64 * rates.input
                    + out as f64 * rates.output
                    + cr as f64
                        * if cfg.disable_cache_discount {
                            rates.input
                        } else {
                            rates.cache_read
                        }
                    + cw as f64 * rates.cache_write)
                    / 1_000_000.0;
                (inp, out, cr, cw, c)
            } else {
                (0, 0, 0, 0, 0.0)
            };

            if !msg_id.is_empty() {
                if let Some(&idx) = msg_id_to_turn_idx.get(msg_id) {
                    let existing = &mut turns[idx];
                    if !raw_trimmed.is_empty() {
                        let slot = raw_assistant_texts[idx].get_or_insert_with(String::new);
                        if slot.is_empty() {
                            *slot = truncate_utf8_bytes_safe(raw_trimmed, MAX_RAW_ASSISTANT_SLOT_BYTES)
                                .to_string();
                        } else if slot.len() < MAX_RAW_ASSISTANT_SLOT_BYTES {
                            let is_dup = if slot.len() <= 32 * 1024 {
                                slot.contains(raw_trimmed)
                            } else {
                                slot.ends_with(raw_trimmed)
                            };
                            if !is_dup {
                                slot.push('\n');
                                let rem = MAX_RAW_ASSISTANT_SLOT_BYTES.saturating_sub(slot.len());
                                slot.push_str(truncate_utf8_bytes_safe(raw_trimmed, rem));
                            }
                        }
                    }
                    for t in tools {
                        if !existing.tools_called.contains(&t) {
                            existing.tools_called.push(t);
                        }
                    }
                    let has_usage = msg.get("usage").is_some();
                    let new_tot = inp
                        .saturating_add(out)
                        .saturating_add(cr)
                        .saturating_add(cw);
                    let cur_tot = existing
                        .input_tokens
                        .saturating_add(existing.output_tokens)
                        .saturating_add(existing.cache_read_tokens)
                        .saturating_add(existing.cache_write_tokens);
                    if has_usage
                        && (cost > existing.turn_cost_usd
                            || (cost == existing.turn_cost_usd && new_tot >= cur_tot))
                    {
                        existing.input_tokens = inp;
                        existing.output_tokens = out;
                        existing.cache_read_tokens = cr;
                        existing.cache_write_tokens = cw;
                        existing.turn_cost_usd = cost;
                    }
                    if ts.is_some() {
                        existing.timestamp = ts;
                    }
                    continue;
                }
            }

            if raw_trimmed.is_empty() && tools.is_empty() && cost == 0.0 {
                continue;
            }
            let idx = turns.len();
            if !msg_id.is_empty() {
                msg_id_to_turn_idx.insert(msg_id.to_string(), idx);
            }
            turns.push(ReplayTurn {
                turn_index: idx + 1,
                role: "assistant".into(),
                timestamp: ts,
                model: model.or_else(|| last_model.clone()),
                text: String::new(),
                tools_called: tools,
                input_tokens: inp,
                cache_read_tokens: cr,
                cache_write_tokens: cw,
                output_tokens: out,
                turn_cost_usd: cost,
                cache_waste_tag: None,
                cache_waste_usd: 0.0,
                cache_waste_hint: None,
            });
            raw_assistant_texts.push(Some(
                truncate_utf8_bytes_safe(raw_trimmed, MAX_RAW_ASSISTANT_SLOT_BYTES).to_string(),
            ));
        }
    }

    for (turn, raw_opt) in turns.iter_mut().zip(raw_assistant_texts) {
        if let Some(raw) = raw_opt {
            turn.text = sanitize_turn_text(&raw, redact, anonymize, MAX_TURN_TEXT_CHARS);
        }
    }

    let (total_wasted_usd, cache_hit_pct) = annotate_turn_cache_waste(&mut turns, cfg);
    let total_cost_usd: f64 = turns.iter().map(|t| t.turn_cost_usd).sum();
    let total_turns = turns.len();
    let mut started_at = turns.first().and_then(|t| t.timestamp.clone());
    let mut ended_at = turns.last().and_then(|t| t.timestamp.clone());
    if turns.len() > max_turns {
        turns.truncate(max_turns);
    }
    if project.is_empty() {
        project = "unknown".into();
    } else if anonymize {
        project = anonymize_home_paths(&project);
    }
    let mut source_path = if anonymize {
        anonymize_home_paths(&path.display().to_string())
    } else {
        path.display().to_string()
    };
    let mut full_sid = format!("claude:{session_id}");
    if redact {
        redact_replay_metadata(
            &mut project,
            &mut source_path,
            &mut full_sid,
            &mut last_model,
            &mut started_at,
            &mut ended_at,
            &mut turns,
        );
    }

    Ok(SessionReplayReport {
        session_id: full_sid,
        agent_id: "claude".into(),
        agent_name: "Claude Code".into(),
        project,
        model: last_model,
        started_at,
        ended_at,
        total_turns,
        total_cost_usd,
        total_wasted_usd,
        cache_hit_pct,
        redacted: redact,
        source_path,
        turns,
    })
}

fn push_codex_text_turn(
    turns: &mut Vec<ReplayTurn>,
    role: &str,
    timestamp: Option<String>,
    cur_model: &Option<String>,
    text: String,
) {
    let is_adj_dup = turns
        .last()
        .is_some_and(|last| last.role == role && last.text == text);
    if text.is_empty() || is_adj_dup {
        return;
    }
    turns.push(ReplayTurn {
        turn_index: turns.len() + 1,
        role: role.into(),
        timestamp,
        model: if role == "user" {
            None
        } else {
            cur_model.clone()
        },
        text,
        tools_called: Vec::new(),
        input_tokens: 0,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        output_tokens: 0,
        turn_cost_usd: 0.0,
        cache_waste_tag: None,
        cache_waste_usd: 0.0,
        cache_waste_hint: None,
    });
}

fn replay_codex_jsonl(
    path: &Path,
    cfg: &CageConfig,
    redact: bool,
    anonymize: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let mut reader = open_transcript_reader(path)?;

    let mut session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("codex-session")
        .to_string();
    let mut project = String::new();
    let mut cur_model: Option<String> = None;
    let mut turns: Vec<ReplayTurn> = Vec::new();
    let mut prev_total_inp = 0u64;
    let mut prev_total_cr = 0u64;
    let mut prev_total_out = 0u64;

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
        let ts = v
            .get("timestamp")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload").unwrap_or(&Value::Null);

        match etype {
            "session_meta" => {
                if let Some(id) = payload.get("id").and_then(|x| x.as_str()) {
                    if !id.is_empty() {
                        session_id = id.to_string();
                    }
                }
                if let Some(c) = payload.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        project = c.to_string();
                    }
                }
            }
            "turn_context" => {
                if let Some(m) = payload.get("model").and_then(|x| x.as_str()) {
                    if !m.is_empty() {
                        cur_model = Some(m.to_string());
                    }
                }
                if let Some(c) = payload.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        project = c.to_string();
                    }
                }
            }
            "response_item" => {
                let ptype = payload.get("type").and_then(|x| x.as_str()).unwrap_or("");
                if ptype == "message" {
                    let role = payload
                        .get("role")
                        .and_then(|x| x.as_str())
                        .unwrap_or("assistant");
                    let mut parts = Vec::new();
                    if let Some(arr) = payload.get("content").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                                parts.push(t.to_string());
                            }
                        }
                    }
                    let text =
                        sanitize_turn_text(&parts.join("\n"), redact, anonymize, MAX_TURN_TEXT_CHARS);
                    let turn_role = if role == "user" { "user" } else { "assistant" };
                    push_codex_text_turn(&mut turns, turn_role, ts, &cur_model, text);
                } else if ptype == "function_call" || ptype == "custom_tool_call" {
                    if let Some(name) = payload.get("name").and_then(|x| x.as_str()) {
                        if let Some(last) = turns.last_mut().filter(|t| t.role == "assistant") {
                            if !last.tools_called.iter().any(|x| x == name) {
                                last.tools_called.push(name.to_string());
                            }
                        } else {
                            turns.push(ReplayTurn {
                                turn_index: turns.len() + 1,
                                role: "assistant".into(),
                                timestamp: ts,
                                model: cur_model.clone(),
                                text: String::new(),
                                tools_called: vec![name.to_string()],
                                input_tokens: 0,
                                cache_read_tokens: 0,
                                cache_write_tokens: 0,
                                output_tokens: 0,
                                turn_cost_usd: 0.0,
                                cache_waste_tag: None,
                                cache_waste_usd: 0.0,
                                cache_waste_hint: None,
                            });
                        }
                    }
                }
            }
            "event_msg"
                if matches!(
                    payload.get("type").and_then(|x| x.as_str()),
                    Some("user_message" | "agent_message")
                ) =>
            {
                let ptype = payload.get("type").and_then(|x| x.as_str()).unwrap_or("");
                let role = if ptype == "user_message" {
                    "user"
                } else {
                    "assistant"
                };
                if let Some(raw_text) = payload
                    .get("message")
                    .or_else(|| payload.get("text"))
                    .and_then(|x| x.as_str())
                {
                    let text = sanitize_turn_text(raw_text, redact, anonymize, MAX_TURN_TEXT_CHARS);
                    push_codex_text_turn(&mut turns, role, ts, &cur_model, text);
                }
            }
            "event_msg"
                if payload.get("type").and_then(|x| x.as_str()) == Some("token_count") =>
            {
                if let Some(tu) = payload
                    .get("info")
                    .and_then(|i| i.get("total_token_usage"))
                {
                    let tot_inp = tu.get("input_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                    let tot_cr = tu
                        .get("cached_input_tokens")
                        .and_then(|n| n.as_u64())
                        .unwrap_or(0);
                    let tot_out =
                        tu.get("output_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                    if tot_inp < prev_total_inp
                        || tot_cr < prev_total_cr
                        || tot_out < prev_total_out
                    {
                        prev_total_inp = 0;
                        prev_total_cr = 0;
                        prev_total_out = 0;
                    }
                    let d_inp = tot_inp.saturating_sub(prev_total_inp);
                    let d_cr = tot_cr.saturating_sub(prev_total_cr);
                    let d_out = tot_out.saturating_sub(prev_total_out);
                    if d_inp > 0 || d_out > 0 || d_cr > 0 {
                        prev_total_inp = tot_inp;
                        prev_total_cr = tot_cr;
                        prev_total_out = tot_out;
                        let uncached = if d_inp >= d_cr { d_inp - d_cr } else { d_inp };
                        let rates = lookup_model_rates_with_config(
                            cur_model.as_deref().unwrap_or("gpt-5-codex"),
                            cfg,
                        );
                        let cost = (uncached as f64 * rates.input
                            + d_cr as f64
                                * if cfg.disable_cache_discount {
                                    rates.input
                                } else {
                                    rates.cache_read
                                }
                            + d_out as f64 * rates.output)
                            / 1_000_000.0;
                        if let Some(last) =
                            turns.iter_mut().rev().find(|t| t.role == "assistant")
                        {
                            last.input_tokens = last.input_tokens.saturating_add(uncached);
                            last.cache_read_tokens = last.cache_read_tokens.saturating_add(d_cr);
                            last.output_tokens = last.output_tokens.saturating_add(d_out);
                            last.turn_cost_usd += cost;
                        } else {
                            turns.push(ReplayTurn {
                                turn_index: turns.len() + 1,
                                role: "assistant".into(),
                                timestamp: ts.clone(),
                                model: cur_model.clone(),
                                text: String::new(),
                                tools_called: Vec::new(),
                                input_tokens: uncached,
                                cache_read_tokens: d_cr,
                                cache_write_tokens: 0,
                                output_tokens: d_out,
                                turn_cost_usd: cost,
                                cache_waste_tag: None,
                                cache_waste_usd: 0.0,
                                cache_waste_hint: None,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let (total_wasted_usd, cache_hit_pct) = annotate_turn_cache_waste(&mut turns, cfg);
    let total_cost_usd: f64 = turns.iter().map(|t| t.turn_cost_usd).sum();
    let total_turns = turns.len();
    let mut started_at = turns.first().and_then(|t| t.timestamp.clone());
    let mut ended_at = turns.last().and_then(|t| t.timestamp.clone());
    if turns.len() > max_turns {
        turns.truncate(max_turns);
    }
    if project.is_empty() {
        project = "unknown".into();
    } else if anonymize {
        project = anonymize_home_paths(&project);
    }
    let mut source_path = if anonymize {
        anonymize_home_paths(&path.display().to_string())
    } else {
        path.display().to_string()
    };
    let mut full_sid = format!("codex:{session_id}");
    if redact {
        redact_replay_metadata(
            &mut project,
            &mut source_path,
            &mut full_sid,
            &mut cur_model,
            &mut started_at,
            &mut ended_at,
            &mut turns,
        );
    }

    Ok(SessionReplayReport {
        session_id: full_sid,
        agent_id: "codex".into(),
        agent_name: "Codex CLI".into(),
        project,
        model: cur_model,
        started_at,
        ended_at,
        total_turns,
        total_cost_usd,
        total_wasted_usd,
        cache_hit_pct,
        redacted: redact,
        source_path,
        turns,
    })
}

fn replay_opencode_session(
    home: &Path,
    raw_sid: &str,
    redact: bool,
    anonymize: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) else {
        return Err(CageError::NotFound("未找到 OpenCode 数据库".into()));
    };
    let tables = sqlite_tables(&db_path);
    let sess_tbl = if tables.contains("session_v2") {
        "session_v2"
    } else {
        "session"
    };
    let msg_tbl = if tables.contains("message") {
        "message"
    } else {
        "session_message"
    };
    let sid = raw_sid.trim();
    if sid.is_empty() {
        return Err(CageError::NotFound("OpenCode 会话 ID 不能为空".into()));
    }
    let esc_sid = sid.replace('\'', "''");
    let sql = format!(
        "SELECT s.directory AS dir, \
         {OPENCODE_MSG_ROLE_EXPR} AS role, \
         substr({OPENCODE_MSG_TEXT_EXPR}, 1, 32001) AS content_text, \
         {OPENCODE_MSG_IS_ARRAY_EXPR} AS content_is_array, \
         m.time_created AS tc \
         FROM {sess_tbl} s JOIN {msg_tbl} m ON m.session_id = s.id \
         WHERE s.id = '{esc_sid}' ORDER BY m.time_created ASC LIMIT {};",
        max_turns.clamp(1, 300)
    );
    let rows = crate::cost::run_sqlite_json_checked(&db_path, &sql)
        .ok_or_else(|| CageError::Command("读取 OpenCode 会话失败".into()))?;
    if rows.is_empty() {
        return Err(CageError::NotFound(format!(
            "未找到 OpenCode 会话：{sid}"
        )));
    }
    let mut project = rows[0]
        .get("dir")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    if anonymize {
        project = anonymize_home_paths(&project);
    }
    let mut turns = Vec::new();
    for row in rows {
        let role = row
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("assistant");
        let raw_text = extract_opencode_row_text(&row, 32000, false);
        let text = sanitize_turn_text(&raw_text, redact, anonymize, MAX_TURN_TEXT_CHARS);
        if text.is_empty() {
            continue;
        }
        let ts = row
            .get("tc")
            .and_then(|v| v.as_i64())
            .and_then(DateTime::from_timestamp_millis)
            .map(|dt| dt.to_rfc3339());
        turns.push(ReplayTurn {
            turn_index: turns.len() + 1,
            role: if role == "user" {
                "user".into()
            } else {
                "assistant".into()
            },
            timestamp: ts,
            model: None,
            text,
            tools_called: Vec::new(),
            input_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            output_tokens: 0,
            turn_cost_usd: 0.0,
            cache_waste_tag: None,
            cache_waste_usd: 0.0,
            cache_waste_hint: None,
        });
    }
    let started_at = turns.first().and_then(|t| t.timestamp.clone());
    let ended_at = turns.last().and_then(|t| t.timestamp.clone());
    let mut source_path = if anonymize {
        anonymize_home_paths(&db_path.display().to_string())
    } else {
        db_path.display().to_string()
    };
    let mut full_sid = format!("opencode:{sid}");
    if redact {
        project = redact_secrets_in_text(&project);
        source_path = redact_secrets_in_text(&source_path);
        full_sid = redact_secrets_in_text(&full_sid);
    }
    Ok(SessionReplayReport {
        session_id: full_sid,
        agent_id: "opencode".into(),
        agent_name: "OpenCode".into(),
        project,
        model: None,
        started_at,
        ended_at,
        total_turns: turns.len(),
        total_cost_usd: 0.0,
        total_wasted_usd: 0.0,
        cache_hit_pct: 0,
        redacted: redact,
        source_path,
        turns,
    })
}

fn extract_gemini_content_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| {
                item.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| item.get("text").and_then(|t| t.as_str()).map(|s| s.to_string()))
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn replay_gemini_json(
    path: &Path,
    redact: bool,
    anonymize: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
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
                .unwrap_or("gemini")
                .to_string()
        });
    let mut project = v
        .get("cwd")
        .or_else(|| v.get("projectPath"))
        .or_else(|| v.get("projectHash"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("gemini")
        .to_string();
    if anonymize {
        project = anonymize_home_paths(&project);
    }

    let mut turns = Vec::new();
    let mut last_model: Option<String> = None;
    if let Some(msgs) = v.get("messages").and_then(|x| x.as_array()) {
        for m in msgs {
            let role_raw = m
                .get("type")
                .or_else(|| m.get("role"))
                .and_then(|x| x.as_str())
                .unwrap_or("assistant");
            let role = if role_raw.eq_ignore_ascii_case("user") {
                "user"
            } else {
                "assistant"
            };
            let raw_text = extract_gemini_content_text(m.get("content").or_else(|| m.get("parts")));
            let text = sanitize_turn_text(&raw_text, redact, anonymize, MAX_TURN_TEXT_CHARS);
            let mut tools_called = Vec::new();
            if let Some(tc) = m.get("toolCalls").and_then(|x| x.as_array()) {
                for call in tc {
                    if let Some(name) = call
                        .get("name")
                        .or_else(|| call.get("displayName"))
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        tools_called.push(name.to_string());
                    }
                }
            }
            if text.is_empty() && tools_called.is_empty() {
                continue;
            }
            let model = m
                .get("model")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            if model.is_some() {
                last_model = model.clone();
            }
            let ts = m
                .get("timestamp")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            turns.push(ReplayTurn {
                turn_index: turns.len() + 1,
                role: role.into(),
                timestamp: ts,
                model,
                text,
                tools_called,
                input_tokens: 0,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                output_tokens: 0,
                turn_cost_usd: 0.0,
                cache_waste_tag: None,
                cache_waste_usd: 0.0,
                cache_waste_hint: None,
            });
        }
    }

    let total_turns = turns.len();
    let mut started_at = turns.first().and_then(|t| t.timestamp.clone());
    let mut ended_at = turns.last().and_then(|t| t.timestamp.clone());
    if turns.len() > max_turns {
        turns.truncate(max_turns);
    }
    let mut source_path = if anonymize {
        anonymize_home_paths(&path.display().to_string())
    } else {
        path.display().to_string()
    };
    let mut full_sid = format!("gemini:{raw_id}");
    if redact {
        redact_replay_metadata(
            &mut project,
            &mut source_path,
            &mut full_sid,
            &mut last_model,
            &mut started_at,
            &mut ended_at,
            &mut turns,
        );
    }

    Ok(SessionReplayReport {
        session_id: full_sid,
        agent_id: "gemini".into(),
        agent_name: "Gemini CLI".into(),
        project,
        model: last_model,
        started_at,
        ended_at,
        total_turns,
        total_cost_usd: 0.0,
        total_wasted_usd: 0.0,
        cache_hit_pct: 0,
        redacted: redact,
        source_path,
        turns,
    })
}

fn push_cursor_turn(
    turns: &mut Vec<ReplayTurn>,
    item: &Value,
    redact: bool,
    anonymize: bool,
) {
    let role = match item.get("type").and_then(|v| v.as_i64()) {
        Some(1) => "user",
        Some(2) => "assistant",
        _ => {
            if item
                .get("role")
                .and_then(|v| v.as_str())
                .is_some_and(|r| r.eq_ignore_ascii_case("user"))
            {
                "user"
            } else {
                "assistant"
            }
        }
    };
    let raw_text = item
        .get("text")
        .or_else(|| item.get("rawText"))
        .or_else(|| item.get("content"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let text = sanitize_turn_text(raw_text, redact, anonymize, MAX_TURN_TEXT_CHARS);
    if text.is_empty() {
        return;
    }
    let ts = item
        .get("createdAt")
        .or_else(|| item.get("timestamp"))
        .and_then(|v| {
            v.as_i64()
                .and_then(DateTime::from_timestamp_millis)
                .map(|dt| dt.to_rfc3339())
                .or_else(|| v.as_str().map(|s| s.to_string()))
        });
    turns.push(ReplayTurn {
        turn_index: turns.len() + 1,
        role: role.into(),
        timestamp: ts,
        model: None,
        text,
        tools_called: Vec::new(),
        input_tokens: 0,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        output_tokens: 0,
        turn_cost_usd: 0.0,
        cache_waste_tag: None,
        cache_waste_usd: 0.0,
        cache_waste_hint: None,
    });
}

fn replay_cursor_session(
    home: &Path,
    raw_sid: &str,
    redact: bool,
    anonymize: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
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
        return Err(CageError::NotFound("Cursor 会话 ID 不能为空".into()));
    }
    let esc_sid = sid.replace('\'', "''");
    let sql = format!(
        "SELECT substr(CAST(value AS TEXT), 1, 2000001) AS val FROM cursorDiskKV WHERE key = 'composerData:{esc_sid}' LIMIT 1;"
    );
    let rows = crate::cost::run_sqlite_json_checked(&db_path, &sql)
        .ok_or_else(|| CageError::Command("读取 Cursor 会话失败".into()))?;
    if rows.is_empty() {
        return Err(CageError::NotFound(format!("未找到 Cursor 会话：{sid}")));
    }
    let val_str = trim_capped_sql_tail(
        rows[0].get("val").and_then(|v| v.as_str()).unwrap_or(""),
        2_000_000,
    );
    let parsed = serde_json::from_str::<Value>(val_str).ok();
    let mut project = parsed
        .as_ref()
        .and_then(|v| v.get("name").and_then(|s| s.as_str()))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Cursor Composer")
        .to_string();
    if anonymize {
        project = anonymize_home_paths(&project);
    }

    let mut turns = Vec::new();
    if let Some(conv) = parsed
        .as_ref()
        .and_then(|v| v.get("conversation"))
        .and_then(|v| v.as_array())
    {
        for item in conv.iter().take(max_turns.clamp(1, 300)) {
            push_cursor_turn(&mut turns, item, redact, anonymize);
        }
    }

    if turns.is_empty() {
        let like_sid = sid
            .replace('\'', "''")
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let bubble_sql = format!(
            "SELECT substr(CAST(value AS TEXT), 1, 32001) AS val FROM cursorDiskKV WHERE key LIKE 'bubbleId:{like_sid}:%' ESCAPE '\\' ORDER BY rowid ASC LIMIT {};",
            max_turns.clamp(1, 300)
        );
        if let Some(b_rows) = crate::cost::run_sqlite_json_checked(&db_path, &bubble_sql) {
            for brow in b_rows {
                let b_str = trim_capped_sql_tail(
                    brow.get("val").and_then(|v| v.as_str()).unwrap_or(""),
                    32000,
                );
                if let Ok(b_val) = serde_json::from_str::<Value>(b_str) {
                    push_cursor_turn(&mut turns, &b_val, redact, anonymize);
                }
            }
        }
    }

    let meta_ts = parsed
        .as_ref()
        .and_then(|v| v.get("lastUpdatedAt").or_else(|| v.get("createdAt")))
        .and_then(|n| n.as_i64())
        .and_then(DateTime::from_timestamp_millis)
        .map(|dt| dt.to_rfc3339());

    if turns.is_empty() {
        let fallback_raw = parsed
            .as_ref()
            .and_then(|v| {
                v.get("text")
                    .or_else(|| v.get("prompt"))
                    .or_else(|| v.get("name"))
                    .and_then(|s| s.as_str())
            })
            .unwrap_or(val_str);
        let fallback_text = sanitize_turn_text(fallback_raw, redact, anonymize, MAX_TURN_TEXT_CHARS);
        if !fallback_text.is_empty() {
            turns.push(ReplayTurn {
                turn_index: 1,
                role: "user".into(),
                timestamp: meta_ts.clone(),
                model: None,
                text: fallback_text,
                tools_called: Vec::new(),
                input_tokens: 0,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                output_tokens: 0,
                turn_cost_usd: 0.0,
                cache_waste_tag: None,
                cache_waste_usd: 0.0,
                cache_waste_hint: None,
            });
        }
    }

    let total_turns = turns.len();
    let mut started_at = turns.first().and_then(|t| t.timestamp.clone()).or(meta_ts.clone());
    let mut ended_at = turns.last().and_then(|t| t.timestamp.clone()).or(meta_ts);
    let mut model = None;
    let mut source_path = if anonymize {
        anonymize_home_paths(&db_path.display().to_string())
    } else {
        db_path.display().to_string()
    };
    let mut full_sid = format!("cursor:{sid}");
    if redact {
        redact_replay_metadata(
            &mut project,
            &mut source_path,
            &mut full_sid,
            &mut model,
            &mut started_at,
            &mut ended_at,
            &mut turns,
        );
    }

    Ok(SessionReplayReport {
        session_id: full_sid,
        agent_id: "cursor".into(),
        agent_name: "Cursor".into(),
        project,
        model,
        started_at,
        ended_at,
        total_turns,
        total_cost_usd: 0.0,
        total_wasted_usd: 0.0,
        cache_hit_pct: 0,
        redacted: redact,
        source_path,
        turns,
    })
}

/// Replay a session turn-by-turn with cost & cache-waste forensics.
/// `session_ref` may be a canonical ID (`claude:<id>`, `codex:<id>`, `gemini:<id>`,
/// `opencode:<id>`, `cursor:<id>`), a bare session UUID/prefix, or a direct transcript file path.
pub fn replay_session_transcript(
    session_ref: &str,
    redact: bool,
    anonymize_paths: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let cfg = load_config();
    replay_session_transcript_in(&home, &cfg, session_ref, redact, anonymize_paths, max_turns)
}

pub(super) fn is_confined_transcript_file(
    path: &Path,
    allowed_roots: &[(&'static str, PathBuf, PathBuf)],
) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    allowed_roots.iter().any(|(_, raw, canon)| {
        crate::system::confined_non_symlink_under(raw, path, false).is_some()
            || crate::system::confined_non_symlink_under(canon, path, false).is_some()
    })
}

pub(crate) fn replay_session_transcript_in(
    home: &Path,
    cfg: &CageConfig,
    session_ref: &str,
    redact: bool,
    anonymize_paths: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let trimmed = session_ref.trim();
    if trimmed.is_empty() {
        return Err(CageError::NotFound("请提供会话 ID 或转录文件路径".into()));
    }
    let limit = max_turns.clamp(1, 500);

    let allowed_roots: Vec<(&'static str, PathBuf, PathBuf)> = [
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

    let looks_like_path = Path::new(trimmed).is_absolute()
        || trimmed.starts_with("~/")
        || trimmed.starts_with("~\\")
        || trimmed.contains('/')
        || trimmed.contains('\\');
    if looks_like_path {
        if trimmed.contains("..") || trimmed.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("非法的会话文件路径".into()));
        }

        let resolved_pb: PathBuf = if let Some(rest) = trimmed
            .strip_prefix("~/")
            .or_else(|| trimmed.strip_prefix("~\\"))
        {
            home.join(rest)
        } else {
            PathBuf::from(trimmed)
        };
        let p = resolved_pb.as_path();
        if fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝读取符号链接会话文件：{trimmed}"
            )));
        }
        let canon = fs::canonicalize(p).map_err(|_| {
            CageError::SafetyBlocked(format!("拒绝读取未授权的会话文件路径：{trimmed}"))
        })?;
        if !canon.is_file() {
            return Err(CageError::NotFound(format!("会话文件不存在：{trimmed}")));
        }
        let Some((agent_id, _, _)) = allowed_roots.iter().find(|(_, raw, r_canon)| {
            crate::system::confined_non_symlink_under(raw, p, false).is_some()
                || crate::system::confined_non_symlink_under(r_canon, p, false).is_some()
        }) else {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝读取代理日志目录之外的文件：{trimmed}"
            )));
        };
        return match *agent_id {
            "codex" => replay_codex_jsonl(&canon, cfg, redact, anonymize_paths, limit),
            "gemini" => replay_gemini_json(&canon, redact, anonymize_paths, limit),
            _ => replay_claude_jsonl(&canon, cfg, redact, anonymize_paths, limit),
        };
    }

    if let Some(raw_sid) = trimmed.strip_prefix("opencode:") {
        let sid = raw_sid.trim();
        if sid.is_empty() {
            return Err(CageError::NotFound(format!(
                "会话 ID 不能为空：{trimmed}"
            )));
        }
        return replay_opencode_session(home, sid, redact, anonymize_paths, limit);
    }

    if let Some(raw_sid) = trimmed.strip_prefix("cursor:") {
        let sid = raw_sid.trim();
        if sid.is_empty() {
            return Err(CageError::NotFound(format!(
                "会话 ID 不能为空：{trimmed}"
            )));
        }
        return replay_cursor_session(home, sid, redact, anonymize_paths, limit);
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
    if needle.is_empty() {
        return Err(CageError::NotFound(format!(
            "会话 ID 不能为空：{trimmed}"
        )));
    }
    let files = collect_transcript_files(home, hint_agent, None);
    if let Some(cand) = find_matching_transcript_candidate(&files, &allowed_roots, needle) {
        return match cand.agent_id {
            "codex" => replay_codex_jsonl(&cand.path, cfg, redact, anonymize_paths, limit),
            "gemini" => replay_gemini_json(&cand.path, redact, anonymize_paths, limit),
            _ => replay_claude_jsonl(&cand.path, cfg, redact, anonymize_paths, limit),
        };
    }

    if hint_agent.is_none() {
        if let Ok(rep) = replay_opencode_session(home, needle, redact, anonymize_paths, limit) {
            return Ok(rep);
        }
        if let Ok(rep) = replay_cursor_session(home, needle, redact, anonymize_paths, limit) {
            return Ok(rep);
        }
    }

    Err(CageError::NotFound(format!(
        "未找到匹配的会话记录：{trimmed}"
    )))
}

