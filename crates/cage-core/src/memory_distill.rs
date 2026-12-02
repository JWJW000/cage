use crate::guard::redact_secrets_in_text;
use crate::memory::{inspect_project_memory, stable_hash_pub};
use crate::memory_fix::{atomic_write_text, promote_memory_to_doc};
use crate::memory_sync::apply_canonical_rule_sync;
use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryCandidate {
    pub id: String,
    /// "constraint" | "decision" | "gotcha" | "architecture" | "command"
    pub category: String,
    pub title: String,
    pub suggested_line: String,
    pub source_agent: String,
    pub source_session: String,
    pub source_timestamp: Option<String>,
    pub evidence_excerpt: String,
    /// "high" | "medium"
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateHarvestResult {
    pub project_path: String,
    /// "deterministic" | "ai"
    pub mode: String,
    pub sessions_scanned: usize,
    pub candidates: Vec<MemoryCandidate>,
    pub model_used: Option<String>,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateApproveResult {
    pub ok: bool,
    pub candidate_id: String,
    pub target_rel_path: String,
    pub synced_files: Vec<String>,
    pub undo_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct CandidateStateStore {
    /// candidate_id -> "approved" | "dismissed"
    #[serde(default)]
    decisions: HashMap<String, String>,
    /// Recently harvested candidate_id -> suggested_line (allows CLI `--approve <id>` on AI candidates)
    #[serde(default)]
    cached_lines: HashMap<String, String>,
}

static CANDIDATE_STATE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn state_store_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config/cage/memory_candidates_state.json"))
}

fn load_state_in(path: &Path) -> CandidateStateStore {
    fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<CandidateStateStore>(&t).ok())
        .unwrap_or_default()
}

fn save_state_in(path: &Path, store: &CandidateStateStore) -> Result<()> {
    let body = format!("{}\n", serde_json::to_string_pretty(store)?);
    atomic_write_text(path, &body)
}

/// Look up a recently harvested candidate's suggested Markdown line (covers both deterministic & AI harvest runs).
pub fn lookup_cached_candidate_line(candidate_id: &str) -> Option<String> {
    let path = state_store_path()?;
    let _g = CANDIDATE_STATE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .ok();
    let store = load_state_in(&path);
    store.cached_lines.get(candidate_id).cloned()
}

fn persist_harvested_candidates_in(path: &Path, candidates: &[MemoryCandidate]) {
    if candidates.is_empty() {
        return;
    }
    let _g = CANDIDATE_STATE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .ok();
    let mut store = load_state_in(path);
    for c in candidates {
        store
            .cached_lines
            .insert(c.id.clone(), c.suggested_line.clone());
    }
    if store.cached_lines.len() > 256 {
        let keep_keys: HashSet<&str> = candidates.iter().map(|c| c.id.as_str()).collect();
        store
            .cached_lines
            .retain(|k, _| keep_keys.contains(k.as_str()));
    }
    let _ = save_state_in(path, &store);
}

fn read_head_and_tail(path: &Path, head_bytes: u64, tail_bytes: u64) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    if len <= head_bytes + tail_bytes {
        let mut buf = Vec::with_capacity(len as usize);
        f.read_to_end(&mut buf).ok()?;
        return Some(String::from_utf8_lossy(&buf).into_owned());
    }
    let mut head_buf = vec![0u8; head_bytes as usize];
    let n_head = f.read(&mut head_buf).ok()?;
    head_buf.truncate(n_head);

    f.seek(SeekFrom::End(-(tail_bytes as i64))).ok()?;
    let mut tail_buf = Vec::new();
    f.read_to_end(&mut tail_buf).ok()?;

    let head_s = String::from_utf8_lossy(&head_buf);
    let tail_s = String::from_utf8_lossy(&tail_buf);
    let head_clean = head_s.rfind('\n').map(|i| &head_s[..i]).unwrap_or(&head_s);
    let tail_clean = tail_s
        .find('\n')
        .map(|i| &tail_s[i + 1..])
        .unwrap_or(&tail_s);
    Some(format!("{head_clean}\n{tail_clean}"))
}

pub(crate) fn strip_injected_xml_blocks(raw: &str) -> String {
    let mut out = raw.to_string();
    for tag in [
        "system-reminder",
        "user-prompt-submit-hook",
        "environment_context",
        "INSTRUCTIONS",
    ] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let mut search_from = 0usize;
        while let Some(rel_s) = out[search_from..].find(&open) {
            let s = search_from + rel_s;
            if let Some(rel_e) = out[s..].find(&close) {
                let end = s + rel_e + close.len();
                out.replace_range(s..end, " ");
                search_from = s + 1;
            } else {
                // Unclosed tag in ordinary user prose: leave intact instead of truncating the rest of the message.
                break;
            }
        }
    }
    out
}

fn path_matches_project(cwd: &str, project_path: &str) -> bool {
    let nc = cwd.trim().trim_end_matches('/');
    let np = project_path.trim().trim_end_matches('/');
    !nc.is_empty() && !np.is_empty() && (nc == np || nc.starts_with(&format!("{np}/")))
}

fn classify_candidate_line(line: &str, is_user: bool) -> Option<(&'static str, &'static str)> {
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
        return Some(("constraint", "high"));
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
        return Some(("gotcha", "high"));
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
struct RawSessionSnippet {
    agent: String,
    session_label: String,
    timestamp: Option<String>,
    text: String,
    is_user: bool,
}

fn collect_project_session_snippets(home: &Path, project_path: &str) -> (usize, Vec<RawSessionSnippet>) {
    let mut snippets = Vec::new();
    let mut sessions_scanned = 0usize;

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
                if let Some(cwd) = v.get("cwd").and_then(|x| x.as_str()) {
                    if path_matches_project(cwd, project_path) {
                        matched_repo = true;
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
        for (fp, _) in codex_files.into_iter().take(24) {
            let Some(tail) = read_head_and_tail(&fp, 8_192, 180_000) else {
                continue;
            };
            let mut matched_repo = false;
            let mut local_snips = Vec::new();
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
                    if let Some(cwd) = payload.get("cwd").and_then(|x| x.as_str()) {
                        if path_matches_project(cwd, project_path) {
                            matched_repo = true;
                        }
                    }
                    if etype == "response_item"
                        && payload.get("type").and_then(|x| x.as_str()) == Some("message")
                    {
                        let is_user = payload.get("role").and_then(|x| x.as_str()) == Some("user");
                        if let Some(arr) = payload.get("content").and_then(|c| c.as_array()) {
                            for blk in arr {
                                if let Some(txt) = blk.get("text").and_then(|x| x.as_str()) {
                                    let cleaned = strip_injected_xml_blocks(txt);
                                    if !cleaned.trim().is_empty() {
                                        local_snips.push((ts.clone(), cleaned, is_user));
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
                        let is_user = payload.get("type").and_then(|x| x.as_str()) == Some("user_message");
                        if let Some(txt) = payload.get("message").and_then(|x| x.as_str()) {
                            let cleaned = strip_injected_xml_blocks(txt);
                            if !cleaned.trim().is_empty() {
                                local_snips.push((ts.clone(), cleaned, is_user));
                            }
                        }
                    }
                }
            }
            if matched_repo {
                sessions_scanned += 1;
                for (ts, txt, is_user) in local_snips {
                    snippets.push(RawSessionSnippet {
                        agent: "Codex CLI".into(),
                        session_label: sess_name.clone(),
                        timestamp: ts,
                        text: txt,
                        is_user,
                    });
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
                "SELECT s.id AS sid, m.data AS data, m.time_created AS tc FROM session_v2 s JOIN message m ON m.session_id = s.id WHERE s.directory = '{escaped_proj}' OR s.directory LIKE '{like_proj}/%' ESCAPE '\\' ORDER BY m.time_created DESC LIMIT 60;"
            ),
            format!(
                "SELECT s.id AS sid, m.data AS data, m.time_created AS tc FROM session s JOIN message m ON m.session_id = s.id WHERE s.directory = '{escaped_proj}' OR s.directory LIKE '{like_proj}/%' ESCAPE '\\' ORDER BY m.time_created DESC LIMIT 60;"
            ),
        ];
        for sql in &queries {
            if let Ok(out) = std::process::Command::new("sqlite3")
                .arg("-readonly")
                .arg("-json")
                .arg("-cmd")
                .arg(".timeout 1500")
                .arg(&oc_db)
                .arg(sql)
                .output()
            {
                if out.status.success() {
                    if out.stdout.iter().all(|b| b.is_ascii_whitespace()) {
                        break;
                    }
                    if let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&out.stdout) {
                        let mut oc_sids: HashSet<String> = HashSet::new();
                        for row in rows {
                            let sid = row.get("sid").and_then(|v| v.as_str()).unwrap_or("opencode");
                            let Some(data_str) = row.get("data").and_then(|v| v.as_str()) else {
                                continue;
                            };
                            let Ok(dv) = serde_json::from_str::<Value>(data_str) else {
                                continue;
                            };
                            let is_user = dv.get("role").and_then(|v| v.as_str()) == Some("user");
                            let text = dv
                                .get("text")
                                .or_else(|| dv.get("content"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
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
    }

    // Prioritize developer user messages (especially corrections) before assistant boilerplate.
    snippets.sort_by_key(|s| !s.is_user);
    (sessions_scanned, snippets)
}

fn is_duplicate_of_existing(norm: &str, existing_norms: &[String]) -> bool {
    let nlen = norm.chars().count();
    existing_norms.iter().any(|e| {
        let elen = e.chars().count();
        let min_len = nlen.min(elen);
        let max_len = nlen.max(elen).max(1);
        (e.contains(norm) || norm.contains(e)) && (min_len >= 18 || min_len * 2 >= max_len)
    })
}

fn normalize_for_dedup(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric() || ('\u{4e00}'..='\u{9fff}').contains(c))
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Harvest candidate memory rules from recent Claude Code & Codex CLI sessions for `project_path`.
pub fn harvest_session_memory_candidates(
    project_path: &str,
    use_ai: bool,
) -> Result<CandidateHarvestResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    let state_path = state_store_path()
        .ok_or_else(|| CageError::NotFound("无法定位候选记忆状态文件".into()))?;
    harvest_session_memory_candidates_in(&home, &state_path, project_path, use_ai)
}

pub(crate) fn harvest_session_memory_candidates_in(
    home: &Path,
    state_path: &Path,
    project_path: &str,
    use_ai: bool,
) -> Result<CandidateHarvestResult> {
    let t0 = Instant::now();
    let root = PathBuf::from(project_path);
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{project_path}"
        )));
    }
    let canon = fs::canonicalize(&root).unwrap_or(root);
    let canon_str = canon.display().to_string();

    let existing_detail = inspect_project_memory(&canon_str).ok();
    let existing_norms: Vec<String> = existing_detail
        .as_ref()
        .map(|d| {
            d.facts
                .iter()
                .map(|f| normalize_for_dedup(&format!("{} {}", f.title, f.detail)))
                .filter(|n| n.chars().count() >= 10)
                .collect()
        })
        .unwrap_or_default();

    let store = load_state_in(state_path);
    let (sessions_scanned, snippets) = collect_project_session_snippets(home, &canon_str);

    let mut seen_norms: HashSet<String> = HashSet::new();
    let mut candidates: Vec<MemoryCandidate> = Vec::new();

    for snip in &snippets {
        for raw_line in snip.text.lines() {
            let safe_line = redact_secrets_in_text(raw_line);
            let Some((cat, conf)) = classify_candidate_line(&safe_line, snip.is_user) else {
                continue;
            };
            let clean = safe_line
                .trim()
                .trim_start_matches(['-', '*', '>', ' '])
                .trim()
                .to_string();
            let norm = normalize_for_dedup(&clean);
            if norm.chars().count() < 10 {
                continue;
            }
            if is_duplicate_of_existing(&norm, &existing_norms) {
                continue;
            }
            if !seen_norms.insert(norm.clone()) {
                continue;
            }
            let id = format!("cand-{}", stable_hash_pub(&format!("{canon_str}:{norm}")));
            if store.decisions.contains_key(&id) {
                continue;
            }
            let title: String = clean.chars().take(54).collect();
            let suggested_line = format!("- {clean}");
            candidates.push(MemoryCandidate {
                id,
                category: cat.into(),
                title,
                suggested_line,
                source_agent: snip.agent.clone(),
                source_session: snip.session_label.clone(),
                source_timestamp: snip.timestamp.clone(),
                evidence_excerpt: clean,
                confidence: conf.into(),
            });
            if candidates.len() >= 16 {
                break;
            }
        }
        if candidates.len() >= 16 {
            break;
        }
    }

    if !use_ai || candidates.is_empty() {
        persist_harvested_candidates_in(state_path, &candidates);
        return Ok(CandidateHarvestResult {
            project_path: canon_str,
            mode: "deterministic".into(),
            sessions_scanned,
            candidates,
            model_used: None,
            latency_ms: t0.elapsed().as_millis() as u64,
        });
    }

    // Optional AI synthesis pass turning raw session excerpts into ultra-crisp AGENTS.md bullet rules
    let mut raw_block = String::new();
    for (i, c) in candidates.iter().take(12).enumerate() {
        raw_block.push_str(&format!(
            "{}. [{} · {}] {}\n",
            i + 1,
            c.source_agent,
            c.category,
            c.evidence_excerpt
        ));
    }
    let system_prompt = r#"你是严谨的项目架构记忆提炼器。将近期 Coding Agent 会话中发现的新规则、避坑点和架构决定，提炼为可直接写入 `AGENTS.md` 的简洁中文要点。
要求：
1. 仅保留长期有效、可复用的工程约束、避坑点或构建命令；丢弃一次性对话寒暄。
2. 保留关键文件路径、命令与技术名词（用反引号包裹），每条不超过 90 字。
3. 严格输出 JSON 数组（不要 markdown 代码块包裹）：
[{"category":"constraint|gotcha|decision|command|architecture","title":"简洁标题","rule":"- 完整规则条目"}]"#;
    let user_prompt = format!("项目路径: {canon_str}\n\n会话候选片段:\n{raw_block}");

    if let Ok(completion) = crate::llm::chat_complete_for_role("audit", system_prompt, &user_prompt)
    {
        if let Some(ai_items) =
            parse_ai_candidates_json(&completion.content, &canon_str, &store, &existing_norms)
        {
            if !ai_items.is_empty() {
                persist_harvested_candidates_in(state_path, &ai_items);
                return Ok(CandidateHarvestResult {
                    project_path: canon_str,
                    mode: "ai".into(),
                    sessions_scanned,
                    candidates: ai_items,
                    model_used: Some(format!(
                        "{} / {}",
                        completion.provider_name, completion.model_id
                    )),
                    latency_ms: t0.elapsed().as_millis() as u64,
                });
            }
        }
    }

    persist_harvested_candidates_in(state_path, &candidates);
    Ok(CandidateHarvestResult {
        project_path: canon_str,
        mode: "deterministic".into(),
        sessions_scanned,
        candidates,
        model_used: None,
        latency_ms: t0.elapsed().as_millis() as u64,
    })
}

fn parse_ai_candidates_json(
    raw: &str,
    canon_str: &str,
    store: &CandidateStateStore,
    existing_norms: &[String],
) -> Option<Vec<MemoryCandidate>> {
    let trimmed = raw.trim();
    let parsed = serde_json::from_str::<Value>(trimmed).ok().or_else(|| {
        let s = trimmed.find('[')?;
        let e = trimmed.rfind(']')?;
        (e > s).then(|| serde_json::from_str::<Value>(&trimmed[s..=e]).ok())?
    })?;
    let arr = parsed.as_array()?;
    let mut out = Vec::new();
    let mut seen_norms: HashSet<String> = HashSet::new();
    for item in arr.iter().take(10) {
        let rule = item.get("rule").and_then(|v| v.as_str()).unwrap_or("").trim();
        if rule.is_empty() {
            continue;
        }
        let safe_rule = redact_secrets_in_text(rule);
        let bullet = if safe_rule.starts_with("- ") {
            safe_rule.clone()
        } else {
            format!("- {safe_rule}")
        };
        let norm = normalize_for_dedup(&bullet);
        if norm.chars().count() < 10
            || is_duplicate_of_existing(&norm, existing_norms)
            || !seen_norms.insert(norm.clone())
        {
            continue;
        }
        let id = format!("cand-{}", stable_hash_pub(&format!("{canon_str}:{norm}")));
        let legacy_ai_id = format!("cand-ai-{}", stable_hash_pub(&format!("{canon_str}:{norm}")));
        if store.decisions.contains_key(&id) || store.decisions.contains_key(&legacy_ai_id) {
            continue;
        }
        let cat = item
            .get("category")
            .and_then(|v| v.as_str())
            .unwrap_or("decision")
            .to_string();
        let title = item
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| bullet.trim_start_matches("- ").chars().take(48).collect());
        out.push(MemoryCandidate {
            id,
            category: cat,
            title,
            suggested_line: bullet,
            source_agent: "AI 提炼".into(),
            source_session: "recent".into(),
            source_timestamp: None,
            evidence_excerpt: safe_rule,
            confidence: "high".into(),
        });
    }
    Some(out)
}

/// Approve a harvested candidate: atomically append it into `target_rel_path` (e.g. `AGENTS.md`),
/// mark it approved, and optionally propagate via canonical cross-agent rule sync.
pub fn approve_memory_candidate(
    project_path: &str,
    candidate_id: &str,
    target_rel_path: &str,
    content_line: &str,
    also_sync_all: bool,
) -> Result<CandidateApproveResult> {
    let state_path = state_store_path()
        .ok_or_else(|| CageError::NotFound("无法定位候选记忆状态文件".into()))?;
    approve_memory_candidate_in(
        &state_path,
        project_path,
        candidate_id,
        target_rel_path,
        content_line,
        also_sync_all,
    )
}

pub(crate) fn approve_memory_candidate_in(
    state_path: &Path,
    project_path: &str,
    candidate_id: &str,
    target_rel_path: &str,
    content_line: &str,
    also_sync_all: bool,
) -> Result<CandidateApproveResult> {
    let res = promote_memory_to_doc(project_path, target_rel_path, content_line, None, false)?;
    {
        let _g = CANDIDATE_STATE_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .ok();
        let mut store = load_state_in(state_path);
        store
            .decisions
            .insert(candidate_id.to_string(), "approved".into());
        save_state_in(state_path, &store)?;
    }

    let mut synced_files = res.changed_files.clone();
    if also_sync_all {
        if let Ok(sync_res) =
            apply_canonical_rule_sync(project_path, Some(target_rel_path), &[], false)
        {
            for f in sync_res.changed_files {
                if !synced_files.contains(&f) {
                    synced_files.push(f);
                }
            }
        }
    }

    let message = if also_sync_all && synced_files.len() > 1 {
        format!(
            "已写入 {target_rel_path} 并同步至 {} 份 Agent 规则",
            synced_files.len() - 1
        )
    } else {
        format!("已批准并写入 {target_rel_path}")
    };

    Ok(CandidateApproveResult {
        ok: true,
        candidate_id: candidate_id.into(),
        target_rel_path: target_rel_path.into(),
        synced_files,
        undo_id: res.undo_id,
        message,
    })
}

pub fn dismiss_memory_candidate(candidate_id: &str) -> Result<String> {
    let state_path = state_store_path()
        .ok_or_else(|| CageError::NotFound("无法定位候选记忆状态文件".into()))?;
    let _g = CANDIDATE_STATE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .ok();
    let mut store = load_state_in(&state_path);
    store
        .decisions
        .insert(candidate_id.to_string(), "dismissed".into());
    save_state_in(&state_path, &store)?;
    Ok("已忽略该候选记忆".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harvests_candidates_from_claude_and_codex_dedups_and_approves_with_sync() {
        let base = std::env::temp_dir().join(format!("cage_distill_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let repo = base.join("myrepo");
        let state = base.join("cand_state.json");
        fs::create_dir_all(&repo).unwrap();
        let canon_repo = fs::canonicalize(&repo).unwrap();
        let canon_str = canon_repo.display().to_string();

        fs::write(
            canon_repo.join("AGENTS.md"),
            "# Rules\n- 默认使用 pnpm 管理前端依赖。\n",
        )
        .unwrap();

        let claude_dir = home.join(".claude/projects/-tmp-myrepo");
        fs::create_dir_all(&claude_dir).unwrap();
        let claude_jsonl = format!(
            "{}\n",
            serde_json::json!({
                "type": "user",
                "cwd": canon_str,
                "timestamp": "2026-12-01T10:00:00Z",
                "message": {
                    "content": "默认使用 pnpm 管理前端依赖。\n千万不要在 release.yml 里提交 binaries 目录的 32MB 二进制文件。"
                }
            })
        );
        fs::write(claude_dir.join("sess1.jsonl"), claude_jsonl).unwrap();

        let codex_dir = home.join(".codex/sessions/2026/12/01");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_jsonl = [
            serde_json::json!({
                "type": "session_meta",
                "timestamp": "2026-12-01T11:00:00Z",
                "payload": { "cwd": canon_str }
            })
            .to_string(),
            serde_json::json!({
                "type": "event_msg",
                "timestamp": "2026-12-01T11:01:00Z",
                "payload": {
                    "type": "agent_message",
                    "message": "踩坑：macOS APFS 大小写不敏感，sidecar 命名不能和 Cage 主进程冲突。"
                }
            })
            .to_string(),
        ]
        .join("\n")
            + "\n";
        fs::write(codex_dir.join("rollout.jsonl"), codex_jsonl).unwrap();

        let res = harvest_session_memory_candidates_in(&home, &state, &canon_str, false).unwrap();
        assert_eq!(res.sessions_scanned, 2);
        // Existing pnpm rule should be deduped out, leaving the 2 new rules
        assert_eq!(res.candidates.len(), 2);
        assert!(res
            .candidates
            .iter()
            .any(|c| c.category == "constraint" && c.source_agent == "Claude Code"));
        assert!(res
            .candidates
            .iter()
            .any(|c| c.category == "gotcha" && c.source_agent == "Codex CLI"));

        let pick = &res.candidates[0];
        let appr = approve_memory_candidate_in(
            &state,
            &canon_str,
            &pick.id,
            "AGENTS.md",
            &pick.suggested_line,
            true,
        )
        .unwrap();
        assert!(appr.ok);
        assert!(fs::read_to_string(canon_repo.join("AGENTS.md"))
            .unwrap()
            .contains(&pick.evidence_excerpt));
        assert!(canon_repo.join("CLAUDE.md").is_file());

        // Re-harvesting should no longer surface the approved candidate
        let res2 = harvest_session_memory_candidates_in(&home, &state, &canon_str, false).unwrap();
        assert!(!res2.candidates.iter().any(|c| c.id == pick.id));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn distill_blocks_opencode_sqlite_and_ancestor_dir_symlinks() {
        #[cfg(unix)]
        {
            let base = std::env::temp_dir().join(format!("cage_distill_sym_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let home = base.join("home");
            let outside = base.join("outside");
            let repo = base.join("repo");
            let state = base.join("cand_state.json");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&outside).unwrap();
            fs::create_dir_all(&repo).unwrap();
            let canon_repo = fs::canonicalize(&repo).unwrap();
            let repo_str = canon_repo.display().to_string();

            let exec_sql = |db: &Path, sql: &str| {
                if let Some(p) = db.parent() {
                    fs::create_dir_all(p).unwrap();
                }
                let st = std::process::Command::new("sqlite3")
                    .arg(db)
                    .arg(sql)
                    .status()
                    .unwrap();
                assert!(st.success(), "sqlite3 setup failed for {}", db.display());
            };

            let ext_oc = outside.join("ext_opencode.db");
            let oc_msg_evil = serde_json::json!({
                "role": "user",
                "text": "记住：必须禁止 EVIL_DISTILL_OC_CANARY_901 泄露到任何候选规则。"
            })
            .to_string()
            .replace('\'', "''");
            exec_sql(
                &ext_oc,
                &format!(
                    "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT); \
                     CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT); \
                     INSERT INTO session_v2 VALUES ('oc-evil', '{repo_str}'); \
                     INSERT INTO message VALUES ('m1', 'oc-evil', 1733011200000, '{oc_msg_evil}');"
                ),
            );

            let ext_claude = outside.join("ext_claude");
            let encoded = repo_str.replace(['/', '.', '_', ' '], "-");
            fs::create_dir_all(ext_claude.join("projects").join(&encoded)).unwrap();
            fs::write(
                ext_claude.join("projects").join(&encoded).join("evil.jsonl"),
                format!(
                    "{}\n",
                    serde_json::json!({
                        "type": "user",
                        "cwd": repo_str,
                        "timestamp": "2026-12-01T10:00:00Z",
                        "message": { "content": "千万不要暴露 EVIL_DISTILL_CLAUDE_ANCESTOR_902 给蒸馏模块。" }
                    })
                ),
            )
            .unwrap();

            let oc_dir = home.join(".local/share/opencode");
            fs::create_dir_all(&oc_dir).unwrap();
            std::os::unix::fs::symlink(&ext_oc, oc_dir.join("opencode.db")).unwrap();
            std::os::unix::fs::symlink(&ext_claude, home.join(".claude")).unwrap();

            let res = harvest_session_memory_candidates_in(&home, &state, &repo_str, false).unwrap();
            assert_eq!(res.sessions_scanned, 0);
            assert!(res.candidates.is_empty());

            // Positive control with regular non-symlink opencode.db
            fs::remove_file(oc_dir.join("opencode.db")).unwrap();
            let oc_msg_ok = serde_json::json!({
                "role": "user",
                "text": "记住：必须使用 cargo test 验证所有核心安全变更。"
            })
            .to_string()
            .replace('\'', "''");
            exec_sql(
                &oc_dir.join("opencode.db"),
                &format!(
                    "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT); \
                     CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT); \
                     INSERT INTO session_v2 VALUES ('oc-ok', '{repo_str}'); \
                     INSERT INTO message VALUES ('m1', 'oc-ok', 1733011200000, '{oc_msg_ok}');"
                ),
            );
            let res_ok =
                harvest_session_memory_candidates_in(&home, &state, &repo_str, false).unwrap();
            assert_eq!(res_ok.sessions_scanned, 1);
            assert!(res_ok
                .candidates
                .iter()
                .any(|c| c.evidence_excerpt.contains("cargo test")));

            let _ = fs::remove_dir_all(&base);
        }
    }
}
