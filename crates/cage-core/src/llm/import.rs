use super::http::sanitize_http_url;
use super::importers::{
    probe_local_engines_source, read_alma_db, read_cc_switch, read_claude_settings,
    read_codex_config, read_env_vars_source, read_magpie_providers, read_opencode_source,
};
use super::{
    canonical_url_origin, host_of, mask_api_key, redact_url_credentials,
    validate_api_key_env_reference,
};
use crate::config::{CageConfig, LlmHeader, LlmProviderConfig};
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

pub(super) const MAX_IMPORT_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SQLITE_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const SQLITE_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportCandidate {
    pub ref_id: String,
    pub from: String,
    pub name: String,
    pub preset: String,
    pub protocol: String,
    pub base_url: String,
    /// Masked key preview (`sk-••••4a2f` or `$ENV_VAR`); raw key NEVER sent to UI!
    pub key_hint: String,
    pub has_key: bool,
    pub models: Vec<String>,
    /// "new" | "same" | "conflict"
    pub status: String,
    pub existing_name: Option<String>,
    pub off_reason: Option<String>,
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportSource {
    pub id: String,
    pub name: String,
    pub path: String,
    pub found: bool,
    pub error: Option<String>,
    pub items: Vec<LocalImportCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportPick {
    pub source_id: String,
    pub ref_id: String,
    /// "add" | "replace"
    #[serde(default = "default_pick_mode")]
    pub mode: String,
}

fn default_pick_mode() -> String {
    "add".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportResult {
    pub imported_count: usize,
    pub skipped_count: usize,
    pub added_names: Vec<String>,
    pub config: CageConfig,
}

#[derive(Debug, Clone)]
pub(super) struct RawImportEntry {
    pub(super) ref_id: String,
    pub(super) from: String,
    pub(super) provider: LlmProviderConfig,
    pub(super) off_reason: Option<String>,
    pub(super) skip_reason: Option<String>,
}

pub(super) struct RawImportSource {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) path: String,
    pub(super) found: bool,
    pub(super) error: Option<String>,
    pub(super) entries: Vec<RawImportEntry>,
}

/// Discover LLM providers from local AI tools (Magpie, Alma, CC Switch, Claude Code,
/// Codex, OpenCode, Ollama/LM Studio, and Env Vars) strictly read-only with masked keys.
pub fn discover_local_sources(cfg: &CageConfig) -> Vec<LocalImportSource> {
    let raw_sources = scan_all_local_sources_raw();
    let have = &cfg.llm_hub.providers;

    raw_sources
        .into_iter()
        .map(|src| {
            let mut items: Vec<LocalImportCandidate> = src
                .entries
                .into_iter()
                .map(|e| to_masked_candidate(&e, have))
                .collect();
            items.sort_by_key(|it| {
                if it.skip_reason.is_some() {
                    4u8
                } else if it.status == "same" {
                    3
                } else if it.off_reason.is_some() {
                    2
                } else if it.status == "conflict" {
                    1
                } else {
                    0
                }
            });
            LocalImportSource {
                id: src.id,
                name: src.name,
                path: src.path,
                found: src.found,
                error: src.error,
                items,
            }
        })
        .collect()
}

/// Safely import user-selected local provider refs by re-reading local sources inside Rust
/// (raw API keys never transit through WebView IPC) and saving atomically to 0600 `config.json`.
pub fn import_local_sources(picks: &[LocalImportPick]) -> Result<LocalImportResult> {
    let raw_sources = scan_all_local_sources_raw();
    let mut by_key: HashMap<(String, String), RawImportEntry> = HashMap::new();
    for src in raw_sources {
        for e in src.entries {
            by_key.insert((src.id.clone(), e.ref_id.clone()), e);
        }
    }

    crate::config::update_config_atomic_with(|cfg| {
        let mut imported_count = 0usize;
        let mut skipped_count = 0usize;
        let mut added_names = Vec::new();

        for pk in picks {
            let Some(entry) = by_key.get(&(pk.source_id.clone(), pk.ref_id.clone())) else {
                skipped_count += 1;
                continue;
            };
            if entry.skip_reason.is_some() {
                skipped_count += 1;
                continue;
            }
            if validate_api_key_env_reference(&entry.provider.api_key).is_err()
                || sanitize_http_url(&entry.provider.base_url).is_err()
            {
                skipped_count += 1;
                continue;
            }
            let mut p = entry.provider.clone();
            p.source_tag = format!("import:{}", pk.source_id);

            if cfg
                .llm_hub
                .providers
                .iter()
                .any(|h| same_provider_identity(h, &p))
            {
                skipped_count += 1;
                continue;
            }

            if pk.mode == "replace" {
                if let Some(pos) = cfg
                    .llm_hub
                    .providers
                    .iter()
                    .position(|h| {
                        h.id.eq_ignore_ascii_case(&p.id)
                            || h.name.eq_ignore_ascii_case(&p.name)
                    })
                {
                    let keep_id = cfg.llm_hub.providers[pos].id.clone();
                    p.id = keep_id;
                    added_names.push(p.name.clone());
                    cfg.llm_hub.providers[pos] = p;
                    imported_count += 1;
                    continue;
                }
            }

            p.id = unique_provider_id(&p.id, &cfg.llm_hub.providers);
            p.name = unique_provider_name(&p.name, &cfg.llm_hub.providers);
            added_names.push(p.name.clone());
            cfg.llm_hub.providers.push(p);
            imported_count += 1;
        }

        cfg.normalize_llm_hub_fields();
        if imported_count > 0 {
            let validated = crate::config::validate_and_normalize_config(cfg)?;
            *cfg = validated;
        }
        let res = LocalImportResult {
            imported_count,
            skipped_count,
            added_names,
            config: cfg.masked_for_output(),
        };
        Ok((imported_count > 0, res))
    })
}

fn to_masked_candidate(e: &RawImportEntry, have: &[LlmProviderConfig]) -> LocalImportCandidate {
    let mut status = "new".to_string();
    let mut existing_name = None;

    if e.skip_reason.is_none() {
        for h in have {
            if same_provider_identity(h, &e.provider) {
                status = "same".into();
                existing_name = Some(h.name.clone());
                break;
            }
            if h.id.eq_ignore_ascii_case(&e.provider.id)
                || h.name.eq_ignore_ascii_case(&e.provider.name)
            {
                status = "conflict".into();
                existing_name = Some(h.name.clone());
            }
        }
    }

    LocalImportCandidate {
        ref_id: e.ref_id.clone(),
        from: e.from.clone(),
        name: e.provider.name.clone(),
        preset: e.provider.preset.clone(),
        protocol: e.provider.protocol.clone(),
        base_url: redact_url_credentials(&e.provider.base_url),
        key_hint: mask_api_key(&e.provider.api_key),
        has_key: !e.provider.api_key.trim().is_empty(),
        models: e.provider.models.iter().map(|m| m.id.clone()).collect(),
        status,
        existing_name,
        off_reason: e.off_reason.clone(),
        skip_reason: e.skip_reason.clone(),
    }
}

fn normalized_url_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('#');
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let after_scheme = without_query
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(without_query);
    let path = after_scheme
        .find('/')
        .map(|idx| &after_scheme[idx..])
        .unwrap_or("");
    path.trim_end_matches('/').to_ascii_lowercase()
}

pub(super) fn same_provider_identity(a: &LlmProviderConfig, b: &LlmProviderConfig) -> bool {
    if a.api_key.trim() != b.api_key.trim() || a.protocol != b.protocol {
        return false;
    }
    match (
        canonical_url_origin(&a.base_url),
        canonical_url_origin(&b.base_url),
    ) {
        (Some(oa), Some(ob)) => {
            oa == ob && normalized_url_path(&a.base_url) == normalized_url_path(&b.base_url)
        }
        _ => {
            let ha = host_of(&a.base_url);
            let hb = host_of(&b.base_url);
            !ha.is_empty()
                && ha == hb
                && normalized_url_path(&a.base_url) == normalized_url_path(&b.base_url)
        }
    }
}

pub(super) fn validate_import_entry(entry: &mut RawImportEntry) {
    if entry.skip_reason.is_some() {
        return;
    }
    let p = &entry.provider;
    let has_ctrl = p.id.chars().any(|c| c.is_control())
        || p.name.chars().any(|c| c.is_control())
        || p.preset.chars().any(|c| c.is_control())
        || p.source_tag.chars().any(|c| c.is_control())
        || p.website.chars().any(|c| c.is_control())
        || p.custom_headers
            .iter()
            .any(|h| h.key.chars().any(|c| c.is_control()) || h.value.chars().any(|c| c.is_control()))
        || p.models
            .iter()
            .any(|m| m.id.chars().any(|c| c.is_control()) || m.display_name.chars().any(|c| c.is_control()));
    if has_ctrl {
        entry.skip_reason = Some("服务商配置包含非法控制字符".into());
        return;
    }
    if let Err(msg) = sanitize_http_url(&entry.provider.base_url) {
        entry.skip_reason = Some(msg);
        return;
    }
    if let Err(msg) = validate_api_key_env_reference(&entry.provider.api_key) {
        entry.skip_reason = Some(msg);
    }
}

pub(super) fn read_confined_import_text(
    path: &Path,
    max_bytes: usize,
) -> std::result::Result<String, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("拒绝读取符号链接或非常规配置文件".into());
        }
    } else {
        return Err("配置文件不存在或不可访问".into());
    }
    crate::system::read_file_capped_nofollow(path, max_bytes)
        .ok_or_else(|| "无法安全读取配置文件（过大、含非 UTF-8 内容或存在符号链接）".into())
}

pub(super) fn unique_provider_id(base: &str, existing: &[LlmProviderConfig]) -> String {
    let slug = slugify(base);
    let root = if slug.is_empty() { "imported".into() } else { slug };
    let taken: HashSet<String> = existing
        .iter()
        .map(|p| p.id.to_ascii_lowercase())
        .collect();
    if !taken.contains(&root.to_ascii_lowercase()) {
        return root;
    }
    for n in 2..999 {
        let cand = format!("{root}-{n}");
        if !taken.contains(&cand.to_ascii_lowercase()) {
            return cand;
        }
    }
    format!("{root}-x")
}

fn unique_provider_name(base: &str, existing: &[LlmProviderConfig]) -> String {
    let root = if base.trim().is_empty() {
        "导入服务商".to_string()
    } else {
        base.trim().to_string()
    };
    let taken: HashSet<String> = existing.iter().map(|p| p.name.to_ascii_lowercase()).collect();
    if !taken.contains(&root.to_ascii_lowercase()) {
        return root;
    }
    for n in 2..999 {
        let cand = format!("{root} ({n})");
        if !taken.contains(&cand.to_ascii_lowercase()) {
            return cand;
        }
    }
    root
}

pub(super) fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}


fn host_matches_domain(host: &str, domain: &str) -> bool {
    let h = host.trim_end_matches('.');
    h == domain || h.ends_with(&format!(".{domain}"))
}

pub(super) fn infer_preset_from_url(base_url: &str) -> String {
    let h = host_of(base_url);
    let local_port = if super::is_local_endpoint(base_url) {
        super::canonical_url_origin(base_url).map(|(_, _, port)| port)
    } else {
        None
    };
    if host_matches_domain(&h, "deepseek.com") {
        "deepseek"
    } else if host_matches_domain(&h, "bigmodel.cn") || host_matches_domain(&h, "z.ai") {
        "zhipu"
    } else if host_matches_domain(&h, "dashscope.aliyuncs.com") {
        "qwen"
    } else if host_matches_domain(&h, "moonshot.cn") || host_matches_domain(&h, "moonshot.ai") {
        "moonshot"
    } else if host_matches_domain(&h, "siliconflow.cn")
        || host_matches_domain(&h, "siliconflow.com")
    {
        "siliconflow"
    } else if host_matches_domain(&h, "volces.com") {
        "volcengine"
    } else if host_matches_domain(&h, "anthropic.com") {
        "anthropic"
    } else if host_matches_domain(&h, "openai.com") {
        "openai"
    } else if host_matches_domain(&h, "generativelanguage.googleapis.com") {
        "gemini"
    } else if host_matches_domain(&h, "openrouter.ai") {
        "openrouter"
    } else if host_matches_domain(&h, "x.ai") {
        "xai"
    } else if local_port == Some(11434) {
        "ollama"
    } else if local_port == Some(1234) {
        "lmstudio"
    } else {
        "custom"
    }
    .to_string()
}

fn scan_all_local_sources_raw() -> Vec<RawImportSource> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return Vec::new(),
    };
    let mut sources = Vec::new();

    let magpie_path = home.join(".config/magpie/providers.json");
    sources.push(read_source_wrapper(
        &home,
        "magpie",
        "Magpie",
        &magpie_path,
        false,
        read_magpie_providers,
    ));

    let alma_path = dirs::config_dir()
        .unwrap_or_else(|| home.join("Library/Application Support"))
        .join("alma/chat_threads.db");
    sources.push(read_source_wrapper(
        &home,
        "alma",
        "Alma",
        &alma_path,
        true,
        read_alma_db,
    ));

    let cc_db = home.join(".cc-switch/cc-switch.db");
    let cc_json = home.join(".cc-switch/config.json");
    let (cc_path, cc_is_sqlite) = if std::fs::symlink_metadata(&cc_db).is_ok() {
        (cc_db, true)
    } else {
        (cc_json, false)
    };
    sources.push(read_source_wrapper(
        &home,
        "cc-switch",
        "CC Switch",
        &cc_path,
        cc_is_sqlite,
        read_cc_switch,
    ));

    let claude_path = home.join(".claude/settings.json");
    sources.push(read_source_wrapper(
        &home,
        "claude-code",
        "Claude Code",
        &claude_path,
        false,
        read_claude_settings,
    ));

    let codex_path = home.join(".codex/config.toml");
    sources.push(read_source_wrapper(
        &home,
        "codex",
        "Codex CLI",
        &codex_path,
        false,
        read_codex_config,
    ));

    let oc_json = home.join(".config/opencode/opencode.json");
    let oc_auth = home.join(".local/share/opencode/auth.json");
    sources.push(read_opencode_source(&home, &oc_json, &oc_auth));

    sources.push(probe_local_engines_source());

    sources.push(read_env_vars_source());

    for src in &mut sources {
        for entry in &mut src.entries {
            validate_import_entry(entry);
        }
    }

    sources
}

fn read_source_wrapper(
    home: &Path,
    id: &str,
    name: &str,
    path: &Path,
    is_sqlite: bool,
    reader: fn(&Path) -> std::result::Result<Vec<RawImportEntry>, String>,
) -> RawImportSource {
    if std::fs::symlink_metadata(path).is_err() {
        return RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: false,
            error: None,
            entries: Vec::new(),
        };
    }
    let Some(canon) = crate::system::confined_non_symlink_under(home, path, false) else {
        return RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: true,
            error: Some("拒绝读取符号链接或越界外部路径".into()),
            entries: Vec::new(),
        };
    };
    let canon_home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if is_sqlite && !crate::system::sqlite_sidecars_safe(&canon, &canon_home) {
        return RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: true,
            error: Some("拒绝读取含符号链接 WAL/SHM 旁路文件的 SQLite 数据库".into()),
            entries: Vec::new(),
        };
    }
    match reader(&canon) {
        Ok(entries) => RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: true,
            error: None,
            entries,
        },
        Err(err) => RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: true,
            error: Some(crate::guard::redact_secrets_in_text(&err)),
            entries: Vec::new(),
        },
    }
}

pub(super) fn query_sqlite_readonly_json(db_path: &Path, sql: &str) -> std::result::Result<Vec<Value>, String> {
    let mut cmd = crate::cost::build_hardened_sqlite_readonly_cmd(db_path, sql)?;
    let sidecar_root = db_path
        .parent()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .unwrap_or_else(|| Path::new("/").to_path_buf());
    if !crate::system::sqlite_sidecars_safe(db_path, &sidecar_root) {
        return Err("拒绝读取含符号链接旁路文件的 SQLite 数据库".into());
    }

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("无法调用 sqlite3: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_reader = thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let mut exceeded = false;
        if let Some(pipe) = stdout_pipe {
            let cap = (MAX_SQLITE_STDOUT_BYTES as u64).saturating_add(1);
            let _ = pipe.take(cap).read_to_end(&mut buf);
            if buf.len() > MAX_SQLITE_STDOUT_BYTES {
                buf.truncate(MAX_SQLITE_STDOUT_BYTES);
                exceeded = true;
            }
        }
        (buf, exceeded)
    });
    let err_reader = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe.take(8192).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + SQLITE_QUERY_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let (stdout_bytes, exceeded) = out_reader.join().unwrap_or_default();
    let stderr_bytes = err_reader.join().unwrap_or_default();
    let Some(status) = status else {
        return Err("读取 SQLite 数据库超时".into());
    };
    if exceeded {
        return Err("SQLite 查询输出超出大小限制".into());
    }
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(if err.is_empty() {
            "读取 SQLite 数据库失败".into()
        } else {
            err
        });
    }
    let text = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<Value>>(&text).map_err(|e| format!("解析 SQLite JSON 失败: {e}"))
}

pub(super) fn parse_headers_value(val: Option<&Value>) -> Vec<LlmHeader> {
    let mut out = Vec::new();
    if let Some(obj) = val.and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                if !k.trim().is_empty() && !s.trim().is_empty() {
                    out.push(LlmHeader {
                        key: k.trim().to_string(),
                        value: s.trim().to_string(),
                    });
                }
            }
        }
    }
    out
}

pub(super) fn extract_models_from_settings(settings: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = settings.get("models").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                out.push(s.to_string());
            } else if let Some(id) = item.get("id").and_then(|x| x.as_str()) {
                out.push(id.to_string());
            }
        }
    } else if let Some(obj) = settings.get("models").and_then(|v| v.as_object()) {
        for k in obj.keys() {
            out.push(k.clone());
        }
        out.sort();
    }
    out
}

pub(crate) fn strip_json_comments(input: &str) -> String {
    let s = input.trim_start_matches('\u{feff}');
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;

    while i < bytes.len() {
        let ch = bytes[i];
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push(b'"');
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(ch);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

