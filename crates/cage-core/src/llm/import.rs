use super::importers::{
    probe_local_engines_source, read_alma_db, read_cc_switch, read_claude_settings,
    read_codex_config, read_env_vars_source, read_magpie_providers, read_opencode_source,
};
use super::{host_of, mask_api_key, redact_url_credentials};
use crate::config::{load_config, save_config, CageConfig, LlmHeader, LlmProviderConfig};
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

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
            // Sort importable items first (just like Magpie's settle): new -> conflict -> same -> skip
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
    let mut cfg = load_config();
    let raw_sources = scan_all_local_sources_raw();
    let mut by_key: HashMap<(String, String), RawImportEntry> = HashMap::new();
    for src in raw_sources {
        for e in src.entries {
            by_key.insert((src.id.clone(), e.ref_id.clone()), e);
        }
    }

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
        let mut p = entry.provider.clone();
        p.source_tag = format!("import:{}", pk.source_id);

        // Deduplicate identical (host, api_key, protocol) already in Cage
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
                .position(|h| h.id == p.id || h.name.eq_ignore_ascii_case(&p.name))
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

    cfg.normalize_llm_hub();
    save_config(&cfg)?;

    Ok(LocalImportResult {
        imported_count,
        skipped_count,
        added_names,
        config: cfg,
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
            if h.id == e.provider.id || h.name.eq_ignore_ascii_case(&e.provider.name) {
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

pub(super) fn same_provider_identity(a: &LlmProviderConfig, b: &LlmProviderConfig) -> bool {
    let ha = host_of(&a.base_url);
    let hb = host_of(&b.base_url);
    if ha.is_empty() || ha != hb {
        return false;
    }
    a.api_key.trim() == b.api_key.trim() && a.protocol == b.protocol
}

fn unique_provider_id(base: &str, existing: &[LlmProviderConfig]) -> String {
    let slug = slugify(base);
    let root = if slug.is_empty() { "imported".into() } else { slug };
    let taken: HashSet<&str> = existing.iter().map(|p| p.id.as_str()).collect();
    if !taken.contains(root.as_str()) {
        return root;
    }
    for n in 2..999 {
        let cand = format!("{root}-{n}");
        if !taken.contains(cand.as_str()) {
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


pub(super) fn infer_preset_from_url(base_url: &str) -> String {
    let h = host_of(base_url);
    if h.contains("deepseek.com") {
        "deepseek"
    } else if h.contains("bigmodel.cn") || h.contains("z.ai") {
        "zhipu"
    } else if h.contains("dashscope.aliyuncs.com") {
        "qwen"
    } else if h.contains("moonshot.cn") || h.contains("moonshot.ai") {
        "moonshot"
    } else if h.contains("siliconflow") {
        "siliconflow"
    } else if h.contains("volces.com") {
        "volcengine"
    } else if h.contains("anthropic.com") {
        "anthropic"
    } else if h.contains("openai.com") {
        "openai"
    } else if h.contains("generativelanguage.googleapis.com") {
        "gemini"
    } else if h.contains("openrouter.ai") {
        "openrouter"
    } else if h.contains("api.x.ai") {
        "xai"
    } else if base_url.contains("11434") {
        "ollama"
    } else if base_url.contains("1234") {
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

    // 1. Magpie (~/.config/magpie/providers.json)
    let magpie_path = home.join(".config/magpie/providers.json");
    sources.push(read_source_wrapper("magpie", "Magpie", &magpie_path, read_magpie_providers));

    // 2. Alma (~/Library/Application Support/alma/chat_threads.db)
    let alma_path = dirs::config_dir()
        .unwrap_or_else(|| home.join("Library/Application Support"))
        .join("alma/chat_threads.db");
    sources.push(read_source_wrapper("alma", "Alma", &alma_path, read_alma_db));

    // 3. CC Switch (~/.cc-switch/cc-switch.db or config.json)
    let cc_db = home.join(".cc-switch/cc-switch.db");
    let cc_json = home.join(".cc-switch/config.json");
    let cc_path = if cc_db.exists() { cc_db } else { cc_json };
    sources.push(read_source_wrapper("cc-switch", "CC Switch", &cc_path, read_cc_switch));

    // 4. Claude Code (~/.claude/settings.json)
    let claude_path = home.join(".claude/settings.json");
    sources.push(read_source_wrapper(
        "claude-code",
        "Claude Code",
        &claude_path,
        read_claude_settings,
    ));

    // 5. Codex (~/.codex/config.toml)
    let codex_path = home.join(".codex/config.toml");
    sources.push(read_source_wrapper("codex", "Codex CLI", &codex_path, read_codex_config));

    // 6. OpenCode (~/.config/opencode/opencode.json + ~/.local/share/opencode/auth.json)
    let oc_json = home.join(".config/opencode/opencode.json");
    let oc_auth = home.join(".local/share/opencode/auth.json");
    sources.push(read_opencode_source(&oc_json, &oc_auth));

    // 7. Local Engines (Ollama 11434 + LM Studio 1234)
    sources.push(probe_local_engines_source());

    // 8. Shell Environment Variables
    sources.push(read_env_vars_source());

    sources
}

fn read_source_wrapper(
    id: &str,
    name: &str,
    path: &Path,
    reader: fn(&Path) -> std::result::Result<Vec<RawImportEntry>, String>,
) -> RawImportSource {
    if !path.exists() {
        return RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: false,
            error: None,
            entries: Vec::new(),
        };
    }
    match reader(path) {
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
    let out = Command::new("/usr/bin/sqlite3")
        .arg("-readonly")
        .arg("-json")
        .arg(db_path)
        .arg(sql)
        .output()
        .map_err(|e| format!("无法调用 sqlite3: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "读取 SQLite 数据库失败".into()
        } else {
            err
        });
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<Value>>(&text).map_err(|e| format!("解析 SQLite JSON 失败: {e}"))
}

// --- 1. Magpie reader (~/.config/magpie/providers.json) ---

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

/// Strip BOM and JSONC `//` / `/* */` comments outside quoted strings while preserving UTF-8 bytes.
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

