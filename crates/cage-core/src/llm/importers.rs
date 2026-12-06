use super::chat::parse_models_response;
use super::http::curl_request;
use super::import::{
    extract_models_from_settings, infer_preset_from_url, parse_headers_value,
    query_sqlite_readonly_json, read_confined_import_text, same_provider_identity, slugify,
    strip_json_comments, RawImportEntry, RawImportSource, MAX_IMPORT_FILE_BYTES,
};
use super::{builtin_presets, find_preset, host_of, is_local_endpoint, make_model_item};
use crate::config::{LlmHeader, LlmModelItem, LlmProviderConfig};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;

pub(super) fn read_magpie_providers(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let raw = read_confined_import_text(path, MAX_IMPORT_FILE_BYTES)?;
    let val: Value = serde_json::from_str(&strip_json_comments(&raw))
        .map_err(|e| format!("解析 Magpie providers.json 失败: {e}"))?;
    let arr = val
        .get("providers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        if item.get("hidden").and_then(|x| x.as_bool()).unwrap_or(false) {
            continue;
        }
        let id = item
            .get("id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("magpie-{idx}"));
        let name = item
            .get("name")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&id)
            .to_string();
        let key = item
            .get("key")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let chat = item.get("chat").and_then(|x| x.as_str()).unwrap_or("").trim();
        let responses = item.get("responses").and_then(|x| x.as_str()).unwrap_or("").trim();
        let anthropic = item.get("anthropic").and_then(|x| x.as_str()).unwrap_or("").trim();
        let gemini = item.get("gemini").and_then(|x| x.as_str()).unwrap_or("").trim();
        let off = item.get("off").and_then(|x| x.as_bool()).unwrap_or(false);
        let website = item.get("website").and_then(|x| x.as_str()).unwrap_or("").to_string();

        let (protocol, base_url) = if !chat.is_empty() {
            ("openai_chat", chat.to_string())
        } else if !anthropic.is_empty() {
            ("anthropic", anthropic.to_string())
        } else if !responses.is_empty() {
            ("openai_responses", responses.to_string())
        } else if !gemini.is_empty() {
            ("gemini", gemini.to_string())
        } else {
            out.push(RawImportEntry {
                ref_id: id.clone(),
                from: "providers.json".into(),
                provider: LlmProviderConfig {
                    id,
                    name,
                    ..Default::default()
                },
                off_reason: None,
                skip_reason: Some("订阅登录态".into()),
            });
            continue;
        };

        let mut models: Vec<LlmModelItem> = item
            .get("models")
            .and_then(|m| m.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(make_model_item)
                    .collect()
            })
            .unwrap_or_default();

        let headers = parse_headers_value(item.get("headers"));
        let preset = item
            .get("preset")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| infer_preset_from_url(&base_url));

        if models.is_empty() {
            if let Some(pr) = find_preset(&preset) {
                models = pr.default_models.iter().map(|m| make_model_item(m)).collect();
            }
        }

        let skip_reason = if key.is_empty() && !is_local_endpoint(&base_url) {
            Some("未配置 API Key".into())
        } else {
            None
        };

        out.push(RawImportEntry {
            ref_id: id.clone(),
            from: "providers.json".into(),
            provider: LlmProviderConfig {
                id,
                name,
                preset,
                protocol: protocol.into(),
                base_url,
                endpoint_override: String::new(),
                api_key: key,
                enabled: !off,
                use_proxy: false,
                timeout_secs: 60,
                custom_headers: headers,
                models,
                source_tag: "import:magpie".into(),
                website,
            },
            off_reason: if off { Some("在 Magpie 中已关闭".into()) } else { None },
            skip_reason,
        });
    }
    Ok(out)
}

// --- 2. Alma reader (~/Library/Application Support/alma/chat_threads.db) ---
pub(super) fn read_alma_db(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let rows = query_sqlite_readonly_json(
        path,
        "SELECT id, name, type, COALESCE(api_key,'') AS api_key, COALESCE(models,'[]') AS models, COALESCE(base_url,'') AS base_url, enabled, COALESCE(api_format,'') AS api_format, COALESCE(is_response_api,0) AS is_response_api, COALESCE(custom_headers,'') AS custom_headers FROM providers ORDER BY created_at;",
    )?;

    let sign_in_types = [
        "acp",
        "copilot",
        "claude-subscription",
        "codex-subscription",
        "gemini-cli",
        "antigravity",
        "cursor",
    ];

    let mut out = Vec::new();
    for row in rows {
        let id = row.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let name = row.get("name").and_then(|x| x.as_str()).unwrap_or(&id).to_string();
        let typ = row.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let key = row.get("api_key").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let mut base = row.get("base_url").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let format = row.get("api_format").and_then(|x| x.as_str()).unwrap_or("");
        let is_resp = row.get("is_response_api").and_then(|x| x.as_i64()).unwrap_or(0) != 0;
        let enabled = row.get("enabled").and_then(|x| x.as_i64()).unwrap_or(1) != 0;

        if sign_in_types.contains(&typ) {
            out.push(RawImportEntry {
                ref_id: id.clone(),
                from: "Alma".into(),
                provider: LlmProviderConfig {
                    id,
                    name,
                    ..Default::default()
                },
                off_reason: None,
                skip_reason: Some("订阅登录态".into()),
            });
            continue;
        }

        if base.is_empty() {
            if let Some(pr) = find_preset(map_alma_preset(typ)) {
                base = pr.base_url;
            }
        }

        let protocol = if format == "anthropic" || typ == "anthropic" {
            "anthropic"
        } else if format == "gemini" || typ == "google" {
            "gemini"
        } else if is_resp || format == "openai-responses" {
            "openai_responses"
        } else {
            "openai_chat"
        };

        let models_raw = row.get("models").and_then(|x| x.as_str()).unwrap_or("[]");
        let models: Vec<LlmModelItem> = serde_json::from_str::<Vec<String>>(models_raw)
            .unwrap_or_default()
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| make_model_item(&s))
            .collect();

        let headers_raw = row.get("custom_headers").and_then(|x| x.as_str()).unwrap_or("");
        let headers = serde_json::from_str::<Value>(headers_raw)
            .ok()
            .map(|v| parse_headers_value(Some(&v)))
            .unwrap_or_default();

        let skip_reason = if base.is_empty() {
            Some("缺少 Base URL".into())
        } else if key.is_empty() && !is_local_endpoint(&base) {
            Some("未配置 API Key".into())
        } else {
            None
        };

        let preset = infer_preset_from_url(&base);
        out.push(RawImportEntry {
            ref_id: id.clone(),
            from: "Alma".into(),
            provider: LlmProviderConfig {
                id: slugify(&name),
                name,
                preset,
                protocol: protocol.into(),
                base_url: base,
                endpoint_override: String::new(),
                api_key: key,
                enabled: true,
                use_proxy: false,
                timeout_secs: 60,
                custom_headers: headers,
                models,
                source_tag: "import:alma".into(),
                website: String::new(),
            },
            off_reason: if !enabled {
                Some("在 Alma 中已停用".into())
            } else {
                None
            },
            skip_reason,
        });
    }
    Ok(out)
}

fn map_alma_preset(typ: &str) -> &str {
    match typ {
        "google" => "gemini",
        "zhipu" | "zhipuai" => "zhipu",
        other => other,
    }
}

// --- 3. CC Switch reader (~/.cc-switch/cc-switch.db or config.json) ---
pub(super) fn read_cc_switch(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let mut raw_rows: Vec<(String, String, String, Value, String)> = Vec::new();
    if path.extension().and_then(|s| s.to_str()) == Some("db") {
        let rows = query_sqlite_readonly_json(
            path,
            "SELECT id, app_type, name, COALESCE(settings_config,'{}') AS settings_config, COALESCE(website_url,'') AS website_url FROM providers ORDER BY app_type, COALESCE(sort_index, 0), created_at;",
        )?;
        for r in rows {
            let id = r.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let app = r.get("app_type").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let name = r.get("name").and_then(|x| x.as_str()).unwrap_or(&id).to_string();
            let cfg_str = r.get("settings_config").and_then(|x| x.as_str()).unwrap_or("{}");
            let settings: Value = serde_json::from_str(cfg_str).unwrap_or(json!({}));
            let website = r.get("website_url").and_then(|x| x.as_str()).unwrap_or("").to_string();
            raw_rows.push((id, app, name, settings, website));
        }
    } else {
        let raw = read_confined_import_text(path, MAX_IMPORT_FILE_BYTES)?;
        let val: Value = serde_json::from_str(&strip_json_comments(&raw))
            .map_err(|e| format!("解析 CC Switch config.json 失败: {e}"))?;
        if let Some(obj) = val.as_object() {
            for (app, sec) in obj {
                if let Some(provs) = sec.get("providers").and_then(|x| x.as_object()) {
                    for (id, p) in provs {
                        let name = p.get("name").and_then(|x| x.as_str()).unwrap_or(id).to_string();
                        let settings = p.get("settingsConfig").cloned().unwrap_or(json!({}));
                        let website = p.get("websiteUrl").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        raw_rows.push((id.clone(), app.clone(), name, settings, website));
                    }
                }
            }
        }
    }

    let mut out: Vec<RawImportEntry> = Vec::new();
    for (id, app, name, settings, website) in raw_rows {
        let ref_id = format!("{app}/{id}");
        let from_label = match app.as_str() {
            "claude" => "Claude Code",
            "claude-desktop" => "Claude Desktop",
            "codex" => "Codex",
            "gemini" => "Gemini CLI",
            "opencode" => "OpenCode",
            other => other,
        };
        let entry = parse_cc_switch_entry(&ref_id, from_label, &app, &name, &settings, &website);
        merge_import_entry(&mut out, entry);
    }
    Ok(out)
}

/// Magpie-style merge: fold entries within the same source that share identical
/// `(host, api_key, protocol)` into one entry with the union of their models.
fn merge_import_entry(list: &mut Vec<RawImportEntry>, entry: RawImportEntry) {
    if entry.skip_reason.is_some() {
        list.push(entry);
        return;
    }
    for existing in list.iter_mut() {
        if existing.skip_reason.is_some() {
            continue;
        }
        if same_provider_identity(&existing.provider, &entry.provider) {
            let mut seen: HashSet<String> = existing.provider.models.iter().map(|m| m.id.clone()).collect();
            for m in entry.provider.models {
                if seen.insert(m.id.clone()) {
                    existing.provider.models.push(m);
                }
            }
            if !existing.from.split(", ").any(|f| f == entry.from) {
                existing.from = format!("{}, {}", existing.from, entry.from);
            }
            if existing.provider.name.eq_ignore_ascii_case("default")
                && !entry.provider.name.eq_ignore_ascii_case("default")
            {
                existing.provider.name = entry.provider.name;
            }
            return;
        }
    }
    list.push(entry);
}

fn parse_cc_switch_entry(
    ref_id: &str,
    from: &str,
    app: &str,
    name: &str,
    settings: &Value,
    website: &str,
) -> RawImportEntry {
    let env = settings.get("env");
    let get_str = |obj: Option<&Value>, keys: &[&str]| -> String {
        let Some(m) = obj.and_then(|v| v.as_object()) else {
            return String::new();
        };
        for k in keys {
            if let Some(s) = m.get(*k).and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    return s.trim().to_string();
                }
            }
        }
        String::new()
    };

    let (protocol, base_url, api_key, models_vec, skip_reason) = match app {
        "claude" | "claude-desktop" => {
            let mut base = get_str(env, &["ANTHROPIC_BASE_URL"]);
            let key = get_str(env, &["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"]);
            if base.is_empty() && key.is_empty() {
                (
                    "anthropic",
                    String::new(),
                    String::new(),
                    Vec::new(),
                    Some("官方登录态".into()),
                )
            } else {
                if base.is_empty() {
                    base = "https://api.anthropic.com".into();
                }
                let mut ms = Vec::new();
                for mk in [
                    "ANTHROPIC_MODEL",
                    "ANTHROPIC_DEFAULT_SONNET_MODEL",
                    "ANTHROPIC_DEFAULT_OPUS_MODEL",
                    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
                ] {
                    let m = get_str(env, &[mk]);
                    if !m.is_empty() && !ms.contains(&m) {
                        ms.push(m);
                    }
                }
                ("anthropic", base, key, ms, None)
            }
        }
        "codex" => {
            let mut key = get_str(settings.get("auth"), &["OPENAI_API_KEY"]);
            let toml_text = settings.get("config").and_then(|x| x.as_str()).unwrap_or("");
            let parsed = toml_text.parse::<toml::Value>().ok();
            let mp_name = parsed
                .as_ref()
                .and_then(|t| t.get("model_provider"))
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let mp_tbl = parsed
                .as_ref()
                .and_then(|t| t.get("model_providers"))
                .and_then(|m| m.get(mp_name));
            let mut base = mp_tbl
                .and_then(|t| t.get("base_url"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if key.is_empty() {
                key = mp_tbl
                    .and_then(|t| t.get("experimental_bearer_token"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
            let wire = mp_tbl
                .and_then(|t| t.get("wire_api"))
                .and_then(|x| x.as_str())
                .unwrap_or("responses");
            let proto = if wire == "chat" {
                "openai_chat"
            } else {
                "openai_responses"
            };
            let mut ms = Vec::new();
            if let Some(m) = parsed
                .as_ref()
                .and_then(|t| t.get("model"))
                .and_then(|x| x.as_str())
            {
                if !m.trim().is_empty() {
                    ms.push(m.trim().to_string());
                }
            }
            if base.is_empty() && key.is_empty() {
                (
                    proto,
                    String::new(),
                    String::new(),
                    ms,
                    Some("官方登录态".into()),
                )
            } else {
                if base.is_empty() {
                    base = "https://api.openai.com/v1".into();
                }
                (proto, base, key, ms, None)
            }
        }
        "gemini" => {
            let key = get_str(env, &["GEMINI_API_KEY", "GOOGLE_API_KEY"]);
            let mut base = get_str(env, &["GOOGLE_GEMINI_BASE_URL"]);
            if base.is_empty() {
                base = "https://generativelanguage.googleapis.com/v1beta".into();
            }
            let mut ms = Vec::new();
            let m = get_str(env, &["GEMINI_MODEL"]);
            if !m.is_empty() {
                ms.push(m);
            }
            let skip = if key.is_empty() {
                Some("官方登录态".into())
            } else {
                None
            };
            ("gemini", base, key, ms, skip)
        }
        _ => {
            let opts = settings.get("options");
            let mut base = get_str(Some(settings), &["baseUrl", "baseURL", "base_url"]);
            if base.is_empty() {
                base = get_str(opts, &["baseURL", "baseUrl", "base_url"]);
            }
            let mut key = get_str(Some(settings), &["apiKey", "api_key"]);
            if key.is_empty() {
                key = get_str(opts, &["apiKey", "api_key"]);
            }
            let api_hint = get_str(Some(settings), &["api", "npm", "type"]).to_ascii_lowercase();
            let proto = if api_hint.contains("anthropic") {
                "anthropic"
            } else if api_hint.contains("responses") {
                "openai_responses"
            } else if api_hint.contains("google") || api_hint.contains("gemini") {
                "gemini"
            } else {
                "openai_chat"
            };
            let ms = extract_models_from_settings(settings);
            let skip = if base.is_empty() {
                Some("缺少 Base URL".into())
            } else if key.is_empty() && !is_local_endpoint(&base) {
                Some("未配置 API Key".into())
            } else {
                None
            };
            (proto, base, key, ms, skip)
        }
    };

    let skip_final = skip_reason.or_else(|| {
        if api_key.is_empty() && !is_local_endpoint(&base_url) {
            Some("未配置 API Key".into())
        } else {
            None
        }
    });

    let preset = infer_preset_from_url(&base_url);
    let clean_name = if name.trim().is_empty() || name.eq_ignore_ascii_case("default") {
        let h = host_of(&base_url);
        if !h.is_empty() {
            format!("{h} ({from})")
        } else {
            from.to_string()
        }
    } else {
        name.trim().to_string()
    };
    let mut final_models: Vec<LlmModelItem> = models_vec.iter().map(|m| make_model_item(m)).collect();
    if final_models.is_empty() {
        if let Some(pr) = find_preset(&preset) {
            final_models = pr.default_models.iter().map(|m| make_model_item(m)).collect();
        }
    }
    RawImportEntry {
        ref_id: ref_id.to_string(),
        from: from.to_string(),
        provider: LlmProviderConfig {
            id: slugify(&clean_name),
            name: clean_name,
            preset,
            protocol: protocol.into(),
            base_url,
            endpoint_override: String::new(),
            api_key,
            enabled: true,
            use_proxy: false,
            timeout_secs: 60,
            custom_headers: Vec::new(),
            models: final_models,
            source_tag: "import:cc-switch".into(),
            website: website.to_string(),
        },
        off_reason: None,
        skip_reason: skip_final,
    }
}

// --- 4. Claude Code reader (~/.claude/settings.json) ---
pub(super) fn read_claude_settings(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let raw = read_confined_import_text(path, MAX_IMPORT_FILE_BYTES)?;
    let val: Value = serde_json::from_str(&strip_json_comments(&raw))
        .map_err(|e| format!("解析 Claude settings.json 失败: {e}"))?;
    let env = match val.get("env").and_then(|v| v.as_object()) {
        Some(m) => m,
        None => return Ok(Vec::new()),
    };
    let base = env
        .get("ANTHROPIC_BASE_URL")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    let key = env
        .get("ANTHROPIC_AUTH_TOKEN")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env.get("ANTHROPIC_API_KEY")
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");
    if base.is_empty() && key.is_empty() {
        return Ok(Vec::new());
    }
    let final_base = if base.is_empty() {
        "https://api.anthropic.com".to_string()
    } else {
        base.to_string()
    };
    let host = host_of(&final_base);
    let display = if host.is_empty() {
        "Claude Code 渠道".into()
    } else {
        format!("Claude ({host})")
    };
    let entry = parse_cc_switch_entry(
        "claude-settings",
        "settings.json",
        "claude",
        &display,
        &val,
        "",
    );
    Ok(vec![entry])
}

// --- 5. Codex reader (~/.codex/config.toml) ---
pub(super) fn read_codex_config(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let raw = read_confined_import_text(path, MAX_IMPORT_FILE_BYTES)?;
    let val: toml::Value = raw
        .parse()
        .map_err(|_| "解析 Codex config.toml 失败（格式无效）".to_string())?;
    let Some(mps) = val.get("model_providers").and_then(|x| x.as_table()) else {
        return Ok(Vec::new());
    };
    let top_provider = val
        .get("model_provider")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let top_model = val.get("model").and_then(|x| x.as_str()).unwrap_or("");

    let mut out = Vec::new();
    for (id, tbl) in mps {
        let name = tbl
            .get("name")
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(id)
            .to_string();
        let base_url = tbl
            .get("base_url")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let key = tbl
            .get("experimental_bearer_token")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let env_key_name = tbl
            .get("env_key")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim();
        let resolved_key = if !key.is_empty() {
            key
        } else if !env_key_name.is_empty() {
            format!("${env_key_name}")
        } else {
            String::new()
        };
        let wire = tbl
            .get("wire_api")
            .and_then(|x| x.as_str())
            .unwrap_or("responses");
        let protocol = if wire == "chat" {
            "openai_chat"
        } else {
            "openai_responses"
        };

        let mut models = Vec::new();
        if top_provider == id && !top_model.trim().is_empty() {
            models.push(make_model_item(top_model));
        }
        if let Some(profiles) = val.get("profiles").and_then(|x| x.as_table()) {
            for (_, prof) in profiles {
                let pp = prof
                    .get("model_provider")
                    .and_then(|x| x.as_str())
                    .unwrap_or(top_provider);
                if pp == id {
                    if let Some(pm) = prof.get("model").and_then(|x| x.as_str()) {
                        if !pm.trim().is_empty() && !models.iter().any(|m| m.id == pm.trim()) {
                            models.push(make_model_item(pm));
                        }
                    }
                }
            }
        }

        let mut headers = Vec::new();
        if let Some(hdrs) = tbl.get("http_headers").and_then(|x| x.as_table()) {
            for (hk, hv) in hdrs {
                if let Some(s) = hv.as_str() {
                    headers.push(LlmHeader {
                        key: hk.clone(),
                        value: s.to_string(),
                    });
                }
            }
        }

        let skip_reason = if base_url.is_empty() {
            Some("缺少 Base URL".into())
        } else if resolved_key.is_empty() && !is_local_endpoint(&base_url) {
            Some("未配置 API Key / env_key".into())
        } else {
            None
        };

        let preset = infer_preset_from_url(&base_url);
        out.push(RawImportEntry {
            ref_id: id.clone(),
            from: "config.toml".into(),
            provider: LlmProviderConfig {
                id: slugify(&name),
                name,
                preset,
                protocol: protocol.into(),
                base_url,
                endpoint_override: String::new(),
                api_key: resolved_key,
                enabled: true,
                use_proxy: false,
                timeout_secs: 60,
                custom_headers: headers,
                models,
                source_tag: "import:codex".into(),
                website: String::new(),
            },
            off_reason: None,
            skip_reason,
        });
    }
    Ok(out)
}

// --- 6. OpenCode reader (~/.config/opencode/opencode.json + ~/.local/share/opencode/auth.json) ---
pub(super) fn read_opencode_source(home: &Path, cfg_path: &Path, auth_path: &Path) -> RawImportSource {
    let cfg_present = std::fs::symlink_metadata(cfg_path).is_ok();
    let auth_present = std::fs::symlink_metadata(auth_path).is_ok();
    let found = cfg_present || auth_present;
    let display_path = if cfg_present {
        cfg_path.display().to_string()
    } else {
        auth_path.display().to_string()
    };
    if !found {
        return RawImportSource {
            id: "opencode".into(),
            name: "OpenCode".into(),
            path: display_path,
            found: false,
            error: None,
            entries: Vec::new(),
        };
    }

    let mut entries = Vec::new();
    let mut err_msg = None;

    if cfg_present {
        match crate::system::confined_non_symlink_under(home, cfg_path, false)
            .ok_or_else(|| "拒绝读取符号链接或越界 opencode.json".to_string())
            .and_then(|canon| read_confined_import_text(&canon, MAX_IMPORT_FILE_BYTES))
            .and_then(|s| {
                serde_json::from_str::<Value>(&strip_json_comments(&s))
                    .map_err(|e| format!("解析 opencode.json 失败: {e}"))
            }) {
            Ok(val) => {
                if let Some(provs) = val.get("provider").and_then(|x| x.as_object()) {
                    for (id, p) in provs {
                        let name = p
                            .get("name")
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(id);
                        entries.push(parse_cc_switch_entry(
                            &format!("cfg/{id}"),
                            "opencode.json",
                            "opencode",
                            name,
                            p,
                            "",
                        ));
                    }
                }
            }
            Err(e) => err_msg = Some(e),
        }
    }

    if auth_present {
        if let Some(canon_auth) = crate::system::confined_non_symlink_under(home, auth_path, false) {
            if let Ok(raw) = read_confined_import_text(&canon_auth, MAX_IMPORT_FILE_BYTES) {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&strip_json_comments(&raw))
                {
                    for (id, v) in map {
                        let typ = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
                        if typ != "api" {
                            continue;
                        }
                        let key = v.get("key").and_then(|x| x.as_str()).unwrap_or("").trim();
                        if key.is_empty() {
                            continue;
                        }
                        let preset_id = match id.as_str() {
                            "moonshotai" | "moonshotai-cn" => "moonshot",
                            "siliconflow-cn" => "siliconflow",
                            "zhipuai" | "zai" => "zhipu",
                            "alibaba" | "alibaba-cn" => "qwen",
                            "google" => "gemini",
                            other => other,
                        };
                        if let Some(pr) = find_preset(preset_id) {
                            entries.push(RawImportEntry {
                                ref_id: format!("auth/{id}"),
                                from: "auth.json".into(),
                                provider: LlmProviderConfig {
                                    id: pr.id.clone(),
                                    name: pr.name.clone(),
                                    preset: pr.id,
                                    protocol: pr.protocol,
                                    base_url: pr.base_url,
                                    endpoint_override: String::new(),
                                    api_key: key.to_string(),
                                    enabled: true,
                                    use_proxy: false,
                                    timeout_secs: 60,
                                    custom_headers: Vec::new(),
                                    models: pr.default_models.iter().map(|m| make_model_item(m)).collect(),
                                    source_tag: "import:opencode".into(),
                                    website: pr.website,
                                },
                                off_reason: None,
                                skip_reason: None,
                            });
                        }
                    }
                }
            }
        } else if err_msg.is_none() {
            err_msg = Some("拒绝读取符号链接或越界 auth.json".into());
        }
    }

    RawImportSource {
        id: "opencode".into(),
        name: "OpenCode".into(),
        path: display_path,
        found: true,
        error: err_msg.map(|e| crate::guard::redact_secrets_in_text(&e)),
        entries,
    }
}

// --- 7. Zero-config Local Engines Probe (Ollama 11434 + LM Studio 1234) ---
pub(super) fn probe_local_engines_source() -> RawImportSource {
    let mut entries = Vec::new();

    if let Ok(r) = curl_request(
        "GET",
        "http://127.0.0.1:11434/api/tags",
        &[],
        None,
        false,
        1,
        1,
    ) {
        if (200..300).contains(&r.status) {
            let models: Vec<LlmModelItem> = parse_models_response(&r.body)
                .into_iter()
                .map(|m| make_model_item(&m))
                .collect();
            entries.push(RawImportEntry {
                ref_id: "ollama-local".into(),
                from: format!("127.0.0.1:11434 · {} 个已下载模型", models.len()),
                provider: LlmProviderConfig {
                    id: "ollama".into(),
                    name: "Ollama 本地".into(),
                    preset: "ollama".into(),
                    protocol: "openai_chat".into(),
                    base_url: "http://127.0.0.1:11434/v1".into(),
                    endpoint_override: String::new(),
                    api_key: String::new(),
                    enabled: true,
                    use_proxy: false,
                    timeout_secs: 180,
                    custom_headers: Vec::new(),
                    models,
                    source_tag: "import:local-engines".into(),
                    website: "https://ollama.com".into(),
                },
                off_reason: None,
                skip_reason: None,
            });
        }
    }

    if let Ok(r) = curl_request(
        "GET",
        "http://127.0.0.1:1234/v1/models",
        &[],
        None,
        false,
        1,
        1,
    ) {
        if (200..300).contains(&r.status) {
            let models: Vec<LlmModelItem> = parse_models_response(&r.body)
                .into_iter()
                .map(|m| make_model_item(&m))
                .collect();
            entries.push(RawImportEntry {
                ref_id: "lmstudio-local".into(),
                from: format!("127.0.0.1:1234 · {} 个可用模型", models.len()),
                provider: LlmProviderConfig {
                    id: "lmstudio".into(),
                    name: "LM Studio 本地".into(),
                    preset: "lmstudio".into(),
                    protocol: "openai_chat".into(),
                    base_url: "http://127.0.0.1:1234/v1".into(),
                    endpoint_override: String::new(),
                    api_key: String::new(),
                    enabled: true,
                    use_proxy: false,
                    timeout_secs: 180,
                    custom_headers: Vec::new(),
                    models,
                    source_tag: "import:local-engines".into(),
                    website: "https://lmstudio.ai".into(),
                },
                off_reason: None,
                skip_reason: None,
            });
        }
    }

    RawImportSource {
        id: "local-engines".into(),
        name: "本机推理引擎".into(),
        path: "127.0.0.1:11434 · 127.0.0.1:1234".into(),
        found: !entries.is_empty(),
        error: None,
        entries,
    }
}

// --- 8. Shell Environment Variables (imported as `$ENV_VAR` reference, zero secret duplication!) ---
pub(super) fn read_env_vars_source() -> RawImportSource {
    let mut entries = Vec::new();
    for preset in builtin_presets() {
        let Some(ref env_var) = preset.env_var else {
            continue;
        };
        if let Ok(val) = std::env::var(env_var) {
            if !val.trim().is_empty() {
                entries.push(RawImportEntry {
                    ref_id: format!("env/{env_var}"),
                    from: format!("${env_var}"),
                    provider: LlmProviderConfig {
                        id: preset.id.clone(),
                        name: preset.name.clone(),
                        preset: preset.id.clone(),
                        protocol: preset.protocol.clone(),
                        base_url: preset.base_url.clone(),
                        endpoint_override: String::new(),
                        api_key: format!("${env_var}"), // Reference only — never duplicates plaintext!
                        enabled: true,
                        use_proxy: false,
                        timeout_secs: 60,
                        custom_headers: Vec::new(),
                        models: preset.default_models.iter().map(|m| make_model_item(m)).collect(),
                        source_tag: "import:env".into(),
                        website: preset.website,
                    },
                    off_reason: None,
                    skip_reason: None,
                });
            }
        }
    }

    RawImportSource {
        id: "env".into(),
        name: "环境变量".into(),
        path: "系统环境变量".into(),
        found: !entries.is_empty(),
        error: None,
        entries,
    }
}

