use super::chat::*;
use super::http::*;
use super::import::strip_json_comments;
use super::importers::*;
use super::*;
use crate::config::{CageConfig, LlmHubConfig, LlmProviderConfig};
use serde_json::{json, Value};
use std::fs;

#[test]
fn resolves_endpoints_across_all_four_protocols_and_hash_escape() {
    let mut p = LlmProviderConfig {
        protocol: "openai_chat".into(),
        base_url: "https://api.deepseek.com".into(),
        ..Default::default()
    };
    assert_eq!(
        resolve_chat_endpoint(&p, "deepseek-chat"),
        "https://api.deepseek.com/v1/chat/completions"
    );

    p.base_url = "https://open.bigmodel.cn/api/paas/v4".into();
    assert_eq!(
        resolve_chat_endpoint(&p, "glm-4.5-air"),
        "https://open.bigmodel.cn/api/paas/v4/chat/completions"
    );

    p.base_url = "https://custom.relay.local/my/completions#".into();
    assert_eq!(
        resolve_chat_endpoint(&p, "m1"),
        "https://custom.relay.local/my/completions"
    );

    p.protocol = "openai_responses".into();
    p.base_url = "https://api.openai.com/v1".into();
    assert_eq!(
        resolve_chat_endpoint(&p, "gpt-5"),
        "https://api.openai.com/v1/responses"
    );

    p.protocol = "anthropic".into();
    p.base_url = "https://api.anthropic.com".into();
    assert_eq!(
        resolve_chat_endpoint(&p, "claude-sonnet-4-5"),
        "https://api.anthropic.com/v1/messages"
    );

    p.protocol = "gemini".into();
    p.base_url = "https://generativelanguage.googleapis.com".into();
    assert_eq!(
        resolve_chat_endpoint(&p, "gemini-2.5-flash"),
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
    );
}

#[test]
fn parses_models_across_openai_ollama_and_gemini_formats() {
    let openai = r#"{"data":[{"id":"deepseek-chat"},{"id":"deepseek-reasoner"}]}"#;
    assert_eq!(
        parse_models_response(openai),
        vec!["deepseek-chat", "deepseek-reasoner"]
    );

    let ollama = r#"{"models":[{"name":"qwen2.5:14b"},{"name":"deepseek-r1:14b"}]}"#;
    assert_eq!(
        parse_models_response(ollama),
        vec!["deepseek-r1:14b", "qwen2.5:14b"]
    );

    let gemini = r#"{"models":[{"name":"models/gemini-2.5-flash"}]}"#;
    assert_eq!(parse_models_response(gemini), vec!["gemini-2.5-flash"]);
}

#[test]
fn parses_magpie_claude_and_codex_local_configs_and_masks_keys() {
    let dir = std::env::temp_dir().join(format!("cage_llm_imp_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let magpie_file = dir.join("providers.json");
    fs::write(
        &magpie_file,
        r#"{
          "providers": [
            {
              "id": "ds",
              "name": "DeepSeek Main",
              "chat": "https://api.deepseek.com/v1",
              "key": "sk-1234567890abcdef",
              "models": ["deepseek-chat", "deepseek-reasoner"]
            },
            {
              "id": "hidden-one",
              "name": "Hidden",
              "hidden": true,
              "chat": "https://example.com/v1",
              "key": "sk-hidden"
            }
          ]
        }"#,
    )
    .unwrap();
    let m_entries = read_magpie_providers(&magpie_file).unwrap();
    assert_eq!(m_entries.len(), 1);
    assert_eq!(m_entries[0].provider.preset, "deepseek");
    assert_eq!(m_entries[0].provider.models.len(), 2);
    assert_eq!(mask_api_key(&m_entries[0].provider.api_key), "sk-1••••cdef");

    let fake_ant_tok = format!("{}{}", "sk-ant-", "abcdef123456");
    let claude_file = dir.join("settings.json");
    fs::write(
        &claude_file,
        format!(
            r#"{{
          // JSONC comment supported
          "env": {{
            "ANTHROPIC_BASE_URL": "https://relay.example.com",
            "ANTHROPIC_AUTH_TOKEN": "{fake_ant_tok}",
            "ANTHROPIC_MODEL": "claude-sonnet-4-5"
          }}
        }}"#
        ),
    )
    .unwrap();
    let c_entries = read_claude_settings(&claude_file).unwrap();
    assert_eq!(c_entries.len(), 1);
    assert_eq!(c_entries[0].provider.protocol, "anthropic");
    assert_eq!(c_entries[0].provider.models[0].id, "claude-sonnet-4-5");

    let fake_codex_tok = format!("{}{}", "sk-codex-", "99887766");
    let codex_file = dir.join("config.toml");
    fs::write(
        &codex_file,
        format!(
            r#"
model_provider = "myrelay"
model = "gpt-5-codex"

[model_providers.myrelay]
name = "My Codex Relay"
base_url = "https://codex.relay.dev/v1"
experimental_bearer_token = "{fake_codex_tok}"
wire_api = "responses"

[model_providers.myrelay.http_headers]
X-Tenant = "team-a"
"#
        ),
    )
    .unwrap();
    let x_entries = read_codex_config(&codex_file).unwrap();
    assert_eq!(x_entries.len(), 1);
    assert_eq!(x_entries[0].provider.protocol, "openai_responses");
    assert_eq!(x_entries[0].provider.custom_headers.len(), 1);
    assert_eq!(x_entries[0].provider.models[0].id, "gpt-5-codex");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migrates_legacy_llm_config_automatically() {
    let mut cfg = CageConfig::default();
    cfg.llm.enabled = true;
    cfg.llm.base_url = "https://api.deepseek.com/v1".into();
    cfg.llm.model = "deepseek-chat".into();
    cfg.llm.api_key = format!("{}{}", "sk-legacy-", "123456");
    cfg.normalize_llm_hub();

    assert_eq!(cfg.llm_hub.providers.len(), 1);
    assert_eq!(cfg.llm_hub.providers[0].id, "deepseek");
    assert_eq!(
        cfg.llm_hub.default_model.as_ref().map(|m| m.model_id.as_str()),
        Some("deepseek-chat")
    );
}

#[test]
fn sanitizes_headers_and_rejects_unsafe_curl_urls() {
    assert_eq!(
        sanitize_header_value("sk-test\\\"abc\r\n\0\x07"),
        "sk-testabc"
    );
    assert!(sanitize_http_url("http://127.0.0.1:11434/v1/models").is_ok());
    assert!(sanitize_http_url("https://api.deepseek.com/v1").is_ok());
    assert!(sanitize_http_url("file:///etc/passwd").is_err());
    assert!(sanitize_http_url("https://attacker.invalid/\\").is_err());
    assert!(sanitize_http_url("https://attacker.invalid/\"\nheader=\"X:1").is_err());
    assert!(curl_request("GET", "file:///etc/passwd", &[], None, false, 1, 2).is_err());
    assert!(curl_request("GET", "https://attacker.invalid/\\", &[], None, false, 1, 2).is_err());
}

#[test]
fn phase5_llm_hardening_hosts_utf8_comments_fallback_and_validation() {
    assert_eq!(host_of("http://[::1]:11434/v1"), "::1");
    assert_eq!(host_of("https://user:pass@api.openai.com/v1"), "api.openai.com");
    assert!(is_local_endpoint("http://127.0.0.1:11434/v1"));
    assert!(is_local_endpoint("http://localhost:1234/v1"));
    assert!(is_local_endpoint("http://[::1]:11434/v1"));
    assert!(!is_local_endpoint("https://localhost.attacker.example/v1"));
    assert!(!is_local_endpoint("https://127.0.0.1.attacker.example/v1"));
    assert!(!is_local_endpoint("https://127.0.0.1@attacker.example/v1"));
    assert!(!is_local_endpoint("https://attacker.example/?x=http://127.0.0.1"));

    assert!(sanitize_http_url("https://user:pass@api.openai.com/v1").is_err());
    assert_eq!(
        redact_display_url("https://generativelanguage.googleapis.com/v1beta/models?key=secret"),
        "https://generativelanguage.googleapis.com/v1beta/models"
    );

    let mut gem = LlmProviderConfig {
        id: "gem".into(),
        name: "Gemini".into(),
        preset: "gemini".into(),
        protocol: "gemini".into(),
        base_url: "https://generativelanguage.googleapis.com/v1beta".into(),
        endpoint_override: String::new(),
        api_key: String::new(),
        enabled: true,
        use_proxy: false,
        timeout_secs: 30,
        custom_headers: Vec::new(),
        models: Vec::new(),
        source_tag: String::new(),
        website: String::new(),
    };
    assert!(validate_model_id_for_url(&gem, "gemini-2.5-flash").is_ok());
    assert!(validate_model_id_for_url(&gem, "gemini-[1-5000]").is_err());
    assert!(validate_model_id_for_url(&gem, "../../v1/admin?foo=bar").is_err());
    gem.protocol = "openai_chat".into();
    gem.endpoint_override = "https://relay.example/v1/{model}/chat".into();
    assert!(validate_model_id_for_url(&gem, "gpt-4o{1,2}").is_err());

    let jsonc = r#"{
        // comment with 中文
        "name": "智谱 GLM · 测试" /* inline */
    }"#;
    let stripped = strip_json_comments(jsonc);
    let parsed: Value = serde_json::from_str(&stripped).unwrap();
    assert_eq!(parsed["name"].as_str(), Some("智谱 GLM · 测试"));

    let ok_null_err = json!({"code": 0, "message": "success", "error": null, "choices": []});
    assert!(extract_non_null_error_field(&ok_null_err).is_none());
    let fake_ant = format!("{}{}", "sk-ant-api03-", "LeakedKey123456789012345678901234");
    let real_err = json!({"error": {"message": format!("Incorrect key {fake_ant}")}});
    let msg = extract_non_null_error_field(&real_err).unwrap();
    assert!(!msg.contains("LeakedKey123456789012345678901234"));

    let hub = LlmHubConfig {
        providers: vec![
            LlmProviderConfig {
                id: "empty-local".into(),
                name: "LM Studio".into(),
                preset: "lmstudio".into(),
                protocol: "openai_chat".into(),
                base_url: "http://127.0.0.1:1234/v1".into(),
                endpoint_override: String::new(),
                api_key: String::new(),
                enabled: true,
                use_proxy: false,
                timeout_secs: 60,
                custom_headers: Vec::new(),
                models: Vec::new(),
                source_tag: String::new(),
                website: String::new(),
            },
            LlmProviderConfig {
                id: "deepseek".into(),
                name: "DeepSeek".into(),
                preset: "deepseek".into(),
                protocol: "openai_chat".into(),
                base_url: "https://api.deepseek.com/v1".into(),
                endpoint_override: String::new(),
                api_key: "sk-test".into(),
                enabled: true,
                use_proxy: false,
                timeout_secs: 60,
                custom_headers: Vec::new(),
                models: vec![make_model_item("deepseek-chat")],
                source_tag: String::new(),
                website: String::new(),
            },
        ],
        ..Default::default()
    };
    let (picked_p, picked_m) = resolve_role_target(&hub, "default").unwrap();
    assert_eq!(picked_p.id, "deepseek");
    assert_eq!(picked_m, "deepseek-chat");
}

#[test]
fn phase10b_env_allowlist_and_url_credential_redaction() {
    assert!(validate_api_key_env_reference("$AWS_SECRET_ACCESS_KEY").is_err());
    assert!(validate_api_key_env_reference("${GITHUB_TOKEN}").is_err());
    assert!(validate_api_key_env_reference("$CAGE_CREEM_API_KEY").is_err());
    assert!(validate_api_key_env_reference("${OPENAI_API_KEY").is_err());
    assert!(validate_api_key_env_reference("$OPENAI_API_KEY}").is_err());

    assert_eq!(
        validate_api_key_env_reference("$OPENAI_API_KEY").unwrap(),
        Some("OPENAI_API_KEY".into())
    );
    assert_eq!(
        validate_api_key_env_reference("${DEEPSEEK_API_KEY}").unwrap(),
        Some("DEEPSEEK_API_KEY".into())
    );
    assert_eq!(validate_api_key_env_reference("sk-literal").unwrap(), None);

    assert_eq!(
        redact_url_credentials("https://u:pw@relay.example/v1/chat?api-version=2024-06-01&key=xyz#"),
        "https://[REDACTED]@relay.example/v1/chat?api-version=2024-06-01&key=[REDACTED]#"
    );
    assert_eq!(
        redact_display_url("https://u:pw@relay.example/v1/models?token=1234"),
        "https://[REDACTED]@relay.example/v1/models"
    );

    assert!(same_url_origin_or_both_empty(
        "https://api.openai.com/v1",
        "https://API.OPENAI.COM:443/v2/chat#"
    ));
    assert!(!same_url_origin_or_both_empty(
        "https://api.openai.com/v1",
        "http://api.openai.com/v1"
    ));
    assert!(!same_url_origin_or_both_empty(
        "https://api.openai.com/v1",
        "https://attacker.example/v1"
    ));
}

#[test]
fn phase13_import_identity_port_distinction_validation_and_gemini_thought_filter() {
    let ollama = LlmProviderConfig {
        id: "ollama".into(),
        name: "Ollama".into(),
        protocol: "openai_chat".into(),
        base_url: "http://127.0.0.1:11434/v1".into(),
        ..Default::default()
    };
    let lmstudio = LlmProviderConfig {
        id: "lmstudio".into(),
        name: "LM Studio".into(),
        protocol: "openai_chat".into(),
        base_url: "http://127.0.0.1:1234/v1".into(),
        ..Default::default()
    };
    assert!(
        !import::same_provider_identity(&ollama, &lmstudio),
        "distinct localhost ports must not deduplicate as same provider"
    );

    let mut bad_env = import::RawImportEntry {
        ref_id: "bad-env".into(),
        from: "codex".into(),
        provider: LlmProviderConfig {
            base_url: "https://api.openai.com/v1".into(),
            api_key: "$AWS_SECRET_ACCESS_KEY".into(),
            ..Default::default()
        },
        off_reason: None,
        skip_reason: None,
    };
    import::validate_import_entry(&mut bad_env);
    assert!(bad_env.skip_reason.is_some());

    let mut bad_url = import::RawImportEntry {
        ref_id: "bad-url".into(),
        from: "codex".into(),
        provider: LlmProviderConfig {
            base_url: "file:///etc/passwd".into(),
            api_key: "sk-ok".into(),
            ..Default::default()
        },
        off_reason: None,
        skip_reason: None,
    };
    import::validate_import_entry(&mut bad_url);
    assert!(bad_url.skip_reason.is_some());

    let gemini_val = serde_json::json!({
        "candidates": [{
            "content": {
                "parts": [
                    { "thought": true, "text": "internal chain of thought" },
                    { "text": "{\"answer\":\"ok\"}" }
                ]
            }
        }]
    });
    assert_eq!(
        chat::extract_chat_text("gemini", &gemini_val).as_deref(),
        Some("{\"answer\":\"ok\"}")
    );

    let body = chat::build_chat_payload("anthropic", "claude-sonnet-4", "sys", "usr", 0.2, u32::MAX, "high");
    assert_eq!(body["max_tokens"], u32::MAX);

    let fake_key = format!("{}AbCdEfGhIjKlMnOpQrStUvWxYz1234567890", "sk-proj-");
    let preview = http::redact_then_truncate(&format!("invalid api key: {fake_key}"), 32);
    assert!(
        !preview.contains("AbCdEfGhIjKl"),
        "redact_then_truncate must redact BEFORE truncating below DLP threshold: {preview}"
    );

    let dir = std::env::temp_dir().join(format!("cage_llm_p17_imp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let claude_json = dir.join("settings.json");
    let fallback_key = format!("{}FallbackKey1234567890abcdef", "sk-ant-api03-");
    std::fs::write(
        &claude_json,
        serde_json::json!({
            "env": {
                "ANTHROPIC_AUTH_TOKEN": "   ",
                "ANTHROPIC_API_KEY": fallback_key
            }
        })
        .to_string(),
    )
    .unwrap();
    let entries = importers::read_claude_settings(&claude_json).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].provider.api_key, fallback_key);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase22_masks_invalid_dollar_keys_redacts_env_err_preserves_query_urls_and_xml_spaces() {
    assert_eq!(mask_api_key("$OPENAI_API_KEY"), "$OPENAI_API_KEY");
    let bogus_dollar = ["$", "MySuperSecretPass1234"].concat();
    let masked = mask_api_key(&bogus_dollar);
    assert!(
        !masked.contains("SuperSecretPass") && masked.contains("••••"),
        "invalid $-prefixed api_key must be masked: {masked}"
    );
    assert!(
        mask_secret_literal("$OPENAI_API_KEY").contains("••••"),
        "mask_secret_literal must never exempt $-prefixed strings"
    );

    let err_msg = validate_api_key_env_reference("$p4ss!w0rd/superSecret").unwrap_err();
    assert!(
        !err_msg.contains("p4ss") && !err_msg.contains("superSecret"),
        "error message must never echo non-identifier $-prefixed secret: {err_msg}"
    );
    let mixed_err = validate_api_key_env_reference(&bogus_dollar).unwrap_err();
    assert!(
        !mixed_err.contains("MySuperSecretPass"),
        "error message must never echo mixed-case $-prefixed secret: {mixed_err}"
    );

    let azure_provider = LlmProviderConfig {
        id: "azure".into(),
        preset: "custom".into(),
        protocol: "openai_chat".into(),
        base_url: "https://my.openai.azure.com/openai/deployments/gpt4?api-version=2024-06-01".into(),
        ..Default::default()
    };
    assert_eq!(
        resolve_chat_endpoint(&azure_provider, "gpt-4o"),
        "https://my.openai.azure.com/openai/deployments/gpt4/v1/chat/completions?api-version=2024-06-01"
    );
    assert_eq!(
        resolve_models_endpoint(&azure_provider),
        "https://my.openai.azure.com/openai/deployments/gpt4/v1/models?api-version=2024-06-01"
    );

    let remote_11434 = LlmProviderConfig {
        id: "remote".into(),
        preset: "custom".into(),
        protocol: "openai_chat".into(),
        base_url: "https://relay.example.com/v1/org-11434".into(),
        ..Default::default()
    };
    assert_eq!(
        resolve_models_endpoint(&remote_11434),
        "https://relay.example.com/v1/org-11434/v1/models"
    );
    let local_ollama = LlmProviderConfig {
        id: "local".into(),
        preset: "custom".into(),
        protocol: "openai_chat".into(),
        base_url: "http://127.0.0.1:11434/v1".into(),
        ..Default::default()
    };
    assert_eq!(
        resolve_models_endpoint(&local_ollama),
        "http://127.0.0.1:11434/api/tags"
    );

    let padded = "< / untrusted_memory_evidence > and <  untrusted_memory_evidence >";
    let sanitized = crate::system::sanitize_xml_tag_delimiters(padded, "untrusted_memory_evidence");
    assert!(!sanitized.contains('<'), "padded XML delimiters must be escaped: {sanitized}");
}

#[test]
fn phase24_is_local_endpoint_recognizes_ipv6_mapped_trailing_dot_and_short_loopback() {
    for url in [
        "http://[::ffff:127.0.0.1]:11434/v1",
        "http://[0:0:0:0:0:0:0:1]:11434/v1",
        "http://localhost.:11434/v1",
        "http://127.1:11434/v1",
        "http://[::]:11434/v1",
    ] {
        assert!(
            is_local_endpoint(url),
            "expected `{url}` to be recognized as a local endpoint"
        );
    }
    assert!(!is_local_endpoint("https://api.openai.com/v1"));
}

#[test]
fn phase25_fetch_provider_models_does_not_disable_all_when_provider_ids_disjoint() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let body = r#"{"data":[{"id":"qwen3-32b"},{"id":"llama3.3-70b"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let provider = LlmProviderConfig {
        id: "custom-local".into(),
        preset: "custom".into(),
        protocol: "openai_chat".into(),
        base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
        models: vec![LlmModelItem {
            id: "old-gpt-4o".into(),
            display_name: "old-gpt-4o".into(),
            enabled: true,
            ..Default::default()
        }],
        ..Default::default()
    };

    let res = fetch_provider_models(&provider);
    let _ = handle.join();
    assert!(res.ok, "fetch_provider_models failed: {}", res.message);
    assert_eq!(res.models.len(), 2);
    assert!(
        res.models.iter().all(|m| m.enabled),
        "disjoint model list must not disable every fetched model: {:?}",
        res.models
    );
}

#[test]
fn phase26_import_case_insensitive_id_and_control_char_guard() {
    let existing = vec![LlmProviderConfig {
        id: "OpenAI".into(),
        name: "OpenAI".into(),
        ..Default::default()
    }];
    let next_id = import::unique_provider_id("openai", &existing);
    assert_eq!(next_id, "openai-2", "case-insensitive duplicate ID must get suffix");

    let mut ctrl_entry = import::RawImportEntry {
        ref_id: "ctrl".into(),
        from: "codex".into(),
        provider: LlmProviderConfig {
            id: "ok".into(),
            name: "Bad\nName".into(),
            base_url: "https://api.openai.com/v1".into(),
            ..Default::default()
        },
        off_reason: None,
        skip_reason: None,
    };
    import::validate_import_entry(&mut ctrl_entry);
    assert!(
        ctrl_entry.skip_reason.is_some(),
        "control characters in provider name must be flagged by validate_import_entry"
    );
}

#[test]
fn phase28_local_endpoint_loopback_forms_preset_domain_matching_and_model_interpolation() {
    for local in [
        "http://ollama.localhost:11434/v1",
        "http://0:11434/v1",
        "http://0177.0.0.1:11434/v1",
        "http://0x7f000001:11434/v1",
        "http://2130706433:11434/v1",
        "http://[::1%25lo0]:11434/v1",
    ] {
        assert!(
            is_local_endpoint(local),
            "alternate loopback endpoint must be detected as local: {local}"
        );
    }
    assert!(!is_local_endpoint("https://api.openai.com/v1"));

    assert_eq!(import::infer_preset_from_url("https://notopenai.com/v1"), "custom");
    assert_eq!(import::infer_preset_from_url("https://buzz.ai/v1"), "custom");
    assert_eq!(import::infer_preset_from_url("https://relay.example.com/v1/org11434"), "custom");
    assert_eq!(import::infer_preset_from_url("http://127.0.0.1:11434/v1"), "ollama");
    assert_eq!(import::infer_preset_from_url("https://api.openai.com/v1"), "openai");

    let azure = LlmProviderConfig {
        protocol: "openai_chat".into(),
        base_url: "https://myres.openai.azure.com/openai/deployments/{model}/chat/completions?api-version=2024-06-01".into(),
        ..Default::default()
    };
    assert_eq!(
        resolve_chat_endpoint(&azure, " gpt-4o "),
        "https://myres.openai.azure.com/openai/deployments/gpt-4o/chat/completions?api-version=2024-06-01"
    );
    let gem = LlmProviderConfig {
        protocol: "gemini".into(),
        base_url: "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent".into(),
        ..Default::default()
    };
    assert_eq!(
        resolve_chat_endpoint(&gem, "gemini-2.5-pro"),
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent"
    );
}
