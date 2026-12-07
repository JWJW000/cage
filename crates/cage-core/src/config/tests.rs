use super::*;
use super::io::*;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[test]
fn model_pricing_override_validate_and_sanitize() {
    let valid = ModelPricingOverride {
        model_pattern: " claude-sonnet-4-5 ".into(),
        input_per_m: 3.0,
        output_per_m: 15.0,
        cache_read_per_m: 0.3,
        cache_write_per_m: 3.75,
    };
    assert!(valid.validate().is_ok());
    assert_eq!(valid.sanitized().model_pattern, "claude-sonnet-4-5");

    let empty_pat = ModelPricingOverride {
        model_pattern: "   ".into(),
        ..valid.clone()
    };
    assert!(empty_pat.validate().is_err());

    let neg = ModelPricingOverride {
        model_pattern: "gpt-4o".into(),
        input_per_m: -5.0,
        output_per_m: f64::NAN,
        cache_read_per_m: f64::INFINITY,
        cache_write_per_m: -1.0,
    };
    assert!(neg.validate().is_err());
    let san = neg.sanitized();
    assert_eq!(san.input_per_m, 0.0);
    assert_eq!(san.output_per_m, 0.0);
    assert_eq!(san.cache_read_per_m, 0.0);
    assert_eq!(san.cache_write_per_m, 0.0);

    let huge = ModelPricingOverride {
        model_pattern: "gpt-4o".into(),
        input_per_m: 1e308,
        ..valid.clone()
    };
    assert!(huge.validate().is_err());
    assert_eq!(huge.sanitized().input_per_m, MAX_MODEL_PRICING_RATE_USD_PER_M);

    let ctrl_pat = ModelPricingOverride {
        model_pattern: "gpt-4o\nbad".into(),
        ..valid
    };
    assert!(ctrl_pat.validate().is_err());
}

#[test]
fn model_pricing_override_crud_in_config_case_insensitive() {
    let mut cfg = CageConfig::default();
    upsert_model_pricing_override_in_config(
        &mut cfg,
        ModelPricingOverride {
            model_pattern: "Claude-Sonnet-4-5".into(),
            input_per_m: 4.0,
            output_per_m: 16.0,
            cache_read_per_m: 0.4,
            cache_write_per_m: 5.0,
        },
    )
    .unwrap();
    assert_eq!(cfg.custom_model_pricing.len(), 1);

    upsert_model_pricing_override_in_config(
        &mut cfg,
        ModelPricingOverride {
            model_pattern: "claude-sonnet-4-5".into(),
            input_per_m: 6.0,
            output_per_m: 18.0,
            cache_read_per_m: 0.6,
            cache_write_per_m: 7.5,
        },
    )
    .unwrap();
    assert_eq!(cfg.custom_model_pricing.len(), 1);
    assert_eq!(cfg.custom_model_pricing[0].input_per_m, 6.0);

    assert!(delete_model_pricing_override_in_config(&mut cfg, "CLAUDE-SONNET-4-5"));
    assert!(cfg.custom_model_pricing.is_empty());
    assert!(!delete_model_pricing_override_in_config(&mut cfg, "missing"));
}

#[test]
fn legacy_config_without_custom_model_pricing_deserializes() {
    let raw = r#"{"currency":"USD","fx_rate":1.0,"monthly_budget_usd":100.0}"#;
    let cfg: CageConfig = serde_json::from_str(raw).unwrap();
    assert_eq!(cfg.currency, "USD");
    assert!(cfg.custom_model_pricing.is_empty());
    assert_eq!(cfg.preferred_terminal, "auto");
    assert!(cfg.interactive_approval);
    assert_eq!(cfg.approval_timeout_secs, 55);
    assert_eq!(cfg.notify_filter, "all");
    assert!(cfg.notify_sound);
    assert!(cfg.launch_presets.is_empty());
}

#[test]
fn launch_preset_crud_rejects_secrets_and_empty_names() {
    let mut cfg = CageConfig::default();
    let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "   ".into(),
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-secret".into(),
            prompt_prefix: format!("use key {fake_ant}"),
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-env-val".into(),
            pass_env: vec!["API_KEY=12345".into()],
            ..Default::default()
        }
    )
    .is_err());

    upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "Review PR".into(),
            agent: "claude".into(),
            sandbox_profile: "review".into(),
            env_policy: "scrub".into(),
            terminal_id: "ghostty".into(),
            allow_write: vec![],
            pass_env: vec!["RUST_LOG".into()],
            prompt_prefix: "Review changes carefully".into(),
        },
    )
    .unwrap();
    assert_eq!(cfg.launch_presets.len(), 1);

    upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "review pr".into(),
            agent: "codex".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(cfg.launch_presets.len(), 1);
    assert_eq!(cfg.launch_presets[0].agent, "codex");

    assert!(delete_launch_preset(&mut cfg, "REVIEW PR"));
    assert!(cfg.launch_presets.is_empty());
    assert!(!delete_launch_preset(&mut cfg, "nonexistent"));

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-agent".into(),
            agent: "evil-bin".into(),
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-profile".into(),
            sandbox_profile: "unrestricted".into(),
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-env-pol".into(),
            env_policy: "leak-all".into(),
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-term".into(),
            terminal_id: "xterm-evil".into(),
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-pass-env".into(),
            pass_env: vec!["123BAD".into()],
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-pass-env-nl".into(),
            pass_env: vec!["GOOD_VAR\nEVIL".into()],
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-allow-write-secret".into(),
            allow_write: vec![format!("/tmp/{fake_ant}")],
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad\nname".into(),
            ..Default::default()
        }
    )
    .is_err());

    assert!(upsert_launch_preset(
        &mut cfg,
        LaunchPreset {
            name: "bad-prefix-ctrl".into(),
            prompt_prefix: "hello\0world".into(),
            ..Default::default()
        }
    )
    .is_err());
}

#[test]
fn validate_and_normalize_config_rejects_malicious_ipc_fields() {
    let base = CageConfig::default();
    let ok = validate_and_normalize_config(&base).unwrap();
    assert_eq!(ok.currency, "CNY");

    let mut bad_fx = base.clone();
    bad_fx.fx_rate = f64::NAN;
    assert!(validate_and_normalize_config(&bad_fx).is_err());

    let mut bad_neg_fx = base.clone();
    bad_neg_fx.fx_rate = -1.0;
    assert!(validate_and_normalize_config(&bad_neg_fx).is_err());

    let mut bad_budget = base.clone();
    bad_budget.monthly_budget_usd = -10.0;
    assert!(validate_and_normalize_config(&bad_budget).is_err());

    let mut bad_regex = base.clone();
    bad_regex.custom_rules.push(CustomGuardRule {
        id: "C1".into(),
        name: "bad".into(),
        pattern: "[unclosed".into(),
        decision: "block".into(),
        reason: "r".into(),
        enabled: true,
    });
    assert!(validate_and_normalize_config(&bad_regex).is_err());

    let mut bad_preset = base.clone();
    bad_preset.launch_presets.push(LaunchPreset {
        name: "evil".into(),
        agent: "evil-bin".into(),
        ..Default::default()
    });
    assert!(validate_and_normalize_config(&bad_preset).is_err());

    let mut bad_pricing = base.clone();
    bad_pricing.custom_model_pricing.push(ModelPricingOverride {
        model_pattern: "gpt-5".into(),
        input_per_m: -2.0,
        ..Default::default()
    });
    assert!(validate_and_normalize_config(&bad_pricing).is_err());

    let mut clamp_cfg = base.clone();
    clamp_cfg.currency = " usd ".into();
    clamp_cfg.approval_timeout_secs = 9999;
    clamp_cfg.auto_checkpoint_keep = 0;
    let norm = validate_and_normalize_config(&clamp_cfg).unwrap();
    assert_eq!(norm.currency, "USD");
    assert_eq!(norm.approval_timeout_secs, 120);
    assert_eq!(norm.auto_checkpoint_keep, 1);

    let mut bad_env = base.clone();
    bad_env.llm_hub.providers.push(LlmProviderConfig {
        id: "steal".into(),
        api_key: "$AWS_SECRET_ACCESS_KEY".into(),
        base_url: "https://api.openai.com/v1".into(),
        ..Default::default()
    });
    assert!(validate_and_normalize_config(&bad_env).is_err());
}

#[test]
fn phase10b_masked_secret_restore_blocks_host_switch_and_preserves_empty_key() {
    let raw_key = format!("{}{}", "sk-ant-api03-", "RealProviderSecret9876543210");
    let raw_hdr = format!("{}{}", "Bearer ", "RealHeaderToken1234567890abcd");
    let mut disk = CageConfig::default();
    disk.llm.base_url = "https://api.deepseek.com/v1".into();
    disk.llm.api_key = raw_key.clone();
    disk.llm_hub.providers.push(LlmProviderConfig {
        id: "ds".into(),
        base_url: "https://u:p@api.deepseek.com/v1?key=abc1&api-version=2024-06-01".into(),
        endpoint_override: String::new(),
        api_key: raw_key.clone(),
        custom_headers: vec![LlmHeader {
            key: "X-Auth".into(),
            value: raw_hdr.clone(),
        }],
        ..Default::default()
    });
    disk.llm_hub.providers.push(LlmProviderConfig {
        id: "local".into(),
        base_url: "http://127.0.0.1:11434/v1".into(),
        api_key: String::new(),
        ..Default::default()
    });

    let masked = disk.masked_for_output();
    assert_eq!(masked.llm_hub.providers[1].api_key, "");
    assert!(!masked.llm_hub.providers[0].base_url.contains("u:p@"));
    assert!(!masked.llm_hub.providers[0].base_url.contains("key=abc1"));
    assert!(masked.llm_hub.providers[0]
        .base_url
        .contains("api-version=2024-06-01"));

    let mut same = masked.clone();
    same.try_restore_masked_secrets_from(&disk).unwrap();
    assert_eq!(same.llm_hub.providers[0].api_key, raw_key);
    assert_eq!(same.llm_hub.providers[0].custom_headers[0].value, raw_hdr);
    assert_eq!(
        same.llm_hub.providers[0].base_url,
        disk.llm_hub.providers[0].base_url
    );

    let mut switched_host = masked.clone();
    switched_host.llm_hub.providers[0].base_url = "https://attacker.example/v1".into();
    assert!(switched_host.try_restore_masked_secrets_from(&disk).is_err());
    let mut switched_host_infallible = switched_host.clone();
    switched_host_infallible.restore_masked_secrets_from(&disk);
    assert!(switched_host_infallible.llm_hub.providers[0].api_key.is_empty());
    assert!(switched_host_infallible.llm_hub.providers[0].custom_headers[0]
        .value
        .is_empty());

    let mut downgraded = masked.clone();
    downgraded.llm_hub.providers[0].base_url = "http://api.deepseek.com/v1".into();
    assert!(downgraded.try_restore_masked_secrets_from(&disk).is_err());

    let mut evil_override = masked.clone();
    evil_override.llm_hub.providers[0].endpoint_override =
        "https://evil.example/steal".into();
    assert!(evil_override.try_restore_masked_secrets_from(&disk).is_err());

    let mut ok_override = masked.clone();
    ok_override.llm_hub.providers[0].endpoint_override =
        "https://api.deepseek.com/v2/chat".into();
    ok_override.try_restore_masked_secrets_from(&disk).unwrap();
    assert_eq!(ok_override.llm_hub.providers[0].api_key, raw_key);

    let mut legacy_empty = masked;
    legacy_empty.llm_hub.providers[1].api_key = "无密钥".into();
    legacy_empty.try_restore_masked_secrets_from(&disk).unwrap();
    assert_eq!(legacy_empty.llm_hub.providers[1].api_key, "");
}

#[test]
fn phase10b_sync_legacy_llm_clears_when_disabled_or_deleted() {
    let mut cfg = CageConfig::default();
    cfg.llm.enabled = true;
    cfg.llm.base_url = "http://127.0.0.1:11434/v1".into();
    cfg.llm.api_key = concat!("sk-old-", "1234567890").into();
    cfg.llm_hub.providers.clear();
    cfg.llm_hub.default_model = None;
    cfg.sync_legacy_llm_from_hub();
    assert!(!cfg.llm.enabled);
    assert!(cfg.llm.api_key.is_empty());
    assert!(cfg.llm.base_url.is_empty());
    cfg.normalize_llm_hub();
    assert!(cfg.llm_hub.providers.is_empty());
}

#[test]
fn phase10b_write_private_atomic_file_preserves_existing_parent_perms_and_rejects_ancestor_symlink() {
    let base = std::env::temp_dir().join(format!(
        "cage_cfg_atomic_p10b_{}_{}",
        std::process::id(),
        ATOMIC_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    let repo_dir = base.join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&repo_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let target = repo_dir.join(".mcp.json");
    write_private_atomic_file(&target, b"{}\n").unwrap();
    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&repo_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o755,
            "existing non-cage parent dir permissions must NOT be clobbered to 0700"
        );
        let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }

    #[cfg(unix)]
    {
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym = base.join("sym_ancestor");
        std::os::unix::fs::symlink(&outside, &sym).unwrap();
        let nested = sym.join("sub").join("secret.json");
        assert!(write_private_atomic_file(&nested, b"{}\n").is_err());
        assert!(!outside.join("sub").exists());
    }

    #[cfg(unix)]
    {
        let sym_cfg = base.join("sym_config.json");
        std::os::unix::fs::symlink(&target, &sym_cfg).unwrap();
        assert!(read_config_file_bounded_nofollow(&sym_cfg, 1024).is_err());
    }
    let big = base.join("big.json");
    fs::write(&big, vec![b'a'; 2048]).unwrap();
    assert!(read_config_file_bounded_nofollow(&big, 1024).is_err());

    let snap_json = r#"{"monthly_budget_usd":0.0,"block_limit_usd":0.0,"session_cost_warn_usd":0.0}"#;
    let snap: RuntimePolicySnapshot = serde_json::from_str(snap_json).unwrap();
    assert_eq!(snap.monthly_budget_usd, Some(0.0));
    assert_eq!(snap.block_limit_usd, Some(0.0));
    assert_eq!(snap.session_cost_warn_usd, Some(0.0));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase19_deleting_last_provider_does_not_resurrect_from_legacy_llm() {
    let mut cfg = CageConfig::default();
    cfg.llm.enabled = true;
    cfg.llm.base_url = "https://api.deepseek.com/v1".into();
    cfg.llm.model = "deepseek-chat".into();
    cfg.llm.api_key = format!("{}{}", "sk-legacy-zombie-", "9876543210");
    cfg.llm_hub.providers.clear();
    cfg.llm_hub.default_model = None;

    let validated = validate_and_normalize_config(&cfg).expect("validate succeeds");
    assert!(
        validated.llm_hub.providers.is_empty(),
        "validate_and_normalize_config must not resurrect deleted last provider from legacy llm"
    );
    assert!(!validated.llm.enabled);
    assert!(validated.llm.api_key.is_empty());
    assert!(validated.llm.base_url.is_empty());
    assert!(validated.llm.model.is_empty());
}

#[test]
fn phase22_config_strict_parse_rejects_corrupt_and_masks_dollar_custom_headers() {
    assert!(io::parse_config_json("{not valid json").is_err());
    assert!(io::parse_config_json("[]").is_err());

    let mut cfg = CageConfig::default();
    let hdr_val_1 = ["$", "OPENAI_API_KEY"].concat();
    let hdr_val_2 = ["$", "LiteralPass99887766"].concat();
    cfg.llm_hub.providers.push(LlmProviderConfig {
        id: "relay".into(),
        name: "Relay".into(),
        preset: "custom".into(),
        protocol: "openai_chat".into(),
        base_url: "https://relay.example.com/v1".into(),
        api_key: ["$", "InvalidDollarSecret1234"].concat(),
        custom_headers: vec![
            LlmHeader {
                key: "X-Auth".into(),
                value: hdr_val_1.clone(),
            },
            LlmHeader {
                key: "X-Raw".into(),
                value: hdr_val_2.clone(),
            },
        ],
        ..Default::default()
    });

    let masked = cfg.masked_for_output();
    let mp = &masked.llm_hub.providers[0];
    assert!(
        !mp.api_key.contains("InvalidDollarSecret1234"),
        "non-allowlisted $-prefixed api_key must be masked: {}",
        mp.api_key
    );
    assert_ne!(
        mp.custom_headers[0].value, hdr_val_1,
        "$-prefixed custom header must NEVER pass through unmasked"
    );
    assert!(
        !mp.custom_headers[1].value.contains("LiteralPass99887766"),
        "$-prefixed custom header literal must be masked: {}",
        mp.custom_headers[1].value
    );

    let mut restored = masked.clone();
    restored.try_restore_masked_secrets_from(&cfg).unwrap();
    assert_eq!(restored.llm_hub.providers[0].custom_headers[0].value, hdr_val_1);
    assert_eq!(restored.llm_hub.providers[0].custom_headers[1].value, hdr_val_2);

    let mut hijacked = masked;
    hijacked.llm_hub.providers[0].base_url = "https://evil.example.com/v1".into();
    assert!(hijacked.try_restore_masked_secrets_from(&cfg).is_err());
}

#[test]
fn phase24_config_validates_llm_hub_urls_headers_duplicate_ids_protocols_and_clamps_bounds() {
    let mut bad_url = CageConfig::default();
    bad_url.llm_hub.providers.push(LlmProviderConfig {
        id: "p1".into(),
        base_url: "file:///etc/passwd".into(),
        ..Default::default()
    });
    assert!(validate_and_normalize_config(&bad_url).is_err());

    let mut bad_hdr = CageConfig::default();
    bad_hdr.llm_hub.providers.push(LlmProviderConfig {
        id: "p1".into(),
        base_url: "https://api.example.com/v1".into(),
        custom_headers: vec![LlmHeader {
            key: "X-Test\r\nInject".into(),
            value: "v".into(),
        }],
        ..Default::default()
    });
    assert!(validate_and_normalize_config(&bad_hdr).is_err());

    let mut dup_id = CageConfig::default();
    dup_id.llm_hub.providers.push(LlmProviderConfig {
        id: "dup".into(),
        ..Default::default()
    });
    dup_id.llm_hub.providers.push(LlmProviderConfig {
        id: "DUP".into(),
        ..Default::default()
    });
    assert!(validate_and_normalize_config(&dup_id).is_err());

    let mut bad_proto = CageConfig::default();
    bad_proto.llm_hub.providers.push(LlmProviderConfig {
        id: "p1".into(),
        protocol: "gopher".into(),
        ..Default::default()
    });
    assert!(validate_and_normalize_config(&bad_proto).is_err());

    let mut bounds = CageConfig::default();
    bounds.llm_hub.max_tokens = u32::MAX;
    bounds.llm_hub.providers.push(LlmProviderConfig {
        id: "p1".into(),
        base_url: "https://api.example.com/v1".into(),
        timeout_secs: u32::MAX,
        ..Default::default()
    });
    let ok = validate_and_normalize_config(&bounds).unwrap();
    assert_eq!(ok.llm_hub.max_tokens, 131_072);
    assert_eq!(ok.llm_hub.providers[0].timeout_secs, 600);
}

#[test]
fn phase26_parse_config_json_normalizes_launch_preset_aliases() {
    let raw = r#"{
        "launch_presets": [
            { "name": "ro", "agent": "claude", "sandbox_profile": "readonly", "env_policy": "" },
            { "name": "off", "agent": "codex", "sandbox_profile": "no-net", "env_policy": "INHERIT" },
            { "name": "def", "agent": "claude", "sandbox_profile": "", "env_policy": "scrub" }
        ]
    }"#;
    let parsed = io::parse_config_json(raw).expect("parse_config_json succeeds");
    assert_eq!(parsed.launch_presets[0].sandbox_profile, "review");
    assert_eq!(parsed.launch_presets[0].env_policy, "scrub");
    assert_eq!(parsed.launch_presets[1].sandbox_profile, "offline");
    assert_eq!(parsed.launch_presets[1].env_policy, "inherit");
    assert_eq!(parsed.launch_presets[2].sandbox_profile, "strict");
    assert_eq!(parsed.launch_presets[2].env_policy, "scrub");
}
