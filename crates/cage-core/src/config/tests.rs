use super::*;
use std::fs;

#[test]
fn legacy_config_with_old_fields_deserializes_cleanly() {
    let legacy = r#"{
        "currency": "USD",
        "fx_rate": 7.25,
        "monthly_budget_usd": 80.0,
        "preferred_terminal": "ghostty",
        "llm": { "enabled": true, "model": "deepseek-chat" },
        "memory_watch_roots": ["/tmp/foo"],
        "custom_model_pricing": []
    }"#;
    let cfg = io::parse_config_json(legacy).expect("legacy config must deserialize");
    assert_eq!(cfg.preferred_terminal, "ghostty");
    assert_eq!(cfg.default_agent, "claude");
    assert_eq!(cfg.default_land_strategy, "squash");
    assert_eq!(cfg.default_sandbox_profile, "off");
}

#[test]
fn validate_config_rejects_invalid_modes_and_normalizes_valid_fields() {
    let cfg = CageConfig {
        default_agent: "CODEX".into(),
        default_sandbox_profile: "Workspace".into(),
        default_land_strategy: "MERGE".into(),
        preferred_terminal: "Ghostty".into(),
        approval_timeout_secs: 999,
        ..CageConfig::default()
    };
    let norm = validate_and_normalize_config(&cfg).unwrap();
    assert_eq!(norm.default_agent, "codex");
    assert_eq!(norm.default_sandbox_profile, "workspace");
    assert_eq!(norm.default_land_strategy, "merge");
    assert_eq!(norm.preferred_terminal, "ghostty");
    assert_eq!(norm.approval_timeout_secs, 120);

    let bad = CageConfig {
        default_agent: "evil_agent".into(),
        ..CageConfig::default()
    };
    assert!(validate_and_normalize_config(&bad).is_err());

    let bad_land = CageConfig {
        default_land_strategy: "rebase-force".into(),
        ..CageConfig::default()
    };
    assert!(validate_and_normalize_config(&bad_land).is_err());
}

#[test]
fn write_private_atomic_file_refuses_symlinks_and_sets_0600() {
    let dir = std::env::temp_dir().join(format!("cage_cfg_atomic_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("cfg.json");
    write_private_atomic_file(&target, b"{}\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"keep").unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(write_private_atomic_file(&link, b"pwn").is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
    }
    let _ = fs::remove_dir_all(&dir);
}
