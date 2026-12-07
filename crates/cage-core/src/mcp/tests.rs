use super::discover::json_entry_to_managed;
use super::manage::sync_mcp_between_paths;
use super::*;
use serde_json::json;

#[test]
fn toggles_json_mcp_server_losslessly_with_backup() {
    let dir = std::env::temp_dir().join(format!("cage_mcp_json_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("mcp.json");
    fs::write(
        &cfg,
        r#"{"mcpServers":{"demo":{"command":"node","args":["server.js"]}}}"#,
    )
    .unwrap();

    let dis = toggle_mcp_at_path(&cfg, "Cursor", false, "demo", false, false).unwrap();
    assert!(!dis.enabled);
    assert!(dis.backup_path.is_some());

    let text = fs::read_to_string(&cfg).unwrap();
    assert!(text.contains("_cage_disabled_mcpServers"));

    let ena = toggle_mcp_at_path(&cfg, "Cursor", false, "demo", true, false).unwrap();
    assert!(ena.enabled);
    let text2 = fs::read_to_string(&cfg).unwrap();
    let v: Value = serde_json::from_str(&text2).unwrap();
    assert!(v["mcpServers"]["demo"].is_object());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn syncs_missing_mcp_servers_without_overwriting() {
    let dir = std::env::temp_dir().join(format!("cage_mcp_sync_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src_path = dir.join("claude.json");
    let dst_path = dir.join("codex.toml");
    fs::write(
        &src_path,
        r#"{"mcpServers":{"alpha":{"command":"npx","args":["-y","alpha"]},"beta":{"url":"http://127.0.0.1:4000/mcp"}}}"#,
    )
    .unwrap();
    fs::write(&dst_path, "[mcp_servers.alpha]\ncommand = \"custom\"\n").unwrap();

    let from = SourceSpec {
        id: "claude",
        label: "Claude Code",
        path: src_path,
        is_toml: false,
    };
    let to = SourceSpec {
        id: "codex",
        label: "Codex CLI",
        path: dst_path.clone(),
        is_toml: true,
    };

    let res = sync_mcp_between_paths(&from, &to, false).unwrap();
    assert_eq!(res.added, vec!["beta".to_string()]);
    assert_eq!(res.skipped_existing, vec!["alpha".to_string()]);
    let out = fs::read_to_string(&dst_path).unwrap();
    assert!(out.contains("command = \"custom\""));
    assert!(out.contains("http://127.0.0.1:4000/mcp"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn uninstalls_mcp_across_json_opencode_zcode_and_toml_with_backup() {
    let dir = std::env::temp_dir().join(format!("cage_mcp_uninstall_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let std_cfg = dir.join("claude.json");
    fs::write(
        &std_cfg,
        r#"{"mcpServers":{"keep":{"command":"node"},"rm_active":{"command":"npx"}},"_cage_disabled_mcpServers":{"rm_disabled":{"command":"py"}}}"#,
    )
    .unwrap();
    let dry = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_active", true).unwrap();
    assert!(dry.dry_run);
    assert!(fs::read_to_string(&std_cfg).unwrap().contains("rm_active"));

    let res1 = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_active", false).unwrap();
    assert!(res1.backup_path.is_some());
    let res2 = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_disabled", false).unwrap();
    assert_eq!(res2.removed_from, vec!["_cage_disabled_mcpServers".to_string()]);
    let v: Value = serde_json::from_str(&fs::read_to_string(&std_cfg).unwrap()).unwrap();
    assert!(v["mcpServers"]["keep"].is_object());
    assert!(v["mcpServers"].get("rm_active").is_none());
    assert!(v["_cage_disabled_mcpServers"].get("rm_disabled").is_none());

    let oc_cfg = dir.join("opencode.json");
    fs::write(&oc_cfg, r#"{"mcp":{"a":{"command":["npx","a"]},"b":{"command":["npx","b"]}}}"#).unwrap();
    uninstall_mcp_at_path(&oc_cfg, "opencode", "OpenCode", false, "a", false).unwrap();
    let ov: Value = serde_json::from_str(&fs::read_to_string(&oc_cfg).unwrap()).unwrap();
    assert!(ov["mcp"].get("a").is_none());
    assert!(ov["mcp"].get("b").is_some());

    let zc_cfg = dir.join("zcode.json");
    fs::write(&zc_cfg, r#"{"mcp":{"servers":{"x":{"command":"x"},"y":{"command":"y"}}}}"#).unwrap();
    uninstall_mcp_at_path(&zc_cfg, "zcode", "ZCode", false, "x", false).unwrap();
    let zv: Value = serde_json::from_str(&fs::read_to_string(&zc_cfg).unwrap()).unwrap();
    assert!(zv["mcp"]["servers"].get("x").is_none());
    assert!(zv["mcp"]["servers"].get("y").is_some());

    let toml_cfg = dir.join("config.toml");
    fs::write(
        &toml_cfg,
        "[mcp_servers.keep]\ncommand = \"node\"\n\n[mcp_servers.remove_me]\ncommand = \"npx\"\n\n[mcp_servers.remove_me.env]\nFOO = \"bar\"\n",
    )
    .unwrap();
    uninstall_mcp_at_path(&toml_cfg, "codex", "Codex CLI", true, "remove_me", false).unwrap();
    let parsed: toml::Value = fs::read_to_string(&toml_cfg).unwrap().parse().unwrap();
    let tbl = parsed["mcp_servers"].as_table().unwrap();
    assert!(tbl.contains_key("keep"));
    assert!(!tbl.contains_key("remove_me"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn uninstalls_real_skill_symlink_skill_and_blocks_unsafe_paths() {
    let fake_home = std::env::temp_dir().join(format!("cage_skill_home_{}", std::process::id()));
    let _ = fs::remove_dir_all(&fake_home);

    let real_skill = fake_home.join(".claude").join("skills").join("my-skill");
    let shared_skill = fake_home.join(".agents").join("skills").join("shared-skill");
    let sym_skill = fake_home.join(".claude").join("skills").join("shared-skill");
    let rule_file = fake_home.join(".gemini").join("config").join("rules").join("custom.md");
    let secret_file = fake_home.join(".ssh").join("id_ed25519");

    fs::create_dir_all(&real_skill).unwrap();
    fs::create_dir_all(&shared_skill).unwrap();
    fs::create_dir_all(rule_file.parent().unwrap()).unwrap();
    fs::create_dir_all(secret_file.parent().unwrap()).unwrap();
    fs::write(real_skill.join("SKILL.md"), "# My Skill\ndescription: test\n").unwrap();
    fs::write(shared_skill.join("SKILL.md"), "# Shared Skill\n").unwrap();
    fs::write(&rule_file, "# Rule\n").unwrap();
    fs::write(&secret_file, "PRIVATE").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&shared_skill, &sym_skill).unwrap();

    let dry = uninstall_skill_at_path(&real_skill.join("SKILL.md"), &fake_home, true).unwrap();
    assert!(dry.dry_run);
    assert!(real_skill.exists());

    let res = uninstall_skill_at_path(&real_skill.join("SKILL.md"), &fake_home, false).unwrap();
    assert!(!real_skill.exists());
    assert!(PathBuf::from(res.trash_path.unwrap()).join("SKILL.md").exists());

    #[cfg(unix)]
    {
        let sres = uninstall_skill_at_path(&sym_skill.join("SKILL.md"), &fake_home, false).unwrap();
        assert!(sres.is_symlink);
        assert!(fs::symlink_metadata(&sym_skill).is_err());
        assert!(shared_skill.join("SKILL.md").exists());
    }

    let rres = uninstall_skill_at_path(&rule_file, &fake_home, false).unwrap();
    assert!(!rule_file.exists());
    assert!(rule_file.parent().unwrap().exists());
    assert!(PathBuf::from(rres.trash_path.unwrap()).exists());

    assert!(uninstall_skill_at_path(&secret_file, &fake_home, false).is_err());
    assert!(uninstall_skill_at_path(&fake_home.join(".claude").join("skills"), &fake_home, false).is_err());
    assert!(uninstall_skill_at_path(&fake_home.join(".claude/skills/../CLAUDE.md"), &fake_home, false).is_err());
    assert!(uninstall_skill_at_path(
        &fake_home.join(".gemini/antigravity/builtin/skills/plugin/SKILL.md"),
        &fake_home,
        false
    )
    .is_err());

    let _ = fs::remove_dir_all(&fake_home);
}

#[test]
fn phase6_trailing_slash_symlink_skill_unlinks_safely_and_inventory_redacts_secrets() {
    let fake_home = std::env::temp_dir().join(format!("cage_mcp_p6_{}", std::process::id()));
    let _ = fs::remove_dir_all(&fake_home);
    let shared = fake_home.join(".agents/skills/shared");
    let link = fake_home.join(".claude/skills/shared");
    fs::create_dir_all(&shared).unwrap();
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    fs::write(shared.join("SKILL.md"), "# Keep me\n").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&shared, &link).unwrap();
        let with_slash = PathBuf::from(format!("{}/", link.display()));
        let res = uninstall_skill_at_path(&with_slash, &fake_home, false).unwrap();
        assert!(res.is_symlink, "trailing slash must not hide symlink: {res:?}");
        assert!(fs::symlink_metadata(&link).is_err());
        assert!(shared.join("SKILL.md").exists(), "symlink target must remain intact");
    }

    let secret = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let spec = SourceSpec {
        id: "claude",
        label: "Claude Code",
        path: fake_home.join(".claude.json"),
        is_toml: false,
    };
    let entry = json_entry_to_managed(
        &spec,
        "secret_srv",
        &json!({ "command": "npx", "args": ["some-mcp", format!("--api-key={secret}")] }),
        true,
    );
    assert!(
        !entry.command_or_url.contains(&secret),
        "ManagedMcpServer.command_or_url must redact inline secrets: {}",
        entry.command_or_url
    );

    let _ = fs::remove_dir_all(&fake_home);
}

#[test]
fn toml_editor_preserves_comments_enabled_tools_multiline_and_headers() {
    let src = "# User header comment\n[mcp_servers.alpha] # keep comment\ncommand = \"node\"\nenabled_tools = [\"read\"]\n\n[mcp_servers.beta]\ncommand = \"python3\"\n";
    let disabled = set_toml_mcp_enabled_preserving_comments(src, "alpha", false);
    assert!(disabled.contains("# User header comment"));
    assert!(disabled.contains("enabled_tools = [\"read\"]"));
    assert!(disabled.contains("enabled = false"));
    let parsed: toml::Value = disabled.parse().unwrap();
    assert_eq!(parsed["mcp_servers"]["alpha"]["enabled"].as_bool(), Some(false));
    assert_eq!(
        parsed["mcp_servers"]["alpha"]["enabled_tools"][0].as_str(),
        Some("read")
    );

    let untouched = remove_toml_mcp_section_preserving_comments(src, "nonexistent");
    assert_eq!(untouched, src);

    let appended =
        append_toml_mcp_section_preserving_comments(src, "my.srv/v1", "/opt/bin/cage", &["mcp", "serve"]);
    let parsed_app: toml::Value = appended.parse().unwrap();
    assert_eq!(
        parsed_app["mcp_servers"]["my.srv/v1"]["command"].as_str(),
        Some("/opt/bin/cage")
    );

    let remote = json!({
        "httpUrl": "https://mcp.example.com/v1",
        "headers": { "X-Api": "abc" }
    });
    let oc = normalized_to_opencode_entry(&remote);
    assert_eq!(oc["url"], "https://mcp.example.com/v1");
    assert_eq!(oc["headers"]["X-Api"], "abc");
    let round = opencode_entry_to_normalized(&oc);
    assert_eq!(round["headers"]["X-Api"], "abc");
    let t = json_server_to_toml(&remote).unwrap();
    assert_eq!(t["url"].as_str(), Some("https://mcp.example.com/v1"));
    assert_eq!(t["http_headers"]["X-Api"].as_str(), Some("abc"));

    #[cfg(unix)]
    {
        let base = std::env::temp_dir().join(format!("cage_mcp_hardening_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let outside = base.join("outside_dir");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(outside.join("skills/target")).unwrap();
        fs::write(outside.join("skills/target/SKILL.md"), "# do not touch\n").unwrap();
        std::os::unix::fs::symlink(&outside, fake_home.join(".claude")).unwrap();

        let evil_path = fake_home.join(".claude/skills/target");
        let err = uninstall_skill_at_path(&evil_path, &fake_home, false);
        assert!(err.is_err(), "symlinked ~/.claude ancestor must be rejected");
        assert!(outside.join("skills/target/SKILL.md").exists());

        let cfg_path = base.join("cursor_mcp.json");
        fs::write(
            &cfg_path,
            json!({"mcpServers":{"s1":{"command":"node","enabled":false}}}).to_string(),
        )
        .unwrap();
        toggle_mcp_at_path_for_source_in(
            McpTarget {
                path: &cfg_path,
                source_id: "cursor",
                source_label: "Cursor",
                is_toml: false,
            },
            "s1",
            true,
            false,
            Some(&fake_home),
        )
        .unwrap();
        let after: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(after["mcpServers"]["s1"]["enabled"], json!(true));

        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn phase14_mcp_disabled_flag_quoted_toml_sync_comments_symlinks_and_antigravity_path() {
    let base = std::env::temp_dir().join(format!("cage_mcp_p14_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let fake_home = base.join("home");
    fs::create_dir_all(fake_home.join(".gemini/config")).unwrap();
    fs::create_dir_all(fake_home.join(".cursor")).unwrap();
    fs::create_dir_all(fake_home.join(".codex")).unwrap();

    let sources = default_sources_in(&fake_home);
    let agy = sources.iter().find(|s| s.id == "antigravity").unwrap();
    assert!(
        agy.path.ends_with(".gemini/config/mcp_config.json"),
        "expected fresh Antigravity path under .gemini/config/, got {}",
        agy.path.display()
    );

    let cursor_cfg = fake_home.join(".cursor/mcp.json");
    fs::write(
        &cursor_cfg,
        json!({
            "mcpServers": {
                "off_srv": { "command": "node", "args": ["a.js"], "disabled": true },
                "on_srv": { "command": "node", "args": ["b.js"] }
            }
        })
        .to_string(),
    )
    .unwrap();
    let specs = list_mcp_server_specs_in(Some(&fake_home), None);
    let off = specs.iter().find(|s| s.name == "off_srv").unwrap();
    assert!(!off.enabled, "disabled: true must be detected as disabled");
    let cursor_src = sources.iter().find(|s| s.id == "cursor").unwrap();
    let extracted = extract_normalized_entries(cursor_src).unwrap();
    assert!(
        !extracted.iter().any(|(n, _)| n == "off_srv"),
        "disabled: true server must not be synced"
    );
    toggle_mcp_at_path_for_source_in(
        McpTarget {
            path: &cursor_cfg,
            source_id: "cursor",
            source_label: "Cursor",
            is_toml: false,
        },
        "off_srv",
        true,
        false,
        Some(&fake_home),
    )
    .unwrap();
    let after_en: Value = serde_json::from_str(&fs::read_to_string(&cursor_cfg).unwrap()).unwrap();
    assert!(after_en["mcpServers"]["off_srv"].get("disabled").is_none());

    let codex_cfg = fake_home.join(".codex/config.toml");
    let toml_src = "# Keep user comment\n[mcp_servers.\"my.srv/v1\"]\nhttp_url = \"https://mcp.example.com/v1\"\nhttp_headers = { Authorization = \"Bearer tok\" }\nenabled = true\n";
    fs::write(&codex_cfg, toml_src).unwrap();
    let toggled = set_toml_mcp_enabled_preserving_comments(toml_src, "my.srv/v1", false);
    assert!(toggled.contains("# Keep user comment"), "quoted TOML toggle dropped comment: {toggled}");
    assert!(toggled.contains("enabled = false"));
    let removed = remove_toml_mcp_section_preserving_comments(toml_src, "my.srv/v1");
    assert!(removed.contains("# Keep user comment"));
    assert!(!removed.contains("my.srv/v1"));

    let codex_src = sources.iter().find(|s| s.id == "codex").unwrap();
    let codex_entries = extract_normalized_entries(codex_src).unwrap();
    let (_, norm_v) = codex_entries.iter().find(|(n, _)| n == "my.srv/v1").unwrap();
    assert_eq!(norm_v["url"], "https://mcp.example.com/v1");
    assert_eq!(norm_v["headers"]["Authorization"], "Bearer tok");
    assert!(norm_v.get("enabled").is_none());
    assert!(norm_v.get("http_url").is_none());

    manage::sync_mcp_between_paths_in(cursor_src, codex_src, false, Some(&fake_home)).unwrap();
    let synced_toml = fs::read_to_string(&codex_cfg).unwrap();
    assert!(
        synced_toml.contains("# Keep user comment"),
        "JSON -> Codex sync must preserve user comments: {synced_toml}"
    );
    let parsed_synced: toml::Value = synced_toml.parse().unwrap();
    assert!(parsed_synced["mcp_servers"].get("on_srv").is_some());

    #[cfg(unix)]
    {
        let outside = base.join("outside.json");
        fs::write(&outside, "{}").unwrap();
        let sym_claude = fake_home.join(".claude.json");
        std::os::unix::fs::symlink(&outside, &sym_claude).unwrap();
        let err = register_named_mcp_server_in(
            &fake_home,
            "claude",
            "cage",
            &["mcp", "serve"],
            "Cage",
            false,
        );
        assert!(err.is_err(), "symlinked ~/.claude.json must be rejected");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "{}");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase20_mcp_parent_symlink_check_codex_disabled_reenable_and_inline_table_fallback() {
    let base = std::env::temp_dir().join(format!(
        "cage_mcp_p20_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();

    #[cfg(unix)]
    {
        let real_dir = base.join("real_cursor");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(real_dir.join("mcp.json"), "{}").unwrap();
        std::os::unix::fs::symlink(&real_dir, home.join(".cursor")).unwrap();
        let err = validate_writable_config_path(&home.join(".cursor/mcp.json"), false);
        assert!(
            err.is_err(),
            "symlinked immediate parent dir ~/.cursor must be rejected when create_parents=false"
        );
    }

    let toml_dis = "[mcp_servers.alpha]\ncommand = \"/usr/bin/true\"\ndisabled = true\n";
    let reenabled = set_toml_mcp_enabled_preserving_comments(toml_dis, "alpha", true);
    let parsed: toml::Value = reenabled.parse().unwrap();
    let alpha = parsed["mcp_servers"]["alpha"].as_table().unwrap();
    assert_eq!(alpha.get("enabled").and_then(|v| v.as_bool()), Some(true));
    assert!(
        alpha.get("disabled").is_none(),
        "disabled = true must be cleared when enabling Codex MCP server: {reenabled}"
    );

    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(codex_dir.join("config.toml"), "model = \"gpt-5\"\nmcp_servers = {}\n").unwrap();
    let reg = register_named_mcp_server_in(
        &home,
        "codex",
        "cage",
        &["mcp", "serve"],
        "Cage",
        false,
    )
    .expect("inline mcp_servers = {} should succeed via toml::Value fallback");
    assert!(reg.enabled);
    let after: toml::Value = fs::read_to_string(codex_dir.join("config.toml"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(after["mcp_servers"].get("cage").is_some());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase23_mcp_toml_semantic_verification_env_coercion_and_json_sync_preserves_disabled() {
    let quoted_hdr = "[\"mcp_servers\".\"alpha\"]\ncommand = \"node\"\nenabled = true\n";
    let disabled = set_toml_mcp_enabled_preserving_comments(quoted_hdr, "alpha", false);
    let parsed: toml::Value = disabled.parse().unwrap();
    assert!(!is_toml_mcp_entry_enabled(&parsed["mcp_servers"]["alpha"]));

    let removed = remove_toml_mcp_section_preserving_comments(quoted_hdr, "alpha");
    let parsed_rm: toml::Value = removed.parse().unwrap();
    assert!(
        !parsed_rm
            .get("mcp_servers")
            .and_then(|v| v.as_table())
            .is_some_and(|t| t.contains_key("alpha")),
        "quoted [\"mcp_servers\".\"alpha\"] section must be removed cleanly"
    );

    let inline_server = "[mcp_servers]\nalpha = { command = \"node\", enabled = true }\n";
    let toggled_inline = set_toml_mcp_enabled_preserving_comments(inline_server, "alpha", false);
    let parsed_inline: toml::Value = toggled_inline.parse().unwrap();
    assert!(!is_toml_mcp_entry_enabled(&parsed_inline["mcp_servers"]["alpha"]));
    let removed_inline = remove_toml_mcp_section_preserving_comments(inline_server, "alpha");
    let parsed_rm_inline: toml::Value = removed_inline.parse().unwrap();
    assert!(parsed_rm_inline["mcp_servers"].get("alpha").is_none());

    let toml_val = json_server_to_toml(&json!({
        "command": "npx",
        "args": ["-y", "demo"],
        "env": { "PORT": 8080, "DEBUG": true, "MODE": "prod" }
    }))
    .unwrap();
    let env_tbl = toml_val.get("env").and_then(|v| v.as_table()).unwrap();
    assert_eq!(env_tbl.get("PORT").and_then(|v| v.as_str()), Some("8080"));
    assert_eq!(env_tbl.get("DEBUG").and_then(|v| v.as_str()), Some("true"));
    assert_eq!(env_tbl.get("MODE").and_then(|v| v.as_str()), Some("prod"));

    let base = std::env::temp_dir().join(format!("cage_mcp_p23_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::write(
        home.join(".claude.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "disabled_one": { "command": "npx", "args": ["a"] },
                "brand_new": { "command": "npx", "args": ["b"] }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        home.join(".cursor/mcp.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {},
            "_cage_disabled_mcpServers": {
                "disabled_one": { "command": "npx", "args": ["a"] }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let from_spec = SourceSpec {
        id: "claude",
        label: "Claude Code",
        path: home.join(".claude.json"),
        is_toml: false,
    };
    let to_spec = SourceSpec {
        id: "cursor",
        label: "Cursor",
        path: home.join(".cursor/mcp.json"),
        is_toml: false,
    };
    let sync_res = manage::sync_mcp_between_paths_in(&from_spec, &to_spec, false, Some(&home)).unwrap();
    assert!(
        sync_res.skipped_existing.contains(&"disabled_one".to_string()),
        "sync must skip servers parked in _cage_disabled_mcpServers"
    );
    assert_eq!(sync_res.added, vec!["brand_new".to_string()]);
    let cursor_after: Value =
        serde_json::from_str(&fs::read_to_string(home.join(".cursor/mcp.json")).unwrap()).unwrap();
    assert!(cursor_after["mcpServers"].get("disabled_one").is_none());
    assert!(cursor_after["_cage_disabled_mcpServers"].get("disabled_one").is_some());
    assert!(cursor_after["mcpServers"].get("brand_new").is_some());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase25_project_mcp_redacts_url_computes_risk_flags_and_enable_preserves_live_entry() {
    let base = std::env::temp_dir().join(format!("cage_mcp_p25_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let proj = base.join("proj");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let secret = ["sk-proj-", "ZyXwVuTsRqPoNmLkJiHgFeDcBa987654"].concat();
    fs::write(
        proj.join(".mcp.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "proj_remote": {
                    "url": format!("http://remote.example.com/mcp?api_key={secret}"),
                    "env": { "API_TOKEN": secret }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let ov = discover::get_mcp_overview_in(Some(&home), Some(&proj), Some(10), None);
    let srv = ov
        .servers
        .iter()
        .find(|s| s.name == "proj_remote")
        .expect("project MCP server discovered");
    assert!(
        !srv.command_or_url.contains(&secret),
        "project MCP command_or_url leaked secret: {}",
        srv.command_or_url
    );
    assert!(
        srv.risk_flags.iter().any(|f| f.contains("明文 HTTP")),
        "project MCP must compute risk_flags, got {:?}",
        srv.risk_flags
    );
    assert!(
        srv.risk_flags.iter().any(|f| f.contains("明文密钥")),
        "project MCP must flag plaintext env secrets, got {:?}",
        srv.risk_flags
    );

    let claude_cfg = home.join(".claude.json");
    fs::write(
        &claude_cfg,
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "dup_srv": { "command": "node", "args": ["new_live.js"] }
            },
            "_cage_disabled_mcpServers": {
                "dup_srv": { "command": "node", "args": ["stale_old.js"] }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let res = manage::toggle_mcp_at_path_for_source_in(
        manage::McpTarget {
            path: &claude_cfg,
            source_id: "claude",
            source_label: "Claude Code",
            is_toml: false,
        },
        "dup_srv",
        true,
        false,
        Some(&home),
    )
    .unwrap();
    assert!(res.enabled);
    let after: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
    assert_eq!(
        after["mcpServers"]["dup_srv"]["args"][0], "new_live.js",
        "enable with stale duplicate must preserve live mcpServers config"
    );
    assert!(
        after["_cage_disabled_mcpServers"].get("dup_srv").is_none(),
        "stale duplicate in _cage_disabled_mcpServers must be cleaned up"
    );

    let _ = fs::remove_dir_all(&base);
}
