use super::discover::{find_all_cli_binaries_in, proc_matches_agent, RunningProc};
use super::registry::AGENT_SPECS;
use super::uninstall::{
    assert_safe_agent_target, build_agent_uninstall_plan_in, execute_agent_uninstall_in,
    extract_brew_formula_from_path, extract_brew_prefix_and_formula_from_path,
    extract_npm_package_with_prefix,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

    #[test]
    fn registry_ids_are_unique() {
        let mut set = HashSet::new();
        for s in AGENT_SPECS {
            assert!(set.insert(s.id), "duplicate agent spec id: {}", s.id);
        }
        assert!(AGENT_SPECS.len() >= 24);
    }

    #[test]
    fn extracts_npm_and_brew_packages_from_resolved_paths() {
        let home = Path::new("/Users/dev");
        let scoped = Path::new("/Users/dev/.nvm/versions/node/v22.23.2/lib/node_modules/@openai/codex/bin/codex.js");
        let (_, npm_bin, pkg) = extract_npm_package_with_prefix(scoped, home).unwrap();
        assert_eq!(pkg, "@openai/codex");
        assert_eq!(npm_bin, PathBuf::from("/Users/dev/.nvm/versions/node/v22.23.2/bin/npm"));

        let unscoped = Path::new("/opt/homebrew/lib/node_modules/opencode-cli/bin.js");
        let (_, _, pkg2) = extract_npm_package_with_prefix(unscoped, home).unwrap();
        assert_eq!(pkg2, "opencode-cli");

        let brew = Path::new("/opt/homebrew/Cellar/aider/0.82.0/bin/aider");
        assert_eq!(extract_brew_formula_from_path(brew).as_deref(), Some("aider"));

        assert!(extract_npm_package_with_prefix(Path::new("/tmp/evil/lib/node_modules/pkg/bin.js"), home).is_none());
        assert!(extract_npm_package_with_prefix(Path::new("/tmp/untrusted/.npm-global/lib/node_modules/pkg/bin.js"), home).is_none());
        assert!(extract_npm_package_with_prefix(Path::new("/tmp/repo/.volta/x/lib/node_modules/pkg/bin.js"), home).is_none());
        assert!(extract_npm_package_with_prefix(Path::new("/Users/other/.nvm/versions/node/v22/lib/node_modules/pkg/bin.js"), home).is_none());
        assert!(extract_npm_package_with_prefix(Path::new("/opt/homebrew/lib/node_modules/--evil/bin.js"), home).is_none());
        assert!(extract_brew_formula_from_path(Path::new("/tmp/Cellar/aider/1.0/bin/aider")).is_none());
        assert!(extract_brew_formula_from_path(Path::new("/opt/homebrew/Cellar/--force/1.0/bin/x")).is_none());
    }

    #[test]
    fn process_matching_avoids_dsh_handshake_false_positive_and_detects_bare_claude() {
        let dsh_spec = AGENT_SPECS.iter().find(|s| s.id == "deepseek-harness").unwrap();
        let claude_spec = AGENT_SPECS.iter().find(|s| s.id == "claude").unwrap();
        let claude_desktop_spec = AGENT_SPECS.iter().find(|s| s.id == "claude-desktop").unwrap();

        let crashpad = RunningProc {
            name: "chrome_crashpad_handler".into(),
            argv: vec![
                "/applications/google chrome.app/contents/frameworks/crashpad_handler".into(),
                "--handshake-fd=9".into(),
            ],
        };
        assert!(!proc_matches_agent(&crashpad, dsh_spec), "crashpad --handshake-fd must not match deepseek-harness");

        let bare_dsh = RunningProc {
            name: "dsh".into(),
            argv: vec!["/users/dev/.local/bin/dsh".into()],
        };
        assert!(proc_matches_agent(&bare_dsh, dsh_spec));

        let bare_claude = RunningProc {
            name: "claude".into(),
            argv: vec!["/users/dev/.local/bin/claude".into()],
        };
        assert!(proc_matches_agent(&bare_claude, claude_spec), "bare claude CLI must be detected as running");
        assert!(!proc_matches_agent(&bare_claude, claude_desktop_spec));

        let desktop_claude = RunningProc {
            name: "claude".into(),
            argv: vec!["/applications/claude.app/contents/macos/claude".into()],
        };
        assert!(proc_matches_agent(&desktop_claude, claude_desktop_spec));
        assert!(!proc_matches_agent(&desktop_claude, claude_spec), "Claude Desktop must not trigger Claude Code CLI");
    }

    #[test]
    fn cli_finder_rejects_directory_symlinks_and_t3code_does_not_double_count() {
        let root = std::env::temp_dir().join(format!("cage_agent_unit9a1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fake_home = root.join("home");
        let t3_bin = fake_home.join(".t3/bin");
        fs::create_dir_all(&t3_bin).unwrap();
        let t3_exe = t3_bin.join("t3");
        fs::write(&t3_exe, "#!/bin/sh\necho hi\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&t3_exe, fs::Permissions::from_mode(0o755)).unwrap();
            let dir_target = root.join("some_dir");
            fs::create_dir_all(&dir_target).unwrap();
            std::os::unix::fs::symlink(&dir_target, t3_bin.join("claude")).unwrap();
        }
        assert!(
            find_all_cli_binaries_in(std::slice::from_ref(&t3_bin), &["claude"]).is_empty(),
            "symlink to directory must not be treated as CLI binary"
        );
        let t3_spec = AGENT_SPECS.iter().find(|s| s.id == "t3code").unwrap();
        let plan = build_agent_uninstall_plan_in(
            t3_spec,
            &fake_home,
            &[],
            std::slice::from_ref(&t3_bin),
            false,
            false,
        )
        .unwrap();
        assert_eq!(plan.program_items.len(), 1, "t3/bin should collapse child t3/bin/t3: {:?}", plan.program_items);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_finder_ignores_directories_and_non_executables() {
        let dir = std::env::temp_dir().join(format!("cage_agent_cli_find_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("codex")).unwrap();
        fs::write(dir.join("claude"), b"not executable").unwrap();
        let found = find_all_cli_binaries_in(std::slice::from_ref(&dir), &["codex", "claude"]);
        assert!(found.is_empty(), "must not match directories or non-executable files: {found:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn assert_safe_agent_target_blocks_system_prefixes_and_symlinked_parents() {
        let root = std::env::temp_dir().join(format!("cage_agent_sym_parent_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fake_home = root.join("home");
        let docs = fake_home.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("settings.json"), b"{}").unwrap();

        assert!(assert_safe_agent_target(Path::new("/System/Library/CoreServices"), &fake_home).is_err());
        assert!(assert_safe_agent_target(Path::new("/usr/bin/python3"), &fake_home).is_err());
        #[cfg(target_os = "macos")]
        assert!(assert_safe_agent_target(Path::new("/applications"), &fake_home).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&docs, fake_home.join(".gemini")).unwrap();
            assert!(
                assert_safe_agent_target(&fake_home.join(".gemini/settings.json"), &fake_home).is_err(),
                "symlinked parent ~/.gemini must block deletion of child"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blocks_protected_running_and_forbidden_root_paths() {
        let fake_home = std::env::temp_dir().join(format!("cage_agent_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_home);
        fs::create_dir_all(&fake_home).unwrap();

        assert!(assert_safe_agent_target(Path::new("/Applications"), &fake_home).is_err());
        assert!(assert_safe_agent_target(&fake_home, &fake_home).is_err());
        assert!(assert_safe_agent_target(&fake_home.join(".gemini"), &fake_home).is_err());
        assert!(assert_safe_agent_target(&fake_home.join(".agents"), &fake_home).is_err());
        assert!(assert_safe_agent_target(&fake_home.join(".config"), &fake_home).is_err());

        let shared_spec = AGENT_SPECS.iter().find(|s| s.id == "shared-agents").unwrap();
        let shared_plan = build_agent_uninstall_plan_in(shared_spec, &fake_home, &[], &[], false, false).unwrap();
        assert!(shared_plan.protected);
        assert!(execute_agent_uninstall_in(&shared_plan, &fake_home, true, false).is_err());

        let _ = fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn uninstalls_agent_program_vs_config_and_protects_shared_gemini_dir() {
        let root = std::env::temp_dir().join(format!("cage_agent_sandbox_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fake_home = root.join("home");
        let fake_apps = root.join("Applications");
        let fake_bin = fake_home.join(".local/bin");
        fs::create_dir_all(&fake_apps).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();

        let app_dir = fake_apps.join("ZCode.app");
        let app_inner = app_dir.join("Contents/Resources/zcode.cjs");
        fs::create_dir_all(app_inner.parent().unwrap()).unwrap();
        fs::write(&app_inner, "// fake app").unwrap();
        let cli_link = fake_bin.join("zcode");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&app_inner, &cli_link).unwrap();
        let zcode_cfg = fake_home.join(".zcode");
        fs::create_dir_all(&zcode_cfg).unwrap();
        fs::write(zcode_cfg.join("AGENTS.md"), "# ZCode").unwrap();

        let zcode_spec = AGENT_SPECS.iter().find(|s| s.id == "zcode").unwrap();

        let running_plan = build_agent_uninstall_plan_in(
            zcode_spec,
            &fake_home,
            std::slice::from_ref(&fake_apps),
            std::slice::from_ref(&fake_bin),
            true,
            false,
        )
        .unwrap();
        assert!(execute_agent_uninstall_in(&running_plan, &fake_home, false, true).is_ok());
        assert!(execute_agent_uninstall_in(&running_plan, &fake_home, false, false).is_err());

        let plan = build_agent_uninstall_plan_in(
            zcode_spec,
            &fake_home,
            std::slice::from_ref(&fake_apps),
            std::slice::from_ref(&fake_bin),
            false,
            false,
        )
        .unwrap();
        assert_eq!(plan.program_items.len(), 2);
        assert_eq!(plan.config_items.len(), 1);

        let res_prog = execute_agent_uninstall_in(&plan, &fake_home, false, false).unwrap();
        assert!(!app_dir.exists());
        assert!(fs::symlink_metadata(&cli_link).is_err());
        assert!(zcode_cfg.join("AGENTS.md").exists(), "config must be preserved when remove_config=false");
        assert!(!res_prog.trash_paths.is_empty());
        assert!(PathBuf::from(&res_prog.trash_paths[0]).exists());

        let plan2 = build_agent_uninstall_plan_in(
            zcode_spec,
            &fake_home,
            std::slice::from_ref(&fake_apps),
            std::slice::from_ref(&fake_bin),
            false,
            false,
        )
        .unwrap();
        let res_cfg = execute_agent_uninstall_in(&plan2, &fake_home, true, false).unwrap();
        assert!(!zcode_cfg.exists());
        assert!(PathBuf::from(&res_cfg.trash_paths[0]).join("AGENTS.md").exists());

        let agy_brain = fake_home.join(".gemini/antigravity/brain");
        fs::create_dir_all(&agy_brain).unwrap();
        fs::write(agy_brain.join("important.md"), "keep me!").unwrap();
        let gemini_settings = fake_home.join(".gemini/settings.json");
        fs::write(&gemini_settings, "{}").unwrap();
        let gemini_spec = AGENT_SPECS.iter().find(|s| s.id == "gemini").unwrap();
        let gplan = build_agent_uninstall_plan_in(
            gemini_spec,
            &fake_home,
            std::slice::from_ref(&fake_apps),
            std::slice::from_ref(&fake_bin),
            false,
            false,
        )
        .unwrap();
        execute_agent_uninstall_in(&gplan, &fake_home, true, false).unwrap();
        assert!(!gemini_settings.exists());
        assert!(
            agy_brain.join("important.md").exists(),
            "Uninstalling Gemini CLI MUST NEVER delete ~/.gemini/antigravity!"
        );

        assert!(super::discover::is_protected_system_path(Path::new("//usr/bin/claude")));
        assert!(super::discover::is_protected_system_path(Path::new("/./usr/bin/claude")));
        assert!(assert_safe_agent_target(Path::new("//usr/bin/claude"), &fake_home).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase15_brew_formula_rejects_runtimes_and_nested_libs_and_proc_match_avoids_substrings() {
        assert!(extract_brew_formula_from_path(Path::new(
            "/opt/homebrew/Cellar/node/22.14.0/lib/node_modules/@openai/codex/bin/codex.js"
        ))
        .is_none());
        assert!(extract_brew_formula_from_path(Path::new(
            "/opt/homebrew/Cellar/python@3.12/3.12.9/Frameworks/Python.framework/Versions/3.12/bin/aider"
        ))
        .is_none());
        assert!(extract_brew_formula_from_path(Path::new(
            "/opt/homebrew/Cellar/node/22.14.0/bin/node"
        ))
        .is_none());
        assert_eq!(
            extract_brew_formula_from_path(Path::new("/opt/homebrew/Cellar/codex/0.1.0/bin/codex"))
                .as_deref(),
            Some("codex")
        );

        let codex_spec = AGENT_SPECS.iter().find(|s| s.id == "codex").unwrap();
        let aider_spec = AGENT_SPECS.iter().find(|s| s.id == "aider").unwrap();

        let vim_codex = RunningProc {
            name: "vim".into(),
            argv: vec!["vim".into(), "/tmp/codex".into()],
        };
        assert!(!proc_matches_agent(&vim_codex, codex_spec));

        let py_raider = RunningProc {
            name: "python3".into(),
            argv: vec!["python3".into(), "/tmp/raider.py".into()],
        };
        assert!(!proc_matches_agent(&py_raider, aider_spec));

        let real_aider = RunningProc {
            name: "python3".into(),
            argv: vec!["python3".into(), "/Users/dev/.local/bin/aider".into()],
        };
        assert!(proc_matches_agent(&real_aider, aider_spec));
    }

    #[test]
    fn phase25_uninstall_plan_keeps_multi_prefix_global_npm_installs() {
        let base = std::env::temp_dir().join(format!("cage_agents_p25_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let p1_bin = home.join(".nvm/versions/node/v20.11.0/bin");
        let p1_pkg = home.join(".nvm/versions/node/v20.11.0/lib/node_modules/@openai/codex/bin");
        let p2_bin = home.join(".nvm/versions/node/v22.12.0/bin");
        let p2_pkg = home.join(".nvm/versions/node/v22.12.0/lib/node_modules/@openai/codex/bin");
        fs::create_dir_all(&p1_bin).unwrap();
        fs::create_dir_all(&p1_pkg).unwrap();
        fs::create_dir_all(&p2_bin).unwrap();
        fs::create_dir_all(&p2_pkg).unwrap();
        fs::write(p1_pkg.join("codex.js"), "#!/usr/bin/env node\n").unwrap();
        fs::write(p2_pkg.join("codex.js"), "#!/usr/bin/env node\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            fs::set_permissions(p1_pkg.join("codex.js"), fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(p2_pkg.join("codex.js"), fs::Permissions::from_mode(0o755)).unwrap();
            symlink(p1_pkg.join("codex.js"), p1_bin.join("codex")).unwrap();
            symlink(p2_pkg.join("codex.js"), p2_bin.join("codex")).unwrap();
        }
        let codex_spec = AGENT_SPECS.iter().find(|s| s.id == "codex").unwrap();
        let plan = build_agent_uninstall_plan_in(codex_spec, &home, &[], &[p1_bin, p2_bin], false, false).unwrap();
        let npm_items: Vec<_> = plan
            .program_items
            .iter()
            .filter(|i| i.kind == "npm_package")
            .collect();
        assert_eq!(
            npm_items.len(),
            2,
            "multi-prefix global npm installs must both appear in uninstall plan: {:?}",
            plan.program_items
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase28_alma_proc_needle_and_brew_prefix_extraction() {
        let alma_spec = AGENT_SPECS.iter().find(|s| s.id == "alma").unwrap();
        let unrelated_user = RunningProc {
            name: "python3".into(),
            argv: vec!["python3".into(), "/users/alma/project/server.py".into()],
        };
        assert!(
            !proc_matches_agent(&unrelated_user, alma_spec),
            "/users/alma/... path must not false-match Alma app"
        );
        let real_alma = RunningProc {
            name: "alma".into(),
            argv: vec!["/applications/alma.app/contents/macos/alma".into()],
        };
        assert!(proc_matches_agent(&real_alma, alma_spec));

        assert_eq!(
            extract_brew_prefix_and_formula_from_path(Path::new(
                "/usr/local/Cellar/codex/0.2.0/bin/codex"
            )),
            Some(("/usr/local", "codex".to_string()))
        );
        assert_eq!(
            extract_brew_prefix_and_formula_from_path(Path::new(
                "/home/linuxbrew/.linuxbrew/Cellar/aider/0.82.0/bin/aider"
            )),
            Some(("/home/linuxbrew/.linuxbrew", "aider".to_string()))
        );
    }
