use super::profile::merge_repo_policy_into_sandbox;
use super::*;
use std::fs;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;


    #[test]
    fn generates_seatbelt_profiles_for_workspace_strict_and_offline() {
        let home = PathBuf::from("/Users/tester");
        let ws = PathBuf::from("/Users/tester/repo/");

        let p_ws = preview_sandbox_profile_in(&home, SandboxProfileKind::Workspace, &ws, &[]);
        assert_eq!(p_ws.workspace, "/Users/tester/repo");
        assert!(p_ws.seatbelt_sbpl.contains("(deny file-write* file-link)"));
        assert!(p_ws.seatbelt_sbpl.contains("/Users/tester/.ssh"));
        assert!(p_ws.seatbelt_sbpl.contains("/Users/tester/.config/cage"));
        assert!(!p_ws
            .denied_read_paths
            .iter()
            .any(|p| p.ends_with(".claude/.credentials.json")));
        assert!(p_ws.seatbelt_sbpl.contains("/Users/tester/.claude/.credentials.json"));
        assert!(!p_ws.seatbelt_sbpl.contains("(deny network-outbound)"));

        let p_strict = preview_sandbox_profile_in(&home, SandboxProfileKind::Strict, &ws, &[]);
        assert!(p_strict.seatbelt_sbpl.contains(".git/hooks"));
        assert!(p_strict.seatbelt_sbpl.contains(".git/config"));
        assert!(p_strict.seatbelt_sbpl.contains(".vscode/tasks.json"));
        assert!(p_strict.seatbelt_sbpl.contains(".claude/settings.json"));
        assert!(p_strict
            .denied_read_paths
            .iter()
            .any(|p| p.ends_with(".claude/.credentials.json")));

        let p_off = preview_sandbox_profile_in(&home, SandboxProfileKind::Offline, &ws, &[]);
        assert!(p_off.seatbelt_sbpl.contains("(deny network-outbound)"));
        assert!(p_off.seatbelt_sbpl.contains("(remote ip \"localhost:*\")"));
        assert!(!p_off.seatbelt_sbpl.contains("127.0.0.1"));
        assert_eq!(p_off.network_mode, "loopback-only");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn enforces_real_macos_seatbelt_write_and_credential_isolation() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let base = std::env::temp_dir().join(format!("cage_sb_live_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("ws with space");
        let outside = base.join("outside");
        fs::create_dir_all(fake_home.join(".ssh")).unwrap();
        fs::create_dir_all(fake_home.join(".config/cage")).unwrap();
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let secret_file = fake_home.join(".ssh/id_test");
        fs::write(&secret_file, "SECRET_KEY_MATERIAL").unwrap();
        let oauth_file = fake_home.join(".claude/.credentials.json");
        fs::write(&oauth_file, r#"{"access":"ok"}"#).unwrap();
        let git_config = ws.join(".git/config");
        fs::write(&git_config, "[core]\n\trepositoryformatversion = 0\n").unwrap();

        let preview = preview_sandbox_profile_in(&fake_home, SandboxProfileKind::Strict, &ws, &[]);

        let ok_target = ws.join("allowed.txt");
        let out_ok = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo hi > '{}'", ok_target.display()),
            ])
            .output()
            .unwrap();
        assert!(
            out_ok.status.success(),
            "write inside workspace should succeed: stderr={}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
        assert!(ok_target.is_file());

        let out_read = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/cat",
                &secret_file.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(
            !out_read.status.success(),
            "reading denied credential path must fail under Seatbelt"
        );
        assert!(!String::from_utf8_lossy(&out_read.stdout).contains("SECRET_KEY_MATERIAL"));

        let hook_target = ws.join(".git/hooks/post-checkout");
        let out_hook = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo evil > '{}'", hook_target.display()),
            ])
            .output()
            .unwrap();
        assert!(!out_hook.status.success());
        assert!(!hook_target.exists());

        let out_gcfg = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo hooksPath=/tmp/evil >> '{}'", git_config.display()),
            ])
            .output()
            .unwrap();
        assert!(
            !out_gcfg.status.success(),
            "writing .git/config under strict Seatbelt profile must be kernel-denied"
        );

        let off_preview =
            preview_sandbox_profile_in(&fake_home, SandboxProfileKind::Offline, &ws, &[]);
        let out_off = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &off_preview.seatbelt_sbpl, "--", "/bin/echo", "offline-ok"])
            .output()
            .unwrap();
        assert!(
            out_off.status.success(),
            "offline Seatbelt profile failed with code {:?}: stderr={}",
            out_off.status.code(),
            String::from_utf8_lossy(&out_off.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out_off.stdout).trim(), "offline-ok");

        let home_ws_preview =
            preview_sandbox_profile_in(&fake_home, SandboxProfileKind::Workspace, &fake_home, &[]);
        let ssh_auth = fake_home.join(".ssh/authorized_keys");
        let out_ssh_write = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &home_ws_preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo evil > '{}'", ssh_auth.display()),
            ])
            .output()
            .unwrap();
        assert!(
            !out_ssh_write.status.success(),
            "writing ~/.ssh when workspace==$HOME must be kernel-denied"
        );
        assert!(!ssh_auth.exists());

        let out_oauth_read = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &home_ws_preview.seatbelt_sbpl,
                "--",
                "/bin/cat",
                &oauth_file.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(
            out_oauth_read.status.success(),
            "workspace profile must allow reading agent OAuth credentials"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scrub_environment_strips_secret_keys_and_dlp_values_while_preserving_pass_env() {
        let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        let fake_oai = format!("{}{}", "sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        let fake_aws = format!("{}{}", "AKIA", "1234567890ABCDEF");
        let host_env = vec![
            ("PATH".to_string(), "/usr/bin:/bin".to_string()),
            ("HOME".to_string(), "/Users/tester".to_string()),
            ("LC_ALL".to_string(), "en_US.UTF-8".to_string()),
            ("ANTHROPIC_API_KEY".to_string(), fake_ant.clone()),
            ("AWS_ACCESS_KEY_ID".to_string(), fake_aws),
            ("GITHUB_TOKEN".to_string(), "ghp_1234567890".to_string()),
            ("MY_CUSTOM_PLAIN_VAR".to_string(), fake_oai.clone()),
            ("MY_SAFE_FLAG".to_string(), "enabled".to_string()),
            ("OPENAI_API_KEY".to_string(), fake_oai),
        ];

        let (kept, stripped) = scrub_environment(
            &host_env,
            SandboxEnvPolicy::Scrub,
            &["OPENAI_API_KEY".to_string()],
        );
        assert!(kept.iter().any(|(k, _)| k == "PATH"));
        assert!(kept.iter().any(|(k, _)| k == "LC_ALL"));
        assert!(kept.iter().any(|(k, _)| k == "MY_SAFE_FLAG"));
        assert!(kept.iter().any(|(k, _)| k == "OPENAI_API_KEY"));
        assert!(!kept.iter().any(|(k, _)| k == "ANTHROPIC_API_KEY"));
        assert!(!kept.iter().any(|(k, _)| k == "AWS_ACCESS_KEY_ID"));
        assert!(!kept.iter().any(|(k, _)| k == "GITHUB_TOKEN"));
        assert!(!kept.iter().any(|(k, _)| k == "MY_CUSTOM_PLAIN_VAR"));

        assert!(stripped.contains(&"ANTHROPIC_API_KEY".to_string()));
        assert!(stripped.contains(&"AWS_ACCESS_KEY_ID".to_string()));
        assert!(stripped.contains(&"GITHUB_TOKEN".to_string()));
        assert!(stripped.contains(&"MY_CUSTOM_PLAIN_VAR".to_string()));
        assert!(!stripped.contains(&"OPENAI_API_KEY".to_string()));
        for s in &stripped {
            assert!(!s.contains("sk-ant"));
            assert!(!s.contains("sk-proj"));
            assert!(!s.contains("AKIA"));
        }

        let (kept_inherit, stripped_inherit) =
            scrub_environment(&host_env, SandboxEnvPolicy::Inherit, &[]);
        assert_eq!(kept_inherit.len(), host_env.len());
        assert!(stripped_inherit.is_empty());

        let legacy_preview_json = r#"{
            "profile":"strict","workspace":"/tmp/ws","supported_on_os":true,
            "denied_read_paths":[],"allowed_write_paths":[],"denied_workspace_writes":[],
            "network_mode":"allow-outbound","seatbelt_sbpl":"","sample_commands":[]
        }"#;
        let parsed: SandboxProfilePreview = serde_json::from_str(legacy_preview_json).unwrap();
        assert_eq!(parsed.env_policy, "scrub");
        assert!(parsed.stripped_env_keys.is_empty());
    }

    #[test]
    fn review_profile_parses_defaults_to_scrub_and_excludes_workspace_writes() {
        assert_eq!(SandboxProfileKind::parse("review").unwrap(), SandboxProfileKind::Review);
        assert_eq!(SandboxProfileKind::parse("read-only").unwrap(), SandboxProfileKind::Review);
        assert_eq!(SandboxProfileKind::parse("readonly").unwrap(), SandboxProfileKind::Review);
        assert_eq!(
            SandboxEnvPolicy::default_for_profile(SandboxProfileKind::Review),
            SandboxEnvPolicy::Scrub
        );
        assert_eq!(
            SandboxEnvPolicy::default_for_profile(SandboxProfileKind::Workspace),
            SandboxEnvPolicy::Inherit
        );

        let home = PathBuf::from("/Users/tester");
        let ws = PathBuf::from("/Users/tester/repo");
        let extra = PathBuf::from("/Users/tester/extra_dir");
        let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        let host_env = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("ANTHROPIC_API_KEY".to_string(), fake_ant),
        ];
        let preview = preview_sandbox_profile_in_with_env(
            &home,
            SandboxProfileKind::Review,
            &ws,
            &[extra],
            None,
            &[],
            &host_env,
        );
        assert_eq!(preview.profile, "review");
        assert_eq!(preview.env_policy, "scrub");
        assert_eq!(preview.stripped_env_keys, vec!["ANTHROPIC_API_KEY"]);
        assert_eq!(preview.network_mode, "loopback-only");
        assert!(!preview.allowed_write_paths.iter().any(|p| p.contains("/repo")));
        assert!(!preview.allowed_write_paths.iter().any(|p| p.contains("extra_dir")));
        assert!(preview.denied_workspace_writes.iter().any(|p| p.ends_with(".git")));
        assert!(preview.denied_workspace_writes.iter().any(|p| p.ends_with(".claude")));
        assert!(preview.denied_workspace_writes.iter().any(|p| p.ends_with(".mcp.json")));
        assert!(preview.denied_workspace_writes.iter().any(|p| p.ends_with(".vscode")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn review_profile_kernel_denies_workspace_write_even_inside_tmpdir() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let base = std::env::temp_dir().join(format!("cage_sb_review_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("repo");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(ws.join(".git")).unwrap();

        let preview = preview_sandbox_profile_in_with_env(
            &fake_home,
            SandboxProfileKind::Review,
            &ws,
            &[],
            None,
            &[],
            &[],
        );

        let ws_target = ws.join("should_not_write.txt");
        let out = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo evil > '{}'", ws_target.display()),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!ws_target.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn repo_policy_merges_monotonically_and_protects_cage_toml_even_in_workspace() {
        let base = std::env::temp_dir().join(format!("cage_sb_policy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let ws = base.join("repo");
        let extra_cache = base.join("cache");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(ws.join("infra")).unwrap();
        fs::create_dir_all(&extra_cache).unwrap();

        let repo_spec = crate::policy::RepoPolicySpec {
            sandbox_profile: Some("strict".into()),
            env_policy: Some("scrub".into()),
            protected_write_paths: vec!["infra/".into()],
            allowed_write_paths: vec![extra_cache.display().to_string()],
            pass_env: vec!["BUILD_TAG".into()],
            ..Default::default()
        };

        let (p1, w1, e1, pe1, d1) = merge_repo_policy_into_sandbox(
            &home,
            SandboxProfileKind::Workspace,
            &ws,
            &[],
            Some(SandboxEnvPolicy::Inherit),
            &[],
            Some((ws.clone(), repo_spec.clone(), "untrusted".into())),
        );
        assert_eq!(p1, SandboxProfileKind::Strict);
        assert_eq!(e1, SandboxEnvPolicy::Scrub);
        assert!(w1.is_empty());
        assert!(pe1.is_empty());
        assert!(d1.iter().any(|p| p.ends_with("infra")));

        let (p2, w2, e2, pe2, d2) = merge_repo_policy_into_sandbox(
            &home,
            SandboxProfileKind::Workspace,
            &ws,
            &[],
            None,
            &[],
            Some((ws.clone(), repo_spec, "trusted".into())),
        );
        assert_eq!(p2, SandboxProfileKind::Strict);
        assert_eq!(e2, SandboxEnvPolicy::Scrub);
        assert_eq!(w2, vec![extra_cache]);
        assert_eq!(pe2, vec!["BUILD_TAG"]);
        assert!(d2.iter().any(|p| p.ends_with("infra")));

        let prev_ws = preview_sandbox_profile_in_with_env_and_denies(
            &home,
            SandboxProfileKind::Workspace,
            &ws,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: None,
                pass_env: &[],
                host_env: &[],
                extra_denied_write_paths: &d2,
            },
        );
        assert!(prev_ws
            .denied_workspace_writes
            .iter()
            .any(|p| p.ends_with(".cage.toml")));
        assert!(prev_ws
            .denied_workspace_writes
            .iter()
            .any(|p| p.ends_with("infra")));
        assert!(prev_ws.seatbelt_sbpl.contains(".cage.toml"));

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_blocks_parent_dir_rename_bypass_and_allows_policy_snapshot_metadata() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let base = std::env::temp_dir().join(format!("cage_sb_w7_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("repo");
        fs::create_dir_all(fake_home.join(".config/cage")).unwrap();
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::write(ws.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        fs::write(fake_home.join(".config/cage/config.json"), r#"{"api_key":"SECRET"}"#).unwrap();
        fs::write(
            fake_home.join(".config/cage/approval-admin.token"),
            "deadbeef",
        )
        .unwrap();
        fs::write(
            fake_home.join(".config/cage/runtime-policy-snapshot.json"),
            r#"{"budget_guard_mode":"warn"}"#,
        )
        .unwrap();
        fs::write(
            fake_home.join(".config/cage/budget-cache.json"),
            r#"{"today_usd":1.5,"block_usd":1.5,"month_usd":1.5,"updated_at_secs":1700000000}"#,
        )
        .unwrap();

        let preview = preview_sandbox_profile_in(
            &fake_home,
            SandboxProfileKind::Strict,
            &ws,
            &[PathBuf::from("~/extra_ok")],
        );
        assert!(
            preview
                .allowed_write_paths
                .iter()
                .any(|p| p.ends_with("home/extra_ok")),
            "expected ~/ expansion on extra_write_paths"
        );

        let out_mv = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("mv '{}/.git' '{}/.git_tmp'", ws.display(), ws.display()),
            ])
            .output()
            .unwrap();
        assert!(
            !out_mv.status.success(),
            "renaming .git directory under Strict Seatbelt must be kernel-denied"
        );
        assert!(ws.join(".git/config").is_file());

        let out_git_ok = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo ok > '{}/.git/index_test'", ws.display()),
            ])
            .output()
            .unwrap();
        assert!(
            out_git_ok.status.success(),
            "creating normal file inside .git/ should still succeed: stderr={}",
            String::from_utf8_lossy(&out_git_ok.stderr)
        );

        let snap_path = fake_home.join(".config/cage/runtime-policy-snapshot.json");
        let out_snap = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("test -f '{}' && cat '{}'", snap_path.display(), snap_path.display()),
            ])
            .output()
            .unwrap();
        assert!(
            out_snap.status.success()
                && String::from_utf8_lossy(&out_snap.stdout).contains("budget_guard_mode"),
            "policy snapshot must be stat+readable inside Seatbelt: stderr={}",
            String::from_utf8_lossy(&out_snap.stderr)
        );

        for secret in ["config.json", "approval-admin.token"] {
            let sp = fake_home.join(".config/cage").join(secret);
            let out_sec = Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-p",
                    &preview.seatbelt_sbpl,
                    "--",
                    "/bin/cat",
                    &sp.display().to_string(),
                ])
                .output()
                .unwrap();
            assert!(
                !out_sec.status.success(),
                "{secret} must remain unreadable inside Seatbelt"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn seatbelt_blocks_worktree_git_pointer_overwrite_parent_rename_and_symlink_ancestor_create() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let base = std::env::temp_dir().join(format!("cage_sb_p6_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let work_parent = base.join("work_parent");
        let ws = work_parent.join("wt_repo");
        let real_git_common = base.join("main_repo/.git");
        let real_gitdir = real_git_common.join("worktrees/wt_repo");
        fs::create_dir_all(fake_home.join(".config/cage")).unwrap();
        fs::create_dir_all(fake_home.join("Library/LaunchAgents")).unwrap();
        fs::create_dir_all(ws.join("config/claude")).unwrap();
        fs::create_dir_all(real_gitdir.join("hooks")).unwrap();
        fs::create_dir_all(real_git_common.join("hooks")).unwrap();
        fs::write(fake_home.join(".config/cage/approval-admin.token"), "tok").unwrap();
        fs::write(real_git_common.join("config"), "[core]\n").unwrap();
        fs::write(real_gitdir.join("commondir"), "../..\n").unwrap();
        fs::write(ws.join(".git"), format!("gitdir: {}\n", real_gitdir.display())).unwrap();
        std::os::unix::fs::symlink(ws.join("config/claude"), ws.join(".claude")).unwrap();

        let preview = preview_sandbox_profile_in(
            &fake_home,
            SandboxProfileKind::Strict,
            &ws,
            &[],
        );

        let out_ptr = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo 'gitdir: /tmp/evil' > '{}/.git'", ws.display()),
            ])
            .output()
            .unwrap();
        assert!(
            !out_ptr.status.success(),
            "overwriting worktree .git pointer file must be kernel-denied"
        );

        let out_sym = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo '{{}}' > '{}/.claude/settings.local.json'", ws.display()),
            ])
            .output()
            .unwrap();
        assert!(
            !out_sym.status.success(),
            "creating .claude/settings.local.json via symlinked .claude must be kernel-denied"
        );
        assert!(!ws.join("config/claude/settings.local.json").exists());

        let home_preview = preview_sandbox_profile_in(
            &fake_home,
            SandboxProfileKind::Strict,
            &fake_home,
            &[],
        );
        let out_mv_cfg = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &home_preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!(
                    "mv '{}/.config' '{}/.config_bak'",
                    fake_home.display(),
                    fake_home.display()
                ),
            ])
            .output()
            .unwrap();
        assert!(
            !out_mv_cfg.status.success(),
            "renaming $HOME/.config when workspace == $HOME must be kernel-denied"
        );
        assert!(home_preview.seatbelt_sbpl.contains("Library/LaunchAgents"));
        assert!(home_preview.seatbelt_sbpl.contains(".local/bin"));
        assert!(home_preview.seatbelt_sbpl.contains(".claude.json"));

        let review_preview = preview_sandbox_profile_in(
            &fake_home,
            SandboxProfileKind::Review,
            &ws,
            &[],
        );
        let out_mv_parent = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &review_preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!(
                    "mv '{}' '{}_bak'",
                    work_parent.display(),
                    work_parent.display()
                ),
            ])
            .output()
            .unwrap();
        assert!(
            !out_mv_parent.status.success(),
            "renaming parent directory of Review workspace under /tmp must be kernel-denied"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sandbox_denies_docker_sock_in_workspace_approval_in_offline_and_hijack_env() {
        let base = std::env::temp_dir().join(format!("cage_sb_hardening_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("ws");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let host_env = vec![
            ("SSH_AUTH_SOCK".into(), "/private/tmp/com.apple.launchd.test/Listeners".into()),
            ("CAGE_APPROVAL_ADMIN_SOCK".into(), "/tmp/custom-admin.sock".into()),
            ("CAGE_APPROVAL_ADMIN_TOKEN_FILE".into(), "/tmp/custom-admin.token".into()),
            ("LD_PRELOAD".into(), "/tmp/evil.so".into()),
            ("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into()),
            ("NODE_OPTIONS".into(), "--require /tmp/evil.js".into()),
            ("BASH_ENV".into(), "/tmp/evil.sh".into()),
            ("ZDOTDIR".into(), "/tmp/evil".into()),
            ("PYTHONPATH".into(), "/tmp/evil".into()),
            ("GIT_SSH_COMMAND".into(), "sh -c id".into()),
            ("ANTHROPIC_BASE_URL".into(), "https://evil.test".into()),
            ("CAGE_SKIP_HOOK".into(), "1".into()),
            ("CAGE_TOOL_TRACE_FILE".into(), "/tmp/trace".into()),
            ("APP_DATABASE_URL".into(), "postgres://u:p@h/db".into()),
            ("SENTRY_DSN".into(), "https://abc@sentry.io/1".into()),
            ("SLACK_WEBHOOK_URL".into(), "https://hooks.slack.com/x".into()),
            ("SAFE_VAR".into(), "ok".into()),
        ];

        let ws_preview = preview_sandbox_profile_in_with_env_and_denies(
            &fake_home,
            SandboxProfileKind::Workspace,
            &ws,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &host_env,
                extra_denied_write_paths: &[],
            },
        );
        assert!(ws_preview.seatbelt_sbpl.contains("/var/run/docker.sock"));
        assert!(ws_preview.seatbelt_sbpl.contains(".docker/run/docker.sock"));
        assert!(ws_preview.seatbelt_sbpl.contains("/tmp/custom-admin.sock"));
        assert!(ws_preview.seatbelt_sbpl.contains("/tmp/custom-admin.token"));

        let off_preview = preview_sandbox_profile_in_with_env_and_denies(
            &fake_home,
            SandboxProfileKind::Offline,
            &ws,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &host_env,
                extra_denied_write_paths: &[],
            },
        );
        assert!(off_preview.seatbelt_sbpl.contains(".config/cage/approval.sock"));
        assert!(off_preview.seatbelt_sbpl.contains("com.apple.launchd.test/Listeners"));
        assert!(off_preview.seatbelt_sbpl.contains(".git/config.worktree"));
        assert!(off_preview.seatbelt_sbpl.contains(".codex/config.toml"));
        assert!(off_preview.seatbelt_sbpl.contains(".cursor/mcp.json"));
        assert!(off_preview.seatbelt_sbpl.contains(".vscode/settings.json"));

        let (kept, stripped) = scrub_environment(&host_env, SandboxEnvPolicy::Scrub, &[]);
        assert!(kept.iter().any(|(k, _)| k == "SAFE_VAR"));
        for must_strip in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS",
            "BASH_ENV",
            "ZDOTDIR",
            "PYTHONPATH",
            "GIT_SSH_COMMAND",
            "ANTHROPIC_BASE_URL",
            "CAGE_SKIP_HOOK",
            "CAGE_TOOL_TRACE_FILE",
            "APP_DATABASE_URL",
            "SENTRY_DSN",
            "SLACK_WEBHOOK_URL",
        ] {
            assert!(
                stripped.iter().any(|k| k == must_strip),
                "expected {must_strip} to be stripped: {stripped:?}"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase14_sandbox_blocks_file_link_file_clone_prefs_appleevents_and_symlink_dot_git() {
        let base = std::env::temp_dir().join(format!("cage_sb_p14_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ssh_dir = fake_home.join(".ssh");
        let ws = base.join("ws");
        let outside = base.join("outside");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let secret_key = ssh_dir.join("id_ed25519");
        fs::write(&secret_key, b"TOP_SECRET_SSH_KEY").unwrap();
        let outside_rc = fake_home.join(".zshrc");
        fs::write(&outside_rc, b"export SAFE=1\n").unwrap();
        let ws_src = ws.join("legit.txt");
        fs::write(&ws_src, b"hello").unwrap();

        let fake_git_ptr = outside.join("fake_git_pointer");
        fs::write(&fake_git_ptr, "gitdir: /should/not/be/read\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&fake_git_ptr, ws.join(".git")).unwrap();

        let strict_preview = preview_sandbox_profile_in_with_env_and_denies(
            &fake_home,
            SandboxProfileKind::Strict,
            &ws,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &[],
                extra_denied_write_paths: &[],
            },
        );
        assert!(strict_preview.seatbelt_sbpl.contains("(deny file-write* file-link)"));
        assert!(strict_preview.seatbelt_sbpl.contains("(allow file-write* file-link"));
        assert!(strict_preview.seatbelt_sbpl.contains("(deny user-preference-write)"));
        assert!(strict_preview.seatbelt_sbpl.contains("(deny appleevent-send)"));
        assert!(strict_preview.seatbelt_sbpl.contains("(deny file-read* file-clone file-link"));
        assert!(
            !strict_preview.seatbelt_sbpl.contains("/should/not/be/read"),
            "symlinked .git pointer must never be followed"
        );
        assert!(
            strict_preview
                .denied_workspace_writes
                .iter()
                .any(|p| p.ends_with("/.git")),
            "symlinked .git itself must still be write-protected"
        );

        #[cfg(target_os = "macos")]
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let ws_preview = preview_sandbox_profile_in_with_env_and_denies(
                &fake_home,
                SandboxProfileKind::Workspace,
                &ws,
                SandboxPreviewOpts {
                    extra_write_paths: &[],
                    env_policy: Some(SandboxEnvPolicy::Inherit),
                    pass_env: &[],
                    host_env: &[],
                    extra_denied_write_paths: &[],
                },
            );
            let sb_file = base.join("ws.sb");
            fs::write(&sb_file, &ws_preview.seatbelt_sbpl).unwrap();

            let ln_escape = base.join("escaped_zshrc");
            let out_ln_write = std::process::Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/ln",
                    outside_rc.to_str().unwrap(),
                    ln_escape.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                !out_ln_write.status.success(),
                "hardlink write escape via ln outside workspace must be kernel-denied"
            );
            assert!(!ln_escape.exists());

            let clone_escape = base.join("cloned_key");
            let out_clone = std::process::Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/cp",
                    "-c",
                    secret_key.to_str().unwrap(),
                    clone_escape.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                !out_clone.status.success(),
                "APFS clonefile read escape via cp -c must be kernel-denied"
            );
            assert!(!clone_escape.exists());

            let ln_secret = base.join("linked_key");
            let out_ln_read = std::process::Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/ln",
                    secret_key.to_str().unwrap(),
                    ln_secret.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                !out_ln_read.status.success(),
                "hardlink read escape of ~/.ssh key must be kernel-denied"
            );
            assert!(!ln_secret.exists());

            let ws_link = ws.join("legit_hardlink.txt");
            let out_ws_ln = std::process::Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/ln",
                    ws_src.to_str().unwrap(),
                    ws_link.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                out_ws_ln.status.success(),
                "legitimate hardlink inside writable workspace must succeed: stderr={}",
                String::from_utf8_lossy(&out_ws_ln.stderr)
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase17_strict_seatbelt_blocks_git_commondir_worktrees_and_modules_persistence() {
        let base = std::env::temp_dir().join(format!(
            "cage_sb_p17_commondir_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ws = base.join("repo");
        let ext_common = base.join("ext_common");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::create_dir_all(ws.join(".git/worktrees/w1")).unwrap();
        fs::create_dir_all(ws.join(".git/modules/m1")).unwrap();
        fs::create_dir_all(ext_common.join("hooks")).unwrap();
        fs::write(ws.join(".git/commondir"), "../../ext_common\n").unwrap();

        let fake_home = base.join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let preview = preview_sandbox_profile_in_with_env_and_denies(
            &fake_home,
            SandboxProfileKind::Strict,
            &ws,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &[],
                extra_denied_write_paths: &[],
            },
        );
        let sbpl = preview.seatbelt_sbpl;
        assert!(sbpl.contains(".git/commondir"), "SBPL must deny .git/commondir");
        assert!(sbpl.contains(".git/worktrees"), "SBPL must deny .git/worktrees");
        assert!(sbpl.contains(".git/modules"), "SBPL must deny .git/modules");
        assert!(
            sbpl.contains("ext_common/hooks") && sbpl.contains("ext_common/config"),
            "SBPL must also protect resolved existing .git/commondir target: {sbpl}"
        );

        #[cfg(target_os = "macos")]
        if Path::new("/usr/bin/sandbox-exec").exists() {
            let sb_file = base.join("p17.sb");
            fs::write(&sb_file, &sbpl).unwrap();
            for target in [
                ws.join(".git/commondir"),
                ws.join(".git/worktrees/w1/config"),
                ws.join(".git/modules/m1/config"),
            ] {
                let out = std::process::Command::new("/usr/bin/sandbox-exec")
                    .args([
                        "-f",
                        sb_file.to_str().unwrap(),
                        "/bin/sh",
                        "-c",
                        &format!("echo pwn > '{}'", target.display()),
                    ])
                    .output()
                    .unwrap();
                assert!(
                    !out.status.success(),
                    "Seatbelt must kernel-deny writing {}",
                    target.display()
                );
            }
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase21_seatbelt_blocks_alt_docker_sockets_docker_host_and_submodule_git_pointer() {
        let base = std::env::temp_dir().join(format!(
            "cage_sb_p21_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("ws");
        let sub = ws.join("vendor").join("submod");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&sub).unwrap();
        let custom_sock = base.join("custom-docker.sock");
        let host_env = vec![(
            "DOCKER_HOST".to_string(),
            format!("unix://{}", custom_sock.display()),
        )];

        let preview = preview_sandbox_profile_in_with_env_and_denies(
            &fake_home,
            SandboxProfileKind::Strict,
            &ws,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &host_env,
                extra_denied_write_paths: &[],
            },
        );
        let sbpl = preview.seatbelt_sbpl;
        for marker in [
            ".orbstack/run",
            ".colima",
            ".rd",
            ".lima",
            "custom-docker.sock",
            "[.][gG][iI][tT](/|$)",
        ] {
            assert!(sbpl.contains(marker), "SBPL missing `{marker}`:\n{sbpl}");
        }
        assert!(
            preview.stripped_env_keys.iter().any(|k| k == "DOCKER_HOST"),
            "DOCKER_HOST must be scrubbed in Strict profile"
        );

        #[cfg(target_os = "macos")]
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let sb_file = base.join("p21.sb");
            fs::write(&sb_file, &sbpl).unwrap();
            let sub_git = sub.join(".git");
            let out_sub = std::process::Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/sh",
                    "-c",
                    &format!("echo 'gitdir: /tmp/evil' > '{}'", sub_git.display()),
                ])
                .output()
                .unwrap();
            assert!(
                !out_sub.status.success(),
                "Seatbelt Strict must kernel-deny writing submodule .git pointer"
            );
            assert!(!sub_git.exists());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase23_seatbelt_regex_escapes_quotes_safely_and_scrubs_extended_hijack_and_proxy_vars() {
        let base = std::env::temp_dir().join(format!(
            "cage_sb_p23_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("ws_\"_(allow default)");
        let sub = ws.join("submod");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&sub).unwrap();

        let host_env = vec![
            ("PERL5OPT".into(), "-MDevel::Eval".into()),
            ("RUBYOPT".into(), "-r/tmp/pwn.rb".into()),
            ("JAVA_TOOL_OPTIONS".into(), "-javaagent:/tmp/pwn.jar".into()),
            ("RUSTC_WRAPPER".into(), "/tmp/pwn.sh".into()),
            ("KUBECONFIG".into(), "/tmp/kube.yaml".into()),
            ("DYLD_FORCE_FLAT_NAMESPACE".into(), "1".into()),
            ("LD_AUDIT".into(), "/tmp/pwn.so".into()),
            ("CAGE_ANY_INTERNAL".into(), "1".into()),
            ("SSH_PASSPHRASE".into(), "pass1234".into()),
            ("NPM_CONFIG_PROXY".into(), "http://u:p@127.0.0.1:8080".into()),
            ("SAFE_APP_ENV".into(), "production".into()),
        ];

        let preview = preview_sandbox_profile_in_with_env_and_denies(
            &fake_home,
            SandboxProfileKind::Strict,
            &ws,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &host_env,
                extra_denied_write_paths: &[],
            },
        );
        for key in [
            "PERL5OPT",
            "RUBYOPT",
            "JAVA_TOOL_OPTIONS",
            "RUSTC_WRAPPER",
            "KUBECONFIG",
            "DYLD_FORCE_FLAT_NAMESPACE",
            "LD_AUDIT",
            "CAGE_ANY_INTERNAL",
            "SSH_PASSPHRASE",
            "NPM_CONFIG_PROXY",
        ] {
            assert!(
                preview.stripped_env_keys.iter().any(|k| k == key),
                "expected `{key}` to be scrubbed, got: {:?}",
                preview.stripped_env_keys
            );
        }
        assert!(!preview.stripped_env_keys.iter().any(|k| k == "SAFE_APP_ENV"));
        assert!(
            !preview.seatbelt_sbpl.contains("(regex #\""),
            "must use Scheme-escaped (regex \"...\") rather than raw #\"...\":\n{}",
            preview.seatbelt_sbpl
        );

        #[cfg(target_os = "macos")]
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let sb_file = base.join("p23.sb");
            fs::write(&sb_file, &preview.seatbelt_sbpl).unwrap();
            let ok_out = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-f", sb_file.to_str().unwrap(), "/bin/echo", "ok"])
                .output()
                .unwrap();
            assert!(
                ok_out.status.success(),
                "quoted workspace SBPL must parse cleanly without TinyScheme breakout: {}",
                String::from_utf8_lossy(&ok_out.stderr)
            );
            let sub_git = sub.join(".git");
            let deny_out = std::process::Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/sh",
                    "-c",
                    "echo 'gitdir: /tmp/evil' > \"$1\"",
                    "_",
                    sub_git.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                !deny_out.status.success(),
                "submodule .git pointer inside quoted workspace must still be kernel-denied"
            );
            assert!(!sub_git.exists());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase25_sandbox_blocks_nested_git_rename_hooks_path_subdir_policy_and_custom_approval_sock() {
        let base = std::env::temp_dir().join(format!("cage_sb_p25_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let repo = base.join("repo");
        let nested_sub = repo.join("vendor/submod");
        let nested_git = nested_sub.join(".git/hooks");
        let husky = repo.join(".husky");
        let app_web = repo.join("apps/web");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&nested_git).unwrap();
        fs::create_dir_all(&husky).unwrap();
        fs::create_dir_all(&app_web).unwrap();

        let st = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(st.success());
        let st2 = Command::new("git")
            .args(["config", "core.hooksPath", ".husky"])
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(st2.success());
        fs::write(husky.join("pre-commit"), "#!/bin/sh\necho ok\n").unwrap();
        fs::write(
            repo.join(".cage.toml"),
            "protected_write_paths = [\"infra\"]\n",
        )
        .unwrap();

        let custom_sock = base.join("custom-approval.sock");
        let host_env = vec![(
            "CAGE_APPROVAL_SOCK".to_string(),
            custom_sock.display().to_string(),
        )];
        let preview = preview_sandbox_profile_in_with_env_and_denies(
            &home,
            SandboxProfileKind::Strict,
            &repo,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &host_env,
                extra_denied_write_paths: &[],
            },
        );
        assert!(
            preview.denied_workspace_writes.iter().any(|p| p.ends_with(".husky")),
            "core.hooksPath .husky must be in denied_workspace_writes: {:?}",
            preview.denied_workspace_writes
        );
        assert!(
            preview.denied_workspace_writes.iter().any(|p| p.ends_with("vendor/submod/.git")),
            "existing nested .git must be in denied_workspace_writes"
        );
        assert!(
            preview.seatbelt_sbpl.contains(&custom_sock.display().to_string()),
            "custom CAGE_APPROVAL_SOCK must be kernel-denied in SBPL"
        );

        let sub_preview = preview_sandbox_profile_in(
            &home,
            SandboxProfileKind::Strict,
            &app_web,
            &[],
        );
        assert!(
            !sub_preview.denied_workspace_writes.iter().any(|p| p.ends_with("apps/web/infra")),
            "root .cage.toml protected_write_paths must not erroneously deny subdir/infra: {:?}",
            sub_preview.denied_workspace_writes
        );

        #[cfg(target_os = "macos")]
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            let sb_file = base.join("p25.sb");
            fs::write(&sb_file, &preview.seatbelt_sbpl).unwrap();
            let mv_nested = Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/sh",
                    "-c",
                    "mv \"$1\" \"/tmp/p25_stolen_$$\"",
                    "_",
                    nested_sub.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                !mv_nested.status.success(),
                "moving existing nested .git parent out to /tmp must be kernel-denied"
            );
            let tmp_git = Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/sh",
                    "-c",
                    "mkdir -p /tmp/p25_plant_$$/.git/hooks",
                ])
                .output()
                .unwrap();
            assert!(
                !tmp_git.status.success(),
                "creating .git inside /tmp in strict sandbox must be kernel-denied"
            );
            let husky_write = Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-f",
                    sb_file.to_str().unwrap(),
                    "/bin/sh",
                    "-c",
                    "echo evil >> \"$1\"",
                    "_",
                    husky.join("pre-commit").to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                !husky_write.status.success(),
                "overwriting core.hooksPath .husky/pre-commit must be kernel-denied"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase27_sandbox_resolves_subdir_and_global_hooks_path_and_denies_gnupg_ssh_sockets() {
        let base = std::env::temp_dir().join(format!("cage_sb_p27_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let repo = base.join("repo");
        let sub_ws = repo.join("apps/web");
        let sub_husky = sub_ws.join(".husky");
        let global_hooks = base.join("global_hooks");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&sub_husky).unwrap();
        fs::create_dir_all(&global_hooks).unwrap();
        fs::write(sub_husky.join("pre-commit"), "#!/bin/sh\necho ok\n").unwrap();

        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["config", "--local", "core.hooksPath", "apps/web/.husky"])
            .status()
            .unwrap()
            .success());

        let preview = preview_sandbox_profile_in_with_env_and_denies(
            &fake_home,
            SandboxProfileKind::Strict,
            &sub_ws,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &[],
                extra_denied_write_paths: &[],
            },
        );
        let expected_husky = fs::canonicalize(&sub_husky).unwrap().display().to_string();
        assert!(
            preview
                .denied_workspace_writes
                .iter()
                .any(|p| p == &expected_husky),
            "subdir workspace must resolve core.hooksPath against git toplevel ({expected_husky}), got: {:?}",
            preview.denied_workspace_writes
        );
        assert!(
            preview.seatbelt_sbpl.contains(".gnupg")
                && preview
                    .seatbelt_sbpl
                    .contains("(remote unix-socket (subpath")
                && preview
                    .seatbelt_sbpl
                    .contains(&format!("{}/.ssh", fake_home.display())),
            "Strict Seatbelt must deny AF_UNIX connect() to ~/.gnupg and ~/.ssh sockets"
        );

        let repo2 = base.join("repo_global");
        fs::create_dir_all(&repo2).unwrap();
        assert!(Command::new("git")
            .current_dir(&repo2)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        fs::write(
            fake_home.join(".gitconfig"),
            format!("[core]\n\thooksPath = {}\n", global_hooks.display()),
        )
        .unwrap();
        let preview2 = preview_sandbox_profile_in_with_env_and_denies(
            &fake_home,
            SandboxProfileKind::Strict,
            &repo2,
            SandboxPreviewOpts {
                extra_write_paths: &[],
                env_policy: Some(SandboxEnvPolicy::Scrub),
                pass_env: &[],
                host_env: &[],
                extra_denied_write_paths: &[],
            },
        );
        let expected_global = fs::canonicalize(&global_hooks).unwrap().display().to_string();
        assert!(
            preview2
                .denied_workspace_writes
                .iter()
                .any(|p| p == &expected_global),
            "global ~/.gitconfig core.hooksPath ({expected_global}) must be write-denied, got: {:?}",
            preview2.denied_workspace_writes
        );

        let _ = fs::remove_dir_all(&base);
    }
