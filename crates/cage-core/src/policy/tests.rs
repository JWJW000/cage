    use super::*;
    use crate::config::CageConfig;

    #[test]
    fn untrusted_repo_policy_tightens_only_and_detects_tamper() {
        let base = std::env::temp_dir().join(format!(
            "cage-policy-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let repo = base.join("repo");
        let extra_safe = base.join("extra-cache");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&extra_safe).unwrap();
        let store_path = base.join("trusted-policies.json");
        let extra_safe_str = extra_safe.display().to_string();

        let toml_v1 = format!(
            r#"
[sandbox]
profile = "strict"
env_policy = "inherit"
protected_write_paths = ["infra/", "../escape"]
allowed_write_paths = ["{extra_safe_str}", "/etc", "~/.ssh"]
pass_env = ["CUSTOM_BUILD_TAG"]

[guard]
blocked_command_patterns = ["terraform destroy"]

[mcp]
allowed_servers = ["github", "cage"]

[budget]
daily_usd = 5.0
monthly_usd = 9999.0
"#
        );
        fs::write(repo.join(".cage.toml"), &toml_v1).unwrap();
        let cfg = CageConfig {
            block_limit_usd: 2.0,
            monthly_budget_usd: 100.0,
            ..CageConfig::default()
        };

        let r1 = inspect_repo_policy_with(&repo.display().to_string(), &store_path, &cfg).unwrap();
        assert_eq!(r1.trust_state, "untrusted");
        assert_eq!(r1.effective_policy.sandbox_profile.as_deref(), Some("strict"));
        assert_eq!(r1.effective_policy.env_policy, None);
        assert_eq!(r1.effective_policy.protected_write_paths, vec!["infra/"]);
        assert!(r1.effective_policy.allowed_write_paths.is_empty());
        assert!(r1.effective_policy.pass_env.is_empty());
        assert_eq!(
            r1.effective_policy.blocked_command_patterns,
            vec!["terraform destroy"]
        );
        assert_eq!(r1.effective_policy.allowed_mcp_servers, vec!["github", "cage"]);
        assert_eq!(r1.effective_policy.daily_budget_usd, Some(5.0));
        assert_eq!(r1.effective_policy.monthly_budget_usd, None);
        assert!(r1.high_risk_relaxations.len() >= 2);

        let err = trust_repo_policy_with(&repo.display().to_string(), false, &store_path, &cfg)
            .unwrap_err();
        assert!(err.to_string().contains("--force"));

        let r2 =
            trust_repo_policy_with(&repo.display().to_string(), true, &store_path, &cfg).unwrap();
        assert_eq!(r2.trust_state, "trusted");
        assert_eq!(r2.effective_policy.allowed_write_paths, vec![extra_safe_str]);
        assert_eq!(r2.effective_policy.pass_env, vec!["CUSTOM_BUILD_TAG"]);

        fs::write(
            repo.join(".cage.toml"),
            format!("{toml_v1}\n# tampered line\n"),
        )
        .unwrap();
        let r3 = inspect_repo_policy_with(&repo.display().to_string(), &store_path, &cfg).unwrap();
        assert_eq!(r3.trust_state, "tampered");
        assert!(r3.effective_policy.allowed_write_paths.is_empty());
        assert!(r3.effective_policy.pass_env.is_empty());

        let r4 = revoke_repo_policy_with(&repo.display().to_string(), &store_path, &cfg).unwrap();
        assert_eq!(r4.trust_state, "untrusted");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn secret_pass_env_requires_force_and_nested_cwd_finds_policy_root() {
        let base = std::env::temp_dir().join(format!(
            "cage-policy-secret-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let repo = base.join("repo");
        let deep = repo.join("a/b/c/d/e/f");
        fs::create_dir_all(&deep).unwrap();
        let store_path = base.join("trusted-policies.json");
        let cfg = CageConfig::default();

        fs::write(
            repo.join(".cage.toml"),
            "[sandbox]\npass_env = [\"AWS_SECRET_ACCESS_KEY\", \"BAD=KEY\"]\n",
        )
        .unwrap();

        let found = find_repo_policy_root(&deep).unwrap();
        assert_eq!(found, fs::canonicalize(&repo).unwrap());

        let err = trust_repo_policy_with(&repo.display().to_string(), false, &store_path, &cfg)
            .unwrap_err();
        assert!(err.to_string().contains("AWS_SECRET_ACCESS_KEY"));

        let trusted =
            trust_repo_policy_with(&repo.display().to_string(), true, &store_path, &cfg).unwrap();
        assert_eq!(trusted.trust_state, "trusted");
        assert_eq!(trusted.effective_policy.pass_env, vec!["AWS_SECRET_ACCESS_KEY"]);

        let repo2 = base.join("repo2");
        fs::create_dir_all(&repo2).unwrap();
        let rep_init = init_repo_policy(&repo2.display().to_string(), "strict", false, false).unwrap();
        assert!(rep_init.exists);
        assert_eq!(rep_init.effective_policy.sandbox_profile.as_deref(), Some("strict"));
        assert!(init_repo_policy(&repo2.display().to_string(), "strict", false, false).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hard_denied_allowed_write_paths_blocks_ancestors_persistence_and_relative_paths() {
        for forbidden in [
            "/Users",
            "/home",
            "/private",
            "~/.config",
            "~/Library",
            "~/Library/LaunchAgents",
            "~/.zshenv",
            "~/.zshrc",
            "~/.bashrc",
            "~/.local/bin",
            ".",
            "relative/sub",
        ] {
            assert!(
                is_hard_denied_allowed_write_path(forbidden).is_some(),
                "expected hard-deny for `{forbidden}`"
            );
        }

        let safe = std::env::temp_dir().join("cage-safe-write-sub");
        assert!(
            is_hard_denied_allowed_write_path(&safe.display().to_string()).is_none(),
            "expected safe temp subdir to be allowed"
        );
    }

    #[test]
    fn mcp_tool_rules_are_monotonic_across_global_and_repo_policies() {
        let global = vec![
            "deny:github::delete_*".to_string(),
            "approve:*::*drop*".to_string(),
        ];
        let repo = vec![
            "allow:github::*".to_string(),
            "approve:stripe::*".to_string(),
        ];

        let m1 = evaluate_mcp_tool_rule("github", "delete_repo", &global, &repo);
        assert_eq!(m1.action, McpToolRuleAction::Deny);
        assert_eq!(m1.source, "global");

        let m2 = evaluate_mcp_tool_rule("stripe", "charge_card", &global, &repo);
        assert_eq!(m2.action, McpToolRuleAction::Approve);
        assert_eq!(m2.source, "repo");

        let m3 = evaluate_mcp_tool_rule("github", "list_issues", &global, &repo);
        assert_eq!(m3.action, McpToolRuleAction::Allow);
    }

    #[test]
    fn adversarial_hardening_blocks_subdir_shadow_double_slash_gitconfig_and_newline_toml() {
        let base = std::env::temp_dir().join(format!(
            "cage-policy-adv-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let repo = base.join("repo");
        let sub = repo.join("sub");
        let infra = repo.join("infra");
        let mut deep = repo.clone();
        for i in 1..=20 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&infra).unwrap();
        fs::create_dir_all(&deep).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();

        fs::write(
            repo.join(".cage.toml"),
            "[sandbox]\nprofile = \"offline\"\nenv_policy = \"scrub\"\nprotected_write_paths = [\"infra/prod.tf\"]\n[guard]\nblocked_command_patterns = [\"deploy_prod\"]\n[mcp]\nallowed_servers = [\"github\"]\n",
        )
        .unwrap();
        fs::write(sub.join(".cage.toml"), "").unwrap();
        fs::write(infra.join(".cage.toml"), "invalid [[[").unwrap();

        for probe in [&sub, &infra, &deep] {
            let (_, eff, _) = load_effective_policy_for_cwd(probe).expect("root policy must hold");
            assert_eq!(eff.sandbox_profile.as_deref(), Some("offline"));
            assert_eq!(eff.env_policy.as_deref(), Some("scrub"));
            assert!(eff.blocked_command_patterns.contains(&"deploy_prod".to_string()));
            assert!(eff.protected_write_paths.contains(&"infra/prod.tf".to_string()));
            assert_eq!(eff.allowed_mcp_servers, vec!["github"]);
        }

        fs::write(
            sub.join(".cage.toml"),
            "[guard]\nblocked_command_patterns = [\"drop_sub\"]\n",
        )
        .unwrap();
        let (_, merged, _) = load_effective_policy_for_cwd(&sub).unwrap();
        assert!(merged.blocked_command_patterns.contains(&"deploy_prod".to_string()));
        assert!(merged.blocked_command_patterns.contains(&"drop_sub".to_string()));

        for bad in ["//", "///", "\\\\", "~/.gitconfig", "~/.zlogin", "~/.zlogout"] {
            assert!(
                is_hard_denied_allowed_write_path(bad).is_some(),
                "expected hard-deny for `{bad}`"
            );
        }

        let repo_rce = base.join("repo_rce");
        fs::create_dir_all(&repo_rce).unwrap();
        fs::write(
            repo_rce.join(".cage.toml"),
            "[sandbox]\npass_env = [\"LD_PRELOAD\", \"ANTHROPIC_BASE_URL\"]\n",
        )
        .unwrap();
        let rce_rep = inspect_repo_policy_with(
            &repo_rce.display().to_string(),
            &base.join("store.json"),
            &CageConfig::default(),
        )
        .unwrap();
        assert!(rce_rep.high_risk_relaxations.len() >= 2);

        let mut spec = RepoPolicySpec::default();
        spec.blocked_command_patterns.push("rm -rf\nfoo\t\"bar\"".into());
        let rendered = render_repo_policy_toml(&spec);
        assert!(toml::from_str::<toml::Value>(&rendered).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn disjoint_nested_allowed_mcp_servers_fails_closed_and_wildcard_narrows() {
        let base = std::env::temp_dir().join(format!("cage_policy_disjoint_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("repo");
        let sub_disjoint = root.join("sub_disjoint");
        let sub_star = root.join("sub_star");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(&sub_disjoint).unwrap();
        fs::create_dir_all(&sub_star).unwrap();

        fs::write(
            root.join(".cage.toml"),
            "[mcp]\nallowed_servers = [\"github\"]\n",
        )
        .unwrap();
        fs::write(
            sub_disjoint.join(".cage.toml"),
            "[mcp]\nallowed_servers = [\"slack\"]\n",
        )
        .unwrap();

        let (_, eff, _) = load_effective_policy_for_cwd(&sub_disjoint).unwrap();
        assert!(eff.has_mcp_server_allowlist());
        assert!(eff.allowed_mcp_servers.is_empty());
        assert!(!eff.is_mcp_server_allowed("github"));
        assert!(!eff.is_mcp_server_allowed("slack"));
        assert!(!eff.is_mcp_server_allowed("evil"));

        fs::write(
            root.join(".cage.toml"),
            "[mcp]\nallowed_servers = [\"*\"]\n",
        )
        .unwrap();
        fs::write(
            sub_star.join(".cage.toml"),
            "[mcp]\nallowed_servers = [\"github\"]\n",
        )
        .unwrap();
        let (_, eff2, _) = load_effective_policy_for_cwd(&sub_star).unwrap();
        assert!(eff2.has_mcp_server_allowlist());
        assert_eq!(eff2.allowed_mcp_servers, vec!["github"]);
        assert!(eff2.is_mcp_server_allowed("github"));
        assert!(!eff2.is_mcp_server_allowed("slack"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase13_policy_empty_allowlist_fake_git_shadow_nested_rule_precedence_and_symlink_reject() {
        let base = std::env::temp_dir().join(format!(
            "cage_policy_p13_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        fs::write(
            repo.join(".cage.toml"),
            "[mcp]\nallowed_servers = []\ntool_rules = [\"allow:github::*\"]\n",
        )
        .unwrap();
        let (_, eff, _) = load_effective_policy_for_cwd(&repo).unwrap();
        assert!(eff.has_mcp_server_allowlist());
        assert!(eff.allowed_mcp_servers.is_empty());
        assert!(!eff.is_mcp_server_allowed("github"));
        let rendered = render_repo_policy_toml(&eff);
        assert!(
            rendered.contains("allowed_servers = []"),
            "rendered TOML lost empty enforced allowlist:\n{rendered}"
        );

        fs::write(
            repo.join(".cage.toml"),
            "[mcp]\ntool_rules = [\"deny:github::delete_*\", \"allow:github::*\"]\n",
        )
        .unwrap();
        let nested = repo.join("sub");
        fs::create_dir_all(nested.join(".git")).unwrap();
        fs::write(
            nested.join(".cage.toml"),
            "[mcp]\ntool_rules = [\"approve:github::create_issue\", \"allow:github::delete_repo\"]\n",
        )
        .unwrap();
        let (_, eff_nested, _) = load_effective_policy_for_cwd(&nested).unwrap();
        let del_match =
            evaluate_mcp_tool_rule_for_spec("github", "delete_repo", &[], &eff_nested);
        assert_eq!(
            del_match.action,
            McpToolRuleAction::Deny,
            "nested allow must not relax parent deny: {:?}",
            eff_nested.mcp_tool_rules
        );
        let issue_match =
            evaluate_mcp_tool_rule_for_spec("github", "create_issue", &[], &eff_nested);
        assert_eq!(
            issue_match.action,
            McpToolRuleAction::Approve,
            "nested approve must override parent allow: {:?}",
            eff_nested.mcp_tool_rules
        );

        #[cfg(unix)]
        {
            let sym_repo = base.join("sym_repo");
            let outside = base.join("outside.toml");
            fs::create_dir_all(&sym_repo).unwrap();
            fs::write(&outside, "[sandbox]\nprofile = \"strict\"\n").unwrap();
            std::os::unix::fs::symlink(&outside, sym_repo.join(".cage.toml")).unwrap();
            assert!(
                inspect_repo_policy(sym_repo.to_str().unwrap()).is_err(),
                "symlinked .cage.toml must be rejected"
            );
        }

        let outer_dir = base.join("outer_parent");
        let inner_git_repo = outer_dir.join("standalone_repo");
        fs::create_dir_all(inner_git_repo.join(".git/objects")).unwrap();
        fs::write(inner_git_repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            outer_dir.join(".cage.toml"),
            "[guard]\nblocked_command_patterns = [\"leaked_parent_rule\"]\n",
        )
        .unwrap();
        assert!(
            load_effective_policy_for_cwd(&inner_git_repo).is_none(),
            "parent dir .cage.toml must not leak across a genuine git repo boundary"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase16_policy_monotonicity_inherit_worktree_and_trust_store_hardening() {
        let base = std::env::temp_dir().join(format!(
            "cage_policy_p16_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);

        let repo = base.join("mono_repo");
        fs::create_dir_all(repo.join(".git/objects")).unwrap();
        fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            repo.join(".cage.toml"),
            "[mcp]\ntool_rules = [\"allow:github::get_*\", \"deny:github::*\"]\n",
        )
        .unwrap();
        let sub = repo.join("packages/sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(
            sub.join(".cage.toml"),
            "[mcp]\ntool_rules = [\"approve:github::*\"]\n",
        )
        .unwrap();
        let (_, eff_untrusted, _) = load_effective_policy_for_cwd(&sub).unwrap();
        assert_eq!(
            evaluate_mcp_tool_rule_for_spec("github", "delete_repo", &[], &eff_untrusted).action,
            McpToolRuleAction::Deny
        );
        let store_mono = base.join("mono-trusted.json");
        let cfg_mono = CageConfig::default();
        trust_repo_policy_with(repo.to_str().unwrap(), true, &store_mono, &cfg_mono).unwrap();
        let mut parent_eff =
            inspect_repo_policy_with(repo.to_str().unwrap(), &store_mono, &cfg_mono)
                .unwrap()
                .effective_policy;
        let nested_eff = inspect_repo_policy_with(sub.to_str().unwrap(), &store_mono, &cfg_mono)
            .unwrap()
            .effective_policy;
        super::eval::merge_tightening_only(&repo, &mut parent_eff, &sub, &nested_eff);
        let del = evaluate_mcp_tool_rule_for_spec("github", "delete_repo", &[], &parent_eff);
        assert_eq!(
            del.action,
            McpToolRuleAction::Deny,
            "nested approve wildcard must not downgrade parent deny"
        );
        let get = evaluate_mcp_tool_rule_for_spec("github", "get_issue", &[], &parent_eff);
        assert_eq!(
            get.action,
            McpToolRuleAction::Approve,
            "nested approve wildcard must tighten parent allow"
        );

        let inh_repo = base.join("inherit_repo");
        fs::create_dir_all(&inh_repo).unwrap();
        fs::write(
            inh_repo.join(".cage.toml"),
            "[sandbox]\nenv_policy = \"inherit\"\n",
        )
        .unwrap();
        let store = base.join("trusted-policies.json");
        let cfg = CageConfig::default();
        let rep = inspect_repo_policy_with(inh_repo.to_str().unwrap(), &store, &cfg).unwrap();
        assert!(
            !rep.high_risk_relaxations.is_empty(),
            "env_policy = inherit must be classified as high_risk"
        );
        assert!(
            trust_repo_policy_with(inh_repo.to_str().unwrap(), false, &store, &cfg).is_err(),
            "trust without force must reject env_policy = inherit"
        );
        let forced = trust_repo_policy_with(inh_repo.to_str().unwrap(), true, &store, &cfg).unwrap();
        assert_eq!(forced.trust_state, "trusted");

        let outer = base.join("wt_outer");
        let main_git = outer.join("main_repo/.git");
        let wt_gitdir = main_git.join("worktrees/wt1");
        fs::create_dir_all(main_git.join("objects")).unwrap();
        fs::write(main_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::write(wt_gitdir.join("HEAD"), "ref: refs/heads/feat\n").unwrap();
        fs::write(
            outer.join(".cage.toml"),
            "[guard]\nblocked_command_patterns = [\"leaked_parent_wt_rule\"]\n",
        )
        .unwrap();
        let wt_dir = outer.join("wt1");
        fs::create_dir_all(&wt_dir).unwrap();
        let wt_dot_git = wt_dir.join(".git");
        fs::write(&wt_dot_git, format!("gitdir: {}\n", wt_gitdir.display())).unwrap();
        assert!(
            load_effective_policy_for_cwd(&wt_dir).is_some(),
            "forged .git file without backlink must not spoof git root boundary"
        );
        let wt_dot_git_canon = fs::canonicalize(&wt_dot_git).unwrap();
        fs::write(
            wt_gitdir.join("gitdir"),
            format!("{}\n", wt_dot_git_canon.display()),
        )
        .unwrap();
        assert!(
            load_effective_policy_for_cwd(&wt_dir).is_none(),
            "linked worktree must stop parent .cage.toml inheritance"
        );

        let corrupt_store = base.join("corrupt-trusted.json");
        fs::write(&corrupt_store, "{not valid json").unwrap();
        assert!(
            trust_repo_policy_with(inh_repo.to_str().unwrap(), true, &corrupt_store, &cfg).is_err(),
            "corrupt trust store must fail closed rather than silently resetting"
        );
        assert_eq!(
            fs::read_to_string(&corrupt_store).unwrap(),
            "{not valid json"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase19_nested_fake_git_and_deep_submodule_cannot_bypass_outer_policy() {
        let base = std::env::temp_dir().join(format!(
            "cage-policy-p19-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(repo.join(".git/objects")).unwrap();
        fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            repo.join(".cage.toml"),
            "[guard]\nblocked_command_patterns = [\"outer_secret_block\"]\n",
        )
        .unwrap();

        let a = repo.join("a");
        let b = a.join("b");
        for fake in [&a, &b] {
            fs::create_dir_all(fake.join(".git/objects")).unwrap();
            fs::write(fake.join(".git/HEAD"), "ref: refs/heads/fake\n").unwrap();
        }
        let eff_nested = load_effective_policy_for_cwd(&b)
            .expect("nested fake .git dirs must not bypass outer .cage.toml");
        assert!(eff_nested
            .1
            .blocked_command_patterns
            .contains(&"outer_secret_block".to_string()));

        let deep_sub = repo.join("p1/p2/p3/p4/p5/sub");
        fs::create_dir_all(deep_sub.join(".git/objects")).unwrap();
        fs::write(deep_sub.join(".git/HEAD"), "ref: refs/heads/sub\n").unwrap();
        let eff_deep = load_effective_policy_for_cwd(&deep_sub)
            .expect("deep submodule >=5 levels must inherit outer .cage.toml");
        assert!(eff_deep
            .1
            .blocked_command_patterns
            .contains(&"outer_secret_block".to_string()));

        for bad in [
            "~/Library/Application Support/Claude",
            "~/Library/Application Support/Code",
            "~/Library/Application Support/Cursor",
            "~/Library/Application Support/Windsurf",
            "~/.config/opencode",
        ] {
            assert!(
                is_hard_denied_allowed_write_path(bad).is_some(),
                "{bad} must be hard-denied in allowed_write_paths"
            );
        }

        let sbpl = crate::sandbox::preview_sandbox_profile(
            crate::sandbox::SandboxProfileKind::Workspace,
            &repo,
            &[],
        );
        assert!(
            sbpl.seatbelt_sbpl
                .contains("(allow file-read-metadata\n  (literal \"")
                && sbpl.seatbelt_sbpl.contains(".config/cage"),
            "Seatbelt profile must permit metadata-only lstat on .config/cage"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = base.join("ro_cage");
            fs::create_dir_all(&ro_dir).unwrap();
            let store_path = ro_dir.join("trusted-policies.json");
            let cfg = CageConfig::default();
            trust_repo_policy_with(repo.to_str().unwrap(), false, &store_path, &cfg).unwrap();
            let _ = fs::remove_file(store_path.with_extension("lock"));
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();
            let loaded = load_trust_store_at(&store_path);
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                !loaded.entries.is_empty(),
                "read-only load_trust_store_at must succeed when lock file cannot be created"
            );
        }

        #[cfg(unix)]
        {
            let sym_repo = base.join("sym_repo");
            let sym_sub = sym_repo.join("sub");
            fs::create_dir_all(sym_repo.join(".git/objects")).unwrap();
            fs::write(sym_repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            fs::create_dir_all(&sym_sub).unwrap();
            let ext_policy = base.join("ext.toml");
            fs::write(&ext_policy, "[guard]\nblocked_command_patterns = [\"x\"]\n").unwrap();
            std::os::unix::fs::symlink(&ext_policy, sym_repo.join(".cage.toml")).unwrap();
            fs::write(
                sym_sub.join(".cage.toml"),
                "[sandbox]\nprotected_write_paths = [\"secret/\"]\n",
            )
            .unwrap();
            let chk = evaluate_policy_check(
                sym_sub.to_str().unwrap(),
                None,
                Some("secret/a.txt"),
                None,
            )
            .unwrap();
            assert!(
                !chk.policy_exists,
                "evaluate_policy_check must agree with runtime when root .cage.toml is a blocked symlink"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase21_policy_enforces_past_64_levels_and_strips_dot_in_allowed_write_paths() {
        assert!(
            is_hard_denied_allowed_write_path("~/.local/./bin").is_some(),
            "~/.local/./bin must be hard-denied"
        );
        assert!(
            is_hard_denied_allowed_write_path("~/.config/./cage").is_some(),
            "~/.config/./cage must be hard-denied"
        );

        let base = std::env::temp_dir().join(format!(
            "cage_pol_p21_depth_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".git/objects")).unwrap();
        fs::write(base.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            base.join(".cage.toml"),
            "[sandbox]\nprotected_write_paths = [\"secrets/\"]\n",
        )
        .unwrap();
        let mut deep = base.clone();
        for _ in 0..70 {
            deep = deep.join("a");
        }
        fs::create_dir_all(&deep).unwrap();
        let found = find_repo_policy_root(&deep);
        assert_eq!(
            found.as_deref(),
            Some(fs::canonicalize(&base).unwrap().as_path()),
            "find_repo_policy_root must walk past 64 nested directories to reach repo .cage.toml"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase28_policy_warn_does_not_shadow_repo_block_and_preserves_custom_dir_mode() {
        let base = std::env::temp_dir().join(format!(
            "cage_pol_p28_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(repo.join(".git/objects")).unwrap();
        fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            repo.join(".cage.toml"),
            "[guard]\nblocked_command_patterns = [\"deploy-prod\"]\n",
        )
        .unwrap();

        let chk = evaluate_policy_check(
            repo.to_str().unwrap(),
            Some("sudo deploy-prod --all"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            chk.overall_decision, "block",
            "builtin Warn (sudo) must not short-circuit repo blocked_command_patterns: {chk:?}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let custom_dir = base.join("shared_dir");
            fs::create_dir_all(&custom_dir).unwrap();
            fs::set_permissions(&custom_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let store_path = custom_dir.join("trusted-policies.json");
            trust_repo_policy_with(
                repo.to_str().unwrap(),
                false,
                &store_path,
                &CageConfig::default(),
            )
            .unwrap();
            let mode = fs::metadata(&custom_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o755,
                "saving trust store in non-cage parent dir must not chmod parent to 0700"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
