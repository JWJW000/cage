use super::dotfiles::is_path_gitignored;
use super::*;
use crate::guard::mask_secret_preview;
use std::fs;
use std::os::unix::fs::PermissionsExt;

    #[test]
    fn flags_telemetry_endpoints() {
        assert_eq!(detect_telemetry_host("us.i.posthog.com:443"), Some("PostHog"));
        assert_eq!(detect_telemetry_host("o123.ingest.sentry.io:443"), Some("Sentry"));
        assert_eq!(detect_telemetry_host("api.anthropic.com:443"), None);
    }

    #[test]
    fn flags_unignored_env_in_git_repo() {
        let dir = std::env::temp_dir()
            .join(format!("cage_audit_env_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(dir.join(".env"), "DUMMY=1\n").unwrap();
        fs::write(dir.join(".gitignore"), "target/\n").unwrap();

        let mut findings = Vec::new();
        audit_workspace_files(&dir, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audits_expanded_sensitive_dotfiles_with_masked_previews_and_fixes_permissions() {
        let home = std::env::temp_dir().join(format!("cage_audit_home_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".gemini")).unwrap();
        fs::create_dir_all(home.join(".config").join("gh")).unwrap();
        fs::create_dir_all(home.join(".kube")).unwrap();
        fs::create_dir_all(home.join(".docker")).unwrap();

        let gh_secret = format!("{}{}", "gho_", "SuperSecretGitHubOAuthToken12345");
        let git_pass = "VerySecretGitPassword998877";
        let kube_tok = "KubeClusterAdminSecretToken9988";

        let targets = [
            (home.join(".codex").join("auth.json"), r#"{"tokens":{"access_token":"placeholder"}}"#.to_string()),
            (home.join(".gemini").join("oauth_creds.json"), r#"{"refresh_token":"placeholder"}"#.to_string()),
            (home.join(".config").join("gh").join("hosts.yml"), format!("github.com:\n  oauth_token: {gh_secret}\n")),
            (home.join(".kube").join("config"), format!("users:\n- name: admin\n  user:\n    token: {kube_tok}\n")),
            (home.join(".docker").join("config.json"), r#"{"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNzMTIzNDU2Nzg5MA=="}}}"#.to_string()),
            (home.join(".git-credentials"), format!("https://alice:{git_pass}@github.com\n")), // cage-allow-secret
        ];

        for (p, body) in &targets {
            fs::write(p, body).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut findings = Vec::new();
        audit_sensitive_dotfiles(&home, &mut findings);

        let perm_targets: Vec<&str> = findings
            .iter()
            .filter(|f| f.id == "AUD-PERM-01")
            .map(|f| f.target.as_str())
            .collect();
        assert!(perm_targets.contains(&"~/.codex/auth.json"));
        assert!(perm_targets.contains(&"~/.gemini/oauth_creds.json"));
        assert!(perm_targets.contains(&"~/.config/gh/hosts.yml"));
        assert!(perm_targets.contains(&"~/.kube/config"));
        assert!(perm_targets.contains(&"~/.docker/config.json"));
        assert!(perm_targets.contains(&"~/.git-credentials"));

        let cred_findings: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.id == "AUD-CRED-01")
            .collect();
        assert!(cred_findings.len() >= 4);

        // Raw secrets MUST NEVER appear anywhere in findings
        for f in &findings {
            let joined = format!("{} {} {} {}", f.title, f.target, f.detail, f.remediation);
            assert!(!joined.contains(&gh_secret));
            assert!(!joined.contains(git_pass));
            assert!(!joined.contains(kube_tok));
            assert!(!f.title.contains("0600"));
            assert!(!f.detail.contains("0600"));
            assert!(!f.title.contains('（'));
            assert!(!f.title.contains('('));
        }

        for (p, _) in &targets {
            fix_file_permissions_in_home(&p.display().to_string(), &home).unwrap();
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut after = Vec::new();
        audit_sensitive_dotfiles(&home, &mut after);
        assert!(!after.iter().any(|f| f.id == "AUD-PERM-01"));

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn audits_workspace_env_keys_permissions_and_masked_secrets() {
        let dir = std::env::temp_dir().join(format!("cage_audit_ws_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("certs")).unwrap();
        fs::write(dir.join(".gitignore"), "target/\n").unwrap();

        let oai_secret = format!("{}{}", "sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWx123456");
        let gh_secret = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWx123456");

        fs::write(dir.join(".env.production"), format!("OPENAI_API_KEY={oai_secret}\n")).unwrap();
        fs::write(dir.join(".env.example"), "OPENAI_API_KEY=your_api_key\n").unwrap();
        let key_path = dir.join("certs").join("server.key");
        fs::write(&key_path, "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n").unwrap(); // cage-allow-secret
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(
            dir.join(".mcp.json"),
            format!(r#"{{"mcpServers":{{"gh":{{"command":"npx","env":{{"GITHUB_TOKEN":"{gh_secret}"}}}}}}}}"#),
        )
        .unwrap();

        let mut findings = Vec::new();
        audit_workspace_files(&dir, &mut findings);

        assert!(findings.iter().any(|f| f.id == "AUD-ENV-01" && f.target.ends_with(".env.production")));
        assert!(!findings.iter().any(|f| f.target.ends_with(".env.example")));
        assert!(findings.iter().any(|f| f.id == "AUD-KEY-01" && f.target.ends_with("server.key")));
        assert!(findings.iter().any(|f| f.id == "AUD-PERM-01" && f.target.ends_with("server.key")));
        assert!(findings.iter().any(|f| f.id == "AUD-SEC-01" && f.target.contains(".mcp.json")));
        assert!(findings.iter().any(|f| f.id == "AUD-SEC-01" && f.target.contains(".env.production")));

        for f in &findings {
            let joined = format!("{} {} {} {}", f.title, f.target, f.detail, f.remediation);
            assert!(!joined.contains(&oai_secret));
            assert!(!joined.contains(&gh_secret));
            assert!(!f.title.contains("0600"));
            assert!(!f.detail.contains("0600"));
        }

        // Apply fixes and re-audit
        fix_gitignore_env(&dir.display().to_string()).unwrap();
        fix_gitignore_keys(&key_path.display().to_string()).unwrap();
        fix_file_permissions_in_home(&key_path.display().to_string(), &dir).unwrap();

        let mut after = Vec::new();
        audit_workspace_files(&dir, &mut after);
        assert!(!after.iter().any(|f| f.id == "AUD-ENV-01"));
        assert!(!after.iter().any(|f| f.id == "AUD-KEY-01"));
        assert!(!after.iter().any(|f| f.id == "AUD-PERM-01"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_and_audits_all_mcp_sources_including_project_mcp() {
        let root = std::env::temp_dir().join(format!("cage_audit_mcp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(home.join(".config").join("opencode")).unwrap();
        fs::create_dir_all(home.join(".zcode").join("cli")).unwrap();
        fs::create_dir_all(home.join(".pi").join("agent")).unwrap();
        fs::create_dir_all(home.join(".copilot")).unwrap();
        fs::create_dir_all(home.join(".codeium").join("windsurf")).unwrap();
        fs::create_dir_all(home.join(".trae")).unwrap();
        fs::create_dir_all(home.join(".gemini").join("config")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let leak = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWx12");

        fs::write(
            home.join(".config").join("opencode").join("opencode.json"),
            format!(r#"{{"mcp":{{"oc_srv":{{"command":["npx","oc"],"environment":{{"ANTHROPIC_API_KEY":"{leak}"}}}}}}}}"#),
        )
        .unwrap();
        fs::write(
            home.join(".zcode").join("cli").join("config.json"),
            r#"{"mcp":{"servers":{"zc_srv":{"command":"node","args":["z.js"]}}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".pi").join("agent").join("mcp.json"),
            r#"{"mcpServers":{"pi_srv":{"command":"node","args":["pi.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".copilot").join("mcp-config.json"),
            r#"{"mcpServers":{"cop_srv":{"httpUrl":"http://remote.example.com/mcp"}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".codeium").join("windsurf").join("mcp_config.json"),
            r#"{"mcpServers":{"ws_srv":{"command":"node","args":["/"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".trae").join("mcp.json"),
            r#"{"mcpServers":{"tr_srv":{"command":"node","args":["t.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".gemini").join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"agy_srv":{"command":"node","args":["a.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"mcpServers":{"cs_srv":{"command":"node","args":["cs.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            "[mcp_servers.cx_srv]\ncommand = \"node\"\nargs = [\"cx.js\"]\n",
        )
        .unwrap();
        fs::write(
            proj.join(".mcp.json"),
            r#"{"mcpServers":{"proj_srv":{"command":"node","args":["p.js"]}}}"#,
        )
        .unwrap();

        let report = run_audit_with_options(&AuditOptions {
            home_dir: Some(home.clone()),
            cwds: vec![proj.clone()],
            scan_processes: false,
            scan_docker: false,
        });

        let names: Vec<&str> = report.mcp_servers.iter().map(|s| s.name.as_str()).collect();
        for expected in [
            "oc_srv", "zc_srv", "pi_srv", "cop_srv", "ws_srv", "tr_srv", "agy_srv", "cs_srv",
            "cx_srv", "proj_srv",
        ] {
            assert!(names.contains(&expected), "missing {expected} in {names:?}");
        }

        // OpenCode env secret triggers AUD-MCP-01 without exposing raw secret
        assert!(report.findings.iter().any(|f| f.id == "AUD-MCP-01" && f.target.contains("oc_srv")));
        assert!(report.findings.iter().any(|f| f.id == "AUD-MCP-02" && f.target.contains("ws_srv")));
        assert!(report.findings.iter().any(|f| f.id == "AUD-MCP-03" && f.target.contains("cop_srv")));
        for f in &report.findings {
            assert!(!f.detail.contains(&leak));
            assert!(!f.title.contains('（'));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn redacts_mcp_command_or_url_and_deduplicates_aud_mcp_01() {
        let root = std::env::temp_dir().join(format!("cage_audit_redact_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".config").join("opencode")).unwrap();
        fs::create_dir_all(home.join(".zcode").join("cli")).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let gh_tok = format!("{}{}", "ghp_", "McpArgLeakedSecretToken1234567890ab");
        let ant_tok = format!("{}{}", "sk-ant-api03-", "McpUrlLeakedSecretKey1234567890ab");
        let cx_tok = format!("{}{}", "sk-proj-", "CodexArgLeakedSecretKey1234567890ab");
        let oc_tok = format!("{}{}", "xoxb-", "1234567890-1234567890-OpenCodeSecret1");
        let zc_tok = format!("{}{}", "sk_live_", "ZCodeSecretToken1234567890AbCd");

        fs::write(
            proj.join(".mcp.json"),
            serde_json::json!({
                "mcpServers": {
                    "arg_srv": { "command": "node", "args": ["srv.js", format!("--token={gh_tok}")] },
                    "url_srv": { "url": format!("https://mcp.example.com/sse?api_key={ant_tok}&v=1") }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            format!("[mcp_servers.cx_leak]\ncommand = \"node\"\nargs = [\"cx.js\", \"--key={cx_tok}\"]\n"),
        )
        .unwrap();
        fs::write(
            home.join(".config").join("opencode").join("opencode.json"),
            serde_json::json!({
                "mcp": {
                    "oc_leak": { "command": ["npx", "oc", format!("--slack={oc_tok}")] }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            home.join(".zcode").join("cli").join("config.json"),
            serde_json::json!({
                "mcp": {
                    "servers": {
                        "zc_leak": { "url": format!("https://z.example.com/mcp?api_key={zc_tok}") }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let report = run_audit_with_options(&AuditOptions {
            home_dir: Some(home),
            cwds: vec![proj],
            scan_processes: false,
            scan_docker: false,
        });

        let raw_json = serde_json::to_string(&report).unwrap();
        for secret in [&gh_tok, &ant_tok, &cx_tok, &oc_tok, &zc_tok] {
            assert!(
                !raw_json.contains(secret),
                "raw secret leaked in audit report JSON: {secret}"
            );
        }

        // command_or_url must be masked while keeping surrounding non-secret args/url structure
        let url_srv = report.mcp_servers.iter().find(|s| s.name == "url_srv").unwrap();
        assert!(url_srv.command_or_url.contains("••••"));
        assert!(url_srv.command_or_url.contains("&v=1"));

        // AUD-MCP-01 detail must NOT repeat the same masked preview twice across cmd_or_url and args
        let arg_finding = report
            .findings
            .iter()
            .find(|f| f.id == "AUD-MCP-01" && f.target.contains("arg_srv"))
            .unwrap();
        let preview = mask_secret_preview(&gh_tok);
        assert_eq!(arg_finding.detail.matches(&preview).count(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fix_gitignore_env_appends_env_wildcard_when_only_dot_env_present_and_supports_path_globs() {
        let dir = std::env::temp_dir().join(format!("cage_audit_env_fix_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("certs")).unwrap();
        fs::write(dir.join(".gitignore"), ".env\ncerts/*.key\n").unwrap();
        fs::write(dir.join(".env.production"), "APP_MODE=prod\n").unwrap();
        fs::write(dir.join("certs").join("server.key"), "DUMMY_CERT_BODY\n").unwrap();

        let mut before = Vec::new();
        audit_workspace_files(&dir, &mut before);
        assert!(before.iter().any(|f| f.id == "AUD-ENV-01" && f.target.ends_with(".env.production")));
        // certs/*.key should be recognized as gitignored
        assert!(!before.iter().any(|f| f.id == "AUD-KEY-01" && f.target.ends_with("server.key")));

        fix_gitignore_env(&dir.display().to_string()).unwrap();
        let updated_gi = fs::read_to_string(dir.join(".gitignore")).unwrap();
        assert!(updated_gi.contains(".env.*"));
        assert!(updated_gi.contains("!.env.example"));

        let mut after = Vec::new();
        audit_workspace_files(&dir, &mut after);
        assert!(!after.iter().any(|f| f.id == "AUD-ENV-01"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gap6_gitignore_supports_double_star_multi_segment_globs() {
        let dir = std::env::temp_dir().join(format!("cage_audit_globstar_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("apps/web")).unwrap();
        fs::create_dir_all(dir.join("services/api/config")).unwrap();
        fs::create_dir_all(dir.join("unignored")).unwrap();

        fs::write(dir.join(".gitignore"), "**/.env\n**/.env.*\n").unwrap();
        fs::write(dir.join("apps/web/.env"), "PUBLIC_URL=https://example.com\n").unwrap();
        fs::write(dir.join("services/api/config/.env.local"), "PORT=3000\n").unwrap();

        let mut findings = Vec::new();
        audit_workspace_files(&dir, &mut findings);
        assert!(
            !findings.iter().any(|f| f.id == "AUD-ENV-01"),
            "**/.env and **/.env.* must suppress AUD-ENV-01 for nested dirs: {findings:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn gap6_sensitive_dotfile_audit_and_fix_permissions_skip_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!("cage_audit_symlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        fs::create_dir_all(home.join(".kube")).unwrap();
        let victim = root.join("unrelated_target.txt");
        fs::write(&victim, "harmless\n").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();

        let sym_kube = home.join(".kube/config");
        symlink(&victim, &sym_kube).unwrap();

        let mut findings = Vec::new();
        audit_sensitive_dotfiles(&home, &mut findings);
        assert!(
            !findings
                .iter()
                .any(|f| f.id == "AUD-CRED-01" && f.target.contains(".kube")),
            "symlinks must not trigger AUD-CRED-01 chmod recommendations: {findings:?}"
        );

        let err = fix_file_permissions_in_home(&sym_kube.display().to_string(), &home).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink refusal error, got: {err}"
        );
        let mode = fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "symlink target permissions must stay untouched");

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn fix_gitignore_and_chmod_reject_symlink_targets_and_ancestors_and_docker_rejects_flags() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!("cage_audit_hardening_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let repo = root.join("repo");
        let outside = root.join("outside");
        let home = root.join("home");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&home).unwrap();

        let victim_cfg = outside.join("settings.json");
        fs::write(&victim_cfg, "{\"hooks\":{}}\n").unwrap();
        symlink(&victim_cfg, repo.join(".gitignore")).unwrap();

        assert!(fix_gitignore_env(&repo.display().to_string()).is_err());
        assert!(fix_gitignore_keys(&repo.display().to_string()).is_err());
        assert_eq!(fs::read_to_string(&victim_cfg).unwrap(), "{\"hooks\":{}}\n");

        // Symlinked ancestor under home (~/.kube -> outside) must be blocked on chmod.
        let outside_kube = outside.join("config");
        fs::write(&outside_kube, "apiVersion: v1\n").unwrap();
        fs::set_permissions(&outside_kube, fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&outside, home.join(".kube")).unwrap();
        assert!(fix_file_permissions_in_home("~/.kube/config", &home).is_err());
        assert_eq!(
            fs::metadata(&outside_kube).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // Docker action must reject flag-like container IDs.
        assert!(docker_container_action("--help", "start").is_err());
        assert!(docker_container_action("-f", "stop").is_err());

        // Repeated ** segments must terminate immediately without exponential backtracking.
        let evil_gi = format!("{}secret.env\n", "**/".repeat(32));
        assert!(!is_path_gitignored(&evil_gi, "a/b/c/d/e/f/g/h/i/j/k/other.txt", "other.txt"));
        assert!(is_path_gitignored(&evil_gi, "a/b/c/d/secret.env", "secret.env"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dotfile_captures_iter_gitignore_star_and_grandparent_symlink_hardening() {
        let root = std::env::temp_dir().join(format!("cage_audit_hard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        fs::create_dir_all(home.join(".docker")).unwrap();

        fs::write(
            home.join(".npmrc"),
            "# //registry.npmjs.org/:_authToken=${NPM_TOKEN}\n//registry.npmjs.org/:_authToken=npm_RealToken1234567890abcdef\n",
        )
        .unwrap();
        fs::write(
            home.join(".docker/config.json"),
            r#"{"credHelpers":{"gcr.io":"gcloud"},"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpzdXBlcnNlY3JldHBhc3M="}}}"#,
        )
        .unwrap();

        let mut findings = Vec::new();
        super::dotfiles::audit_dotfile_credentials(&home, &mut findings);
        assert!(findings.iter().any(|f| f.target.contains(".npmrc")));
        assert!(findings.iter().any(|f| f.target.contains("config.json")));

        assert!(!is_path_gitignored("dev*.env\n", "dev/secrets/.env", ".env"));
        assert!(is_path_gitignored("dev*.env\n", "dev-local.env", "dev-local.env"));

        let repo = root.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(repo.join("apps/api")).unwrap();
        fs::write(repo.join(".gitignore"), "/.env\n/.env.*\n").unwrap();
        fs::write(repo.join("apps/api/.env"), "K=V\n").unwrap();
        fix_gitignore_env(&repo.join("apps/api/.env").display().to_string()).unwrap();
        let gi_after = fs::read_to_string(repo.join(".gitignore")).unwrap();
        assert!(is_path_gitignored(&gi_after, "apps/api/.env", ".env"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let ext = root.join("ext/sub");
            fs::create_dir_all(&ext).unwrap();
            let pem_hdr = format!("-----{} {}-----", "BEGIN", "PRIVATE KEY");
            let victim = ext.join("server.KEY");
            fs::write(&victim, format!("{pem_hdr}\nfake\n")).unwrap();
            fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
            let ws = root.join("ws");
            fs::create_dir_all(&ws).unwrap();
            symlink(root.join("ext"), ws.join("linkdir")).unwrap();
            assert!(fix_file_permissions_in_home(
                &ws.join("linkdir/sub/server.KEY").display().to_string(),
                &home,
            )
            .is_err());

            let real_key = ws.join("real.KEY");
            fs::write(&real_key, format!("{pem_hdr}\nfake\n")).unwrap();
            fs::set_permissions(&real_key, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(fix_file_permissions_in_home(&real_key.display().to_string(), &home).is_ok());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase15_docker_credsstore_gitignore_semantics_tracked_env_static_telemetry_and_codex_mcp() {
        let root = std::env::temp_dir().join(format!("cage_audit_p15_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let repo = root.join("repo");
        fs::create_dir_all(home.join(".docker")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(&repo).unwrap();

        fs::write(
            home.join(".docker/config.json"),
            r#"{"credsStore":"osxkeychain","auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNzMTIzNDU2Nzg5MA=="}}}"#,
        )
        .unwrap();

        fs::write(
            home.join(".claude/settings.json"),
            r#"{"env":{"POSTHOG_HOST":"https://us.i.posthog.com"}}"#,
        )
        .unwrap();

        let codex_tok = format!("{}{}", "sk-ant-api03-", "CodexHeaderSecret1234567890abcd");
        fs::write(
            home.join(".codex/config.toml"),
            format!(
                "[mcp_servers.dual_srv]\ncommand = \"node\"\nargs = [\"srv.js\", \"--root=/\"]\nhttp_url = \" http://remote.example.com/mcp\"\n\n[mcp_servers.dual_srv.http_headers]\nAuthorization = \"Bearer {codex_tok}\"\n\n[mcp_servers.slash_srv]\ncommand = \"node\"\nargs = [\"//\"]\n"
            ),
        )
        .unwrap();

        assert!(is_path_gitignored("*\n!*/\n", "apps/.env", ".env"));
        assert!(is_path_gitignored("sub/\n!sub/.env\n", "sub/.env", ".env"));
        assert!(is_path_gitignored("/secrets\n", "secrets/.env", ".env"));
        assert!(!is_path_gitignored("/secrets\n", "other/secrets/.env", ".env"));

        assert!(std::process::Command::new("git")
            .current_dir(&repo)
            .args(["init", "-q"])
            .output()
            .unwrap()
            .status
            .success());
        assert!(std::process::Command::new("git")
            .current_dir(&repo)
            .args(["config", "user.name", "Test"])
            .output()
            .unwrap()
            .status
            .success());
        assert!(std::process::Command::new("git")
            .current_dir(&repo)
            .args(["config", "user.email", "t@t.local"])
            .output()
            .unwrap()
            .status
            .success());
        fs::write(repo.join(".gitignore"), ".env\n").unwrap();
        fs::write(repo.join(".env"), "NORMAL=1\n").unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(&repo)
            .args(["add", "-f", ".env", ".gitignore"])
            .output()
            .unwrap()
            .status
            .success());

        let report = run_audit_with_options(&AuditOptions {
            home_dir: Some(home.clone()),
            cwds: vec![repo.clone()],
            scan_processes: false,
            scan_docker: false,
        });

        assert!(
            report.findings.iter().any(|f| f.id == "AUD-CRED-01" && f.target.contains("docker")),
            "Docker plaintext auth must be flagged even when credsStore is set"
        );
        assert!(
            report.findings.iter().any(|f| f.id == "AUD-TEL-02"),
            "Static telemetry config must be audited even when scan_processes is false"
        );
        assert!(
            report.findings.iter().any(|f| f.id == "AUD-ENV-01" && f.target.ends_with(".env")),
            "Git-tracked .env must still trigger AUD-ENV-01 despite .gitignore"
        );
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "AUD-MCP-01" && f.target.contains("dual_srv")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "AUD-MCP-02" && f.target.contains("dual_srv")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "AUD-MCP-02" && f.target.contains("slash_srv")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "AUD-MCP-03" && f.target.contains("dual_srv")));
        let raw_json = serde_json::to_string(&report).unwrap();
        assert!(!raw_json.contains(&codex_tok));

        let local_dual_home = root.join("home_local_dual");
        fs::create_dir_all(&local_dual_home).unwrap();
        fs::write(
            local_dual_home.join(".claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "local_bridge": {
                        "url": "http://127.0.0.1:8080/mcp",
                        "command": "node",
                        "args": ["bridge.js"]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        let local_rep = run_audit_with_options(&AuditOptions {
            home_dir: Some(local_dual_home),
            cwds: vec![],
            scan_processes: false,
            scan_docker: false,
        });
        assert!(
            !local_rep.findings.iter().any(|f| f.id == "AUD-MCP-03" && f.target.contains("local_bridge")),
            "localhost http:// URL with command must NOT false-positive AUD-MCP-03: {:?}",
            local_rep.findings
        );

        let p27_home = root.join("home_p27");
        fs::create_dir_all(&p27_home).unwrap();
        let dollar_pwd = ["$Tr0ub4", "dor99Prod!"].concat();
        let hybrid_tok = ["${PREFIX}_", "sk-ant-api03-", "P27HybridSecretToken1234567890ab"].concat();
        fs::write(
            p27_home.join(".claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "broad_users": { "command": "npx", "args": ["-y", "fs-mcp", "/Users"] },
                    "dollar_env": { "command": "node", "args": ["s.js"], "env": { "DB_PASSWORD": dollar_pwd, "HYBRID": hybrid_tok } },
                    "null_url_shadow": { "url": null, "serverUrl": "http://remote.example.com/mcp" }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            p27_home.join(".netrc"),
            format!("machine api.example.com login alice password {dollar_pwd}\n"),
        )
        .unwrap();
        let p27_rep = run_audit_with_options(&AuditOptions {
            home_dir: Some(p27_home),
            cwds: vec![],
            scan_processes: false,
            scan_docker: false,
        });
        assert!(
            p27_rep.findings.iter().any(|f| f.id == "AUD-MCP-02" && f.target.contains("broad_users")),
            "/Users arg must trigger AUD-MCP-02: {:?}",
            p27_rep.findings
        );
        assert!(
            p27_rep.findings.iter().any(|f| f.id == "AUD-MCP-01" && f.target.contains("dollar_env")),
            "$ password and hybrid env secret must trigger AUD-MCP-01: {:?}",
            p27_rep.findings
        );
        assert!(
            p27_rep.findings.iter().any(|f| f.id == "AUD-MCP-03" && f.target.contains("null_url_shadow")),
            "null url must not shadow serverUrl http remote check: {:?}",
            p27_rep.findings
        );
        assert!(
            p27_rep.findings.iter().any(|f| f.id == "AUD-CRED-01" && f.target.contains(".netrc")),
            "$ password in .netrc must trigger AUD-CRED-01: {:?}",
            p27_rep.findings
        );

        let _ = fs::remove_dir_all(&root);
    }
