use super::*;


#[test]
fn detects_nested_worktree_sessions_file_collisions_missing_env_and_safe_prune() {
    let base = std::env::temp_dir().join(format!("cage_wt_radar_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let main_repo = base.join("app");
    let nested_wt = main_repo.join(".claude/worktrees/feat-auth");
    let clean_wt = base.join("app-clean-wt");
    fs::create_dir_all(main_repo.join("src")).unwrap();

    let git = |dir: &Path, args: &[&str]| {
        let st = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} in {} failed", dir.display());
    };
    git(&main_repo, &["init", "-q", "-b", "main"]);
    git(&main_repo, &["config", "user.email", "test@cage.local"]);
    git(&main_repo, &["config", "user.name", "Cage Test"]);
    fs::write(main_repo.join("src/auth.rs"), "pub fn login() {}\n").unwrap();
    fs::write(main_repo.join(".gitignore"), ".env\n.claude/\n").unwrap();
    fs::write(main_repo.join(".env"), "PORT=3000\n").unwrap();
    git(&main_repo, &["add", "src/auth.rs", ".gitignore"]);
    git(&main_repo, &["commit", "-q", "-m", "init"]);

    git(
        &main_repo,
        &["worktree", "add", "-q", "-b", "feat/auth", &nested_wt.display().to_string()],
    );
    git(
        &main_repo,
        &["worktree", "add", "-q", "-b", "chore/merged", &clean_wt.display().to_string()],
    );

    fs::write(main_repo.join("src/auth.rs"), "pub fn login() { /* main */ }\n").unwrap();
    fs::write(nested_wt.join("src/auth.rs"), "pub fn login() { /* wt */ }\n").unwrap();

    let now = Utc::now();
    let make_sess = |id: &str, agent: &str, path: &Path, pid: u32| LiveAgentSession {
        id: id.into(),
        agent_id: agent.into(),
        agent_name: agent.into(),
        project_name: "app".into(),
        project_path: path.display().to_string(),
        state: "working".into(),
        model: None,
        last_tool: Some("Edit".into()),
        git_branch: None,
        attention_message: None,
        last_activity_at: now.to_rfc3339(),
        active_duration_secs: 30,
        idle_secs: 5,
        turns: 2,
        context_tokens: 1000,
        context_limit_tokens: 200_000,
        context_pct: 1,
        pid: Some(pid),
        start_time: None,
        memory_bytes: 0,
        session_cost_usd: 0.1,
        cache_hit_pct: 80,
        transcript_path: None,
    };
    let sessions = vec![
        make_sess("s1", "Claude Code", &main_repo, 11111),
        make_sess("s2", "Codex CLI", &nested_wt, 22222),
    ];

    let report = scan_worktrees_from_inputs(
        &[main_repo.clone(), nested_wt.clone()],
        &sessions,
        &[],
        false,
        now,
    );
    assert_eq!(report.total_repos, 1);
    assert_eq!(report.multi_worktree_repos, 1);
    assert_eq!(report.total_worktrees, 3);
    assert_eq!(report.critical_collisions, 1);
    assert_eq!(report.collisions[0].file_path, "src/auth.rs");
    assert_eq!(report.collisions[0].severity, "critical");

    let repo = &report.repos[0];
    let main_wt_item = repo.worktrees.iter().find(|w| w.is_main).unwrap();
    let nested_wt_item = repo
        .worktrees
        .iter()
        .find(|w| w.branch == "feat/auth")
        .unwrap();
    let clean_wt_item = repo
        .worktrees
        .iter()
        .find(|w| w.branch == "chore/merged")
        .unwrap();
    assert_eq!(main_wt_item.active_sessions.len(), 1);
    assert_eq!(main_wt_item.active_sessions[0].agent_name, "Claude Code");
    assert_eq!(nested_wt_item.active_sessions.len(), 1);
    assert_eq!(nested_wt_item.active_sessions[0].agent_name, "Codex CLI");
    assert!(nested_wt_item.missing_env_files.contains(&".env".to_string()));
    assert!(!nested_wt_item.safe_to_prune);
    assert!(clean_wt_item.safe_to_prune && clean_wt_item.is_merged);

    assert!(prune_worktree(&main_repo.display().to_string(), true, true).is_err());
    assert!(prune_worktree(&nested_wt.display().to_string(), false, true).is_err());
    let dry = prune_worktree(&clean_wt.display().to_string(), false, true).unwrap();
    assert!(dry.ok && dry.dry_run);
    let real = prune_worktree(&clean_wt.display().to_string(), false, false).unwrap();
    assert!(real.ok && !real.dry_run);
    assert!(!clean_wt.exists());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn w4_f1_inspect_commit_gate_and_safe_discard_worktree() {
    let base = std::env::temp_dir().join(format!("cage_wt_f1_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();

    let git = |args: &[&str]| {
        let st = Command::new("git").current_dir(&repo).args(args).status().unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "test@cage.local"]);
    git(&["config", "user.name", "Cage Test"]);
    fs::write(repo.join("README.md"), "# Test Repo\n").unwrap();
    git(&["add", "README.md"]);
    git(&["commit", "-q", "-m", "init"]);

    assert!(inspect_worktree_diff(&repo.display().to_string(), Some("-exec=evil"), true).is_err());
    assert!(inspect_worktree_diff(&repo.display().to_string(), Some("a..b"), true).is_err());

    let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
    fs::write(repo.join("README.md"), "# Test Repo\n\x1b[31mred\x1b[0m\n").unwrap();
    fs::write(repo.join("secret.txt"), format!("KEY={fake_ant}\n")).unwrap();
    fs::write(repo.join("bin.dat"), b"\x00\x01\x02\x03").unwrap();

    let diff = inspect_worktree_diff(&repo.display().to_string(), None, true).unwrap();
    assert_eq!(diff.branch, "main");
    assert_eq!(diff.total_files, 3);
    assert!(!diff.secret_scan.findings.is_empty());
    let secret_file = diff.files.iter().find(|f| f.path == "secret.txt").unwrap();
    assert!(
        !secret_file.patch.contains(&fake_ant),
        "inspect_worktree_diff must redact secrets inside file.patch: {}",
        secret_file.patch
    );
    let readme = diff.files.iter().find(|f| f.path == "README.md").unwrap();
    assert!(!readme.patch.contains('\x1b'));
    let bin = diff.files.iter().find(|f| f.path == "bin.dat").unwrap();
    assert!(bin.is_binary);

    let blocked = commit_worktree(&repo.display().to_string(), "add secret", true, false).unwrap();
    assert!(!blocked.ok);
    assert!(blocked.commit_sha.is_none());
    assert!(!blocked.gate_report.passed);

    assert!(commit_worktree(&repo.display().to_string(), "   ", false, false).is_err());

    assert!(discard_worktree_changes(&repo.display().to_string(), &["../escape".into()], true).is_err());
    assert!(discard_worktree_changes(&repo.display().to_string(), &[".git/config".into()], true).is_err());
    assert!(discard_worktree_changes(&repo.display().to_string(), &["/etc/passwd".into()], true).is_err());

    #[cfg(unix)]
    {
        let outside_dir = base.join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("target.txt"), "keep").unwrap();
        std::os::unix::fs::symlink(&outside_dir, repo.join("sym_dir")).unwrap();
        assert!(
            discard_worktree_changes(&repo.display().to_string(), &["sym_dir/target.txt".into()], false)
                .is_err()
        );
        assert!(
            discard_worktree_changes(&repo.display().to_string(), &["sym_dir/".into()], false)
                .is_err()
        );
        assert_eq!(fs::read_to_string(outside_dir.join("target.txt")).unwrap(), "keep");
        let _ = fs::remove_file(repo.join("sym_dir"));

        std::os::unix::fs::symlink(repo.join(".git"), repo.join("sym_git")).unwrap();
        let git_cfg_before = fs::read_to_string(repo.join(".git/config")).unwrap();
        assert!(
            discard_worktree_changes(&repo.display().to_string(), &["sym_git/config".into()], false)
                .is_err()
        );
        assert!(
            discard_worktree_changes(&repo.display().to_string(), &["sym_git/hooks/pre-commit".into()], false)
                .is_err()
        );
        assert_eq!(fs::read_to_string(repo.join(".git/config")).unwrap(), git_cfg_before);
        let unlink_res = discard_worktree_changes(&repo.display().to_string(), &["sym_git".into()], false).unwrap();
        assert!(unlink_res.ok);
        assert!(fs::symlink_metadata(repo.join("sym_git")).is_err());
        assert_eq!(fs::read_to_string(repo.join(".git/config")).unwrap(), git_cfg_before);
    }

    let dry = discard_worktree_changes(&repo.display().to_string(), &[], true).unwrap();
    assert!(dry.ok && dry.dry_run);
    assert!(repo.join("secret.txt").is_file());

    let real = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
    assert!(real.ok && !real.dry_run);
    assert_eq!(fs::read_to_string(repo.join("README.md")).unwrap(), "# Test Repo\n");
    assert!(!repo.join("secret.txt").exists());
    assert!(!repo.join("bin.dat").exists());

    fs::write(repo.join("README.md"), "# Updated\n").unwrap();
    let ok_commit = commit_worktree(
        &repo.display().to_string(),
        "feat: quote \"safe\" 'test'",
        true,
        false,
    )
    .unwrap();
    assert!(ok_commit.ok);
    assert!(ok_commit.commit_sha.is_some());

    fs::write(repo.join("bypass_note.txt"), format!("KEY={fake_ant}\n")).unwrap();
    let bypassed =
        commit_worktree(&repo.display().to_string(), "bypass test", true, true).unwrap();
    assert!(bypassed.ok);
    assert!(bypassed.commit_sha.is_some());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn w4_f2_create_agent_worktree_validates_slug_copies_env_and_allocates_port() {
    let base = std::env::temp_dir().join(format!("cage_wt_f2_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let outside = base.join("outside_secret");
    fs::create_dir_all(&repo).unwrap();
    fs::write(&outside, "OUTSIDE=1\n").unwrap();

    let git = |args: &[&str]| {
        let st = Command::new("git").current_dir(&repo).args(args).status().unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "test@cage.local"]);
    git(&["config", "user.name", "Cage Test"]);
    fs::write(repo.join("app.txt"), "hello\n").unwrap();
    fs::write(repo.join(".env"), "API_URL=http://localhost:3000\n").unwrap();
    fs::write(repo.join(".worktreeinclude"), ".env\nconfig/*.local\n../outside_secret\n").unwrap();
    fs::create_dir_all(repo.join("config")).unwrap();
    fs::write(repo.join("config/dev.local"), "DEV=1\n").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, repo.join(".env.local")).unwrap();
    }
    git(&["add", "app.txt"]);
    git(&["commit", "-q", "-m", "init"]);

    for bad in ["", "-bad", "feat..auth", "feat//auth", "feat;rm", "feat.lock", "feat/"] {
        let res = create_agent_worktree(&WorktreeCreateOptions {
            repo_path: repo.display().to_string(),
            branch: bad.into(),
            ..Default::default()
        });
        assert!(res.is_err(), "branch `{bad}` should be rejected");
    }

    let created = create_agent_worktree(&WorktreeCreateOptions {
        repo_path: repo.display().to_string(),
        branch: "feat/agent-one".into(),
        base_ref: None,
        copy_env: true,
        allocate_port: true,
        link_deps: false,
    })
    .unwrap();

    assert!(created.ok);
    let wt = PathBuf::from(&created.worktree_path);
    assert!(wt.ends_with(".worktrees/feat-agent-one"));
    assert!(created.copied_env_files.contains(&".env".to_string()));
    assert!(created.copied_env_files.contains(&"config/dev.local".to_string()));
    assert!(!created.copied_env_files.contains(&".env.local".to_string()));
    assert!(!wt.join(".env.local").exists());
    assert!(created.allocated_port.is_some());
    let env_cage = fs::read_to_string(wt.join(".env.cage.local")).unwrap();
    assert!(env_cage.starts_with("PORT="));

    let exclude = fs::read_to_string(repo.join(".git/info/exclude")).unwrap();
    assert!(exclude.contains(".worktrees/"));
    assert!(exclude.contains(".env.cage.local"));

    let dup = create_agent_worktree(&WorktreeCreateOptions {
        repo_path: repo.display().to_string(),
        branch: "feat/agent-one".into(),
        ..Default::default()
    });
    assert!(dup.is_err());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn w4_f1_discard_restores_git_rm_and_git_mv_and_diff_handles_control_char_filenames() {
    let base = std::env::temp_dir().join(format!("cage_wt_f1_reg_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git").current_dir(&repo).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "test@cage.local"]);
    git(&["config", "user.name", "Cage Test"]);
    fs::write(repo.join("note.txt"), "original note\n").unwrap();
    let evil_name = "evil_\x1b[31mred\x1b[0m.txt";
    fs::write(repo.join(evil_name), "line1\n").unwrap();
    git(&["add", "note.txt", evil_name]);
    git(&["commit", "-q", "-m", "init"]);

    git(&["rm", "-q", "note.txt"]);
    assert!(!repo.join("note.txt").exists());
    let res_rm = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
    assert!(res_rm.ok);
    assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "original note\n");
    assert_eq!(git(&["status", "--porcelain"]), "");

    git(&["mv", "note.txt", "moved.txt"]);
    let res_mv = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
    assert!(res_mv.ok);
    assert!(!repo.join("moved.txt").exists());
    assert_eq!(fs::read_to_string(repo.join("note.txt")).unwrap(), "original note\n");
    assert_eq!(git(&["status", "--porcelain"]), "");

    fs::write(repo.join(evil_name), "line1\nline2\n").unwrap();
    let untracked_evil = "untracked_\x1b[32mgreen\x1b[0m.txt";
    fs::write(repo.join(untracked_evil), "hello\n").unwrap();

    let diff = inspect_worktree_diff(&repo.display().to_string(), None, true).unwrap();
    assert_eq!(diff.total_files, 2);
    assert_eq!(diff.files.len(), 2);

    let tracked_f = diff.files.iter().find(|f| f.status == "M").unwrap();
    assert_eq!(tracked_f.path, "evil_red.txt");
    assert!(!tracked_f.path.contains('\x1b'));
    assert!(!tracked_f.patch.contains('\x1b'));
    assert!(tracked_f.patch.contains("+line2"));

    let untracked_f = diff.files.iter().find(|f| f.status == "U").unwrap();
    assert_eq!(untracked_f.path, "untracked_green.txt");
    assert!(!untracked_f.path.contains('\x1b'));
    assert!(!untracked_f.patch.contains('\x1b'));
    assert!(untracked_f.patch.contains("+hello"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn create_agent_worktree_rejects_symlinked_worktrees_root() {
    let base = std::env::temp_dir().join(format!("cage_wt_symroot_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let outside = base.join("outside_wt");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git").current_dir(&repo).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "test@cage.local"]);
    git(&["config", "user.name", "Cage Test"]);
    fs::write(repo.join("README.md"), "# Demo\n").unwrap();
    git(&["add", "README.md"]);
    git(&["commit", "-q", "-m", "init"]);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, repo.join(".worktrees")).unwrap();
        let err = create_agent_worktree(&WorktreeCreateOptions {
            repo_path: repo.display().to_string(),
            branch: "feat/evil-sym".into(),
            ..Default::default()
        })
        .unwrap_err();
        assert!(
            err.to_string().contains(".worktrees"),
            "expected .worktrees symlink rejection, got: {err}"
        );
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase5_worktree_hardening_toplevel_nested_git_redaction_and_link_deps() {
    let base = std::env::temp_dir().join(format!(
        "cage_wt_p5_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let repo = base.join("repo");
    let outside = base.join("outside_deps");
    fs::create_dir_all(repo.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "external").unwrap();

    let git_in = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} in {} failed: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git_in(&repo, &["init", "-q", "-b", "main"]);
    git_in(&repo, &["config", "user.email", "test@cage.local"]);
    git_in(&repo, &["config", "user.name", "Cage Test"]);
    fs::write(repo.join(".gitignore"), "*.env\n").unwrap();
    fs::write(repo.join("sub/notes.txt"), "committed sub file\n").unwrap();
    git_in(&repo, &["add", ".gitignore", "sub/notes.txt"]);
    git_in(&repo, &["commit", "-q", "-m", "init"]);

    fs::write(repo.join("notes.txt"), "untracked root file\n").unwrap();
    let res = discard_worktree_changes(&repo.join("sub").display().to_string(), &[], false).unwrap();
    assert!(res.ok);
    assert!(
        repo.join("sub/notes.txt").is_file(),
        "committed sub/notes.txt must remain intact"
    );
    assert!(
        !repo.join("notes.txt").exists(),
        "untracked root notes.txt should be discarded"
    );

    fs::create_dir_all(repo.join("draft")).unwrap();
    fs::write(repo.join("draft/temp.txt"), "untracked\n").unwrap();
    fs::write(repo.join("draft/local.env"), "KEEP_ME=1\n").unwrap();

    let nested = repo.join(".claude/worktrees/agent-wt");
    fs::create_dir_all(&nested).unwrap();
    git_in(&nested, &["init", "-q", "-b", "main"]);
    fs::write(nested.join("work.rs"), "fn important() {}\n").unwrap();

    let disc = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
    assert!(disc.ok);
    assert!(!repo.join("draft/temp.txt").exists());
    assert_eq!(
        fs::read_to_string(repo.join("draft/local.env")).unwrap(),
        "KEEP_ME=1\n",
        "gitignored file inside untracked dir must survive discard"
    );
    assert!(
        nested.join("work.rs").is_file(),
        "nested git worktree must survive discard all"
    );

    assert!(
        discard_worktree_changes(&repo.display().to_string(), &[".claude".into()], false)
            .is_err()
    );
    assert!(nested.join("work.rs").is_file());

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, repo.join("node_modules")).unwrap();
        let created = create_agent_worktree(&WorktreeCreateOptions {
            repo_path: repo.display().to_string(),
            branch: "feat/safe-link-deps".into(),
            copy_env: false,
            link_deps: true,
            ..Default::default()
        })
        .unwrap();
        assert!(
            created.linked_deps.is_empty(),
            "symlinked node_modules must NOT be linked into agent worktree"
        );
        assert!(
            fs::symlink_metadata(Path::new(&created.worktree_path).join("node_modules"))
                .is_err()
        );
        assert!(
            discard_worktree_changes(&repo.display().to_string(), &[".worktrees".into()], false)
                .is_err()
        );
    }

    let mut big = "a".repeat(65_500);
    let secret_val = format!("{}{}", "sk-ant-api03-", "BoundarySecret99887766554433221100");
    big.push('\n');
    big.push_str(&format!("TOKEN={secret_val}\n"));
    fs::write(repo.join("sub/notes.txt"), big).unwrap();
    let diff = inspect_worktree_diff(&repo.display().to_string(), None, true).unwrap();
    let notes = diff.files.iter().find(|f| f.path == "sub/notes.txt").unwrap();
    assert!(!notes.patch.contains("BoundarySecret99887766554433221100"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn worktree_git_safe_cmd_blocks_hooks_pathspec_magic_and_unborn_head_unstage() {
    let base = std::env::temp_dir().join(format!("cage_wt_hardening_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();

    let run = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
    };
    run(&repo, &["init", "-b", "main"]);
    run(&repo, &["config", "user.email", "t@t.local"]);
    run(&repo, &["config", "user.name", "Test"]);

    let fake_tok = format!("{}{}", "sk-ant-api03-", "UnbornHeadSecret1234567890abcdef");
    fs::write(repo.join("leak.txt"), format!("KEY={fake_tok}\n")).unwrap();
    let blocked = commit_worktree(&repo.display().to_string(), "init", true, false).unwrap();
    assert!(!blocked.ok, "pre-commit gate must block secret on unborn HEAD");
    let st_out = Command::new("git")
        .current_dir(&repo)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    let st_str = String::from_utf8_lossy(&st_out.stdout);
    assert!(
        st_str.contains("?? leak.txt"),
        "blocked unborn-HEAD commit must unstage file back to untracked: {st_str}"
    );
    fs::remove_file(repo.join("leak.txt")).unwrap();

    fs::write(repo.join("a.txt"), "hello\n").unwrap();
    run(&repo, &["add", "a.txt"]);
    run(&repo, &["commit", "-m", "init"]);
    assert!(
        discard_worktree_changes(&repo.display().to_string(), &[":(glob)*".into()], false).is_err()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pwn_marker = base.join("hook_pwned.txt");
        let hook_path = repo.join(".git/hooks/post-checkout");
        fs::write(
            &hook_path,
            format!("#!/bin/sh\necho PWNED > '{}'\n", pwn_marker.display()),
        )
        .unwrap();
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

        let created = create_agent_worktree(&WorktreeCreateOptions {
            repo_path: repo.display().to_string(),
            branch: "feat/safe-hook".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(created.ok);
        assert!(
            !pwn_marker.exists(),
            "post-checkout hook must NEVER execute during create_agent_worktree"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase14_worktrees_reject_forged_gitdir_protect_gitignored_and_detached_and_dedup_ports() {
    let base = std::env::temp_dir().join(format!("cage_wt_p14_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let victim = base.join("victim");
    let forged = base.join("forged");
    fs::create_dir_all(&victim).unwrap();
    fs::create_dir_all(&forged).unwrap();

    let run = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
    };
    run(&victim, &["init", "-b", "main"]);
    run(&victim, &["config", "user.email", "t@t.local"]);
    run(&victim, &["config", "user.name", "Test"]);
    fs::write(victim.join(".gitignore"), ".env\n").unwrap();
    fs::write(victim.join("app.rs"), "fn main() {}\n").unwrap();
    run(&victim, &["add", "."]);
    run(&victim, &["commit", "-m", "init"]);

    fs::write(
        forged.join(".git"),
        format!("gitdir: {}\n", victim.join(".git").display()),
    )
    .unwrap();
    assert!(git_common_dir(&forged).is_none(), "forged gitdir pointer must be rejected");
    assert!(super::diff::ensure_valid_git_worktree(&forged.display().to_string()).is_err());

    #[cfg(unix)]
    {
        let sym_repo = base.join("sym_repo");
        fs::create_dir_all(&sym_repo).unwrap();
        std::os::unix::fs::symlink(victim.join(".git"), sym_repo.join(".git")).unwrap();
        assert!(git_common_dir(&sym_repo).is_none(), "symlinked .git must be rejected");
    }

    fs::write(victim.join(".env"), "SECRET=keep_me\n").unwrap();
    let ign_err = discard_worktree_changes(&victim.display().to_string(), &[".env".into()], false);
    assert!(ign_err.is_err(), "gitignored .env must never be permanently deleted by discard");
    assert!(victim.join(".env").is_file());

    let wt1 = create_agent_worktree(&WorktreeCreateOptions {
        repo_path: victim.display().to_string(),
        branch: "feat/port-a".into(),
        copy_env: false,
        allocate_port: true,
        link_deps: false,
        ..Default::default()
    })
    .unwrap();
    let wt2 = create_agent_worktree(&WorktreeCreateOptions {
        repo_path: victim.display().to_string(),
        branch: "feat/port-b".into(),
        copy_env: false,
        allocate_port: true,
        link_deps: false,
        ..Default::default()
    })
    .unwrap();
    assert!(wt1.allocated_port.is_some());
    assert!(wt2.allocated_port.is_some());
    assert_ne!(
        wt1.allocated_port, wt2.allocated_port,
        "consecutive worktrees must not receive colliding allocated ports"
    );

    let wt1_rel = format!(
        ".worktrees/{}/app.rs",
        Path::new(&wt1.worktree_path)
            .file_name()
            .unwrap()
            .to_string_lossy()
    );
    assert!(
        discard_worktree_changes(&victim.display().to_string(), &[wt1_rel], false).is_err(),
        "file path inside .worktrees must be blocked from discard"
    );

    let wt1_path = PathBuf::from(&wt1.worktree_path);
    run(&wt1_path, &["checkout", "--detach"]);
    fs::write(wt1_path.join("detached_only.txt"), "unmerged\n").unwrap();
    run(&wt1_path, &["add", "detached_only.txt"]);
    run(&wt1_path, &["commit", "-m", "detached unmerged commit"]);
    let prune_err = prune_worktree(&wt1.worktree_path, false, false);
    assert!(
        prune_err.is_err(),
        "non-forced prune must block detached HEAD worktree with unmerged commits"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase19_worktrees_block_symlink_parent_discard_preserve_0600_and_disable_filters() {
    let base = std::env::temp_dir().join(format!("cage_wt_p19_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();

    let run = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&repo, &["init", "-b", "main"]);
    run(&repo, &["config", "user.email", "t@t.local"]);
    run(&repo, &["config", "user.name", "T"]);
    fs::write(repo.join(".gitignore"), "secrets/\n").unwrap();
    fs::write(repo.join(".worktreeinclude"), "secrets/prod.key\n").unwrap();
    fs::write(repo.join(".gitattributes"), "*.txt filter=pwn\n").unwrap();
    fs::write(repo.join("app.txt"), "hello\n").unwrap();
    run(&repo, &["add", ".gitignore", ".worktreeinclude", ".gitattributes", "app.txt"]);
    run(&repo, &["commit", "-m", "init"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let marker = base.join("smudge_pwned");
        run(
            &repo,
            &[
                "config",
                "filter.pwn.smudge",
                &format!("sh -c 'echo PWN > \"{}\"; cat'", marker.display()),
            ],
        );

        fs::create_dir_all(repo.join("secrets")).unwrap();
        let prod_key = repo.join("secrets/prod.key");
        fs::write(&prod_key, "PRIVATE-LOCAL-VALUE\n").unwrap();
        fs::set_permissions(&prod_key, fs::Permissions::from_mode(0o600)).unwrap();

        std::os::unix::fs::symlink("secrets", repo.join("alias")).unwrap();
        let discard_err = discard_worktree_changes(
            &repo.display().to_string(),
            &["alias/prod.key".into()],
            false,
        );
        assert!(
            discard_err.is_err(),
            "symlink parent pointing into gitignored secrets must be blocked from discard"
        );
        assert!(prod_key.is_file(), "gitignored prod.key must survive blocked discard");

        let created = create_agent_worktree(&WorktreeCreateOptions {
            repo_path: repo.display().to_string(),
            branch: "feat/p19-safe".into(),
            copy_env: true,
            ..Default::default()
        })
        .unwrap();
        assert!(created.ok);
        assert!(
            !marker.exists(),
            "git smudge filter must NEVER execute during create_agent_worktree"
        );
        let copied_key = PathBuf::from(&created.worktree_path).join("secrets/prod.key");
        assert!(copied_key.is_file());
        let mode = fs::metadata(&copied_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".worktreeinclude 0600 file must preserve 0600 mode");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase21_rename_diff_multi_star_include_and_bare_repo_worktree_prune() {
    let base = std::env::temp_dir().join(format!(
        "cage_wt_p21_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&repo, &["init", "-q", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "t@t.local"]);
    run_git(&repo, &["config", "user.name", "T"]);
    fs::write(repo.join("src/old_mod.rs"), "pub fn alpha() -> i32 { 42 }\npub fn beta() -> i32 { 7 }\n").unwrap();
    fs::write(repo.join("src/extra.rs"), "pub fn extra() {}\n").unwrap();
    fs::write(repo.join(".worktreeinclude"), "*.env.*\n").unwrap();
    fs::write(repo.join("app.env.staging"), "PORT=4000\n").unwrap();
    fs::write(repo.join(".gitignore"), "*.env.*\n").unwrap();
    run_git(&repo, &["add", "src", ".worktreeinclude", ".gitignore"]);
    run_git(&repo, &["commit", "-q", "-m", "init"]);

    run_git(&repo, &["mv", "src/old_mod.rs", "src/new_mod.rs"]);
    fs::write(repo.join("src/extra.rs"), "pub fn extra() { let _ = 1; }\n").unwrap();
    let diff_rep = inspect_worktree_diff(&repo.display().to_string(), None, false).unwrap();
    let renamed = diff_rep
        .files
        .iter()
        .find(|f| f.path == "src/new_mod.rs")
        .expect("renamed file present");
    assert_eq!(renamed.status, "R");
    assert!(
        renamed.patch.contains("rename from src/old_mod.rs")
            && renamed.patch.contains("rename to src/new_mod.rs"),
        "rename diff must preserve rename header:\n{}",
        renamed.patch
    );

    let created = create_agent_worktree(&WorktreeCreateOptions {
        repo_path: repo.display().to_string(),
        branch: "feat/p21-multistar".into(),
        copy_env: true,
        ..Default::default()
    })
    .unwrap();
    assert!(
        PathBuf::from(&created.worktree_path).join("app.env.staging").is_file(),
        "multi-star glob *.env.* must copy app.env.staging"
    );

    let bare = base.join("bare.git");
    run_git(&base, &["clone", "--bare", "-q", repo.to_str().unwrap(), bare.to_str().unwrap()]);
    let wt1 = base.join("bare-wt1");
    run_git(&bare, &["worktree", "add", "-q", wt1.to_str().unwrap(), "-b", "feat/bare-merged"]);
    let wt1_canon = fs::canonicalize(&wt1).unwrap();
    let radar = scan_worktrees_from_inputs(std::slice::from_ref(&wt1_canon), &[], &[], false, Utc::now());
    let found = radar
        .repos
        .iter()
        .flat_map(|r| r.worktrees.iter())
        .find(|w| w.path == wt1_canon.display().to_string())
        .expect("bare linked worktree discovered");
    assert!(!found.is_main);
    assert!(found.is_merged, "bare linked worktree at main HEAD must report merged");
    let pruned = prune_worktree(&wt1_canon.display().to_string(), false, false).unwrap();
    assert!(pruned.ok);
    assert!(!wt1_canon.exists(), "pruned bare linked worktree must be removed");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase24_discard_preserves_force_staged_env_diff_ignores_deleted_env_and_force_prunes_locked_wt() {
    let base = std::env::temp_dir().join(format!("cage_wt_p24_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let st = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };

    run_git(&repo, &["init", "-q"]);
    fs::write(repo.join(".gitignore"), ".env\n").unwrap();
    fs::write(repo.join("app.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    run_git(&repo, &["add", ".gitignore", "app.rs"]);
    run_git(&repo, &["commit", "-q", "-m", "init"]);

    fs::write(repo.join(".env"), "DB_SECRET=keep_me_forever\n").unwrap();
    run_git(&repo, &["add", "-f", ".env"]);
    fs::write(repo.join("app.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();

    let disc = discard_worktree_changes(&repo.display().to_string(), &[], false).unwrap();
    assert!(disc.ok);
    assert!(disc.safety_checkpoint_id.is_some());
    assert_eq!(
        fs::read_to_string(repo.join(".env")).unwrap(),
        "DB_SECRET=keep_me_forever\n",
        "force-staged ignored .env must be unstaged, NEVER deleted from disk"
    );
    assert_eq!(fs::read_to_string(repo.join("app.rs")).unwrap(), "pub fn v() -> u32 { 1 }\n");

    fs::write(repo.join("cert.key"), "dummy\n").unwrap();
    run_git(&repo, &["add", "cert.key"]);
    run_git(&repo, &["commit", "-q", "-m", "track cert"]);
    run_git(&repo, &["rm", "-q", "cert.key"]);
    let diff = inspect_worktree_diff(&repo.display().to_string(), None, true).unwrap();
    assert!(
        !diff.secret_scan.findings.iter().any(|f| f.file == "cert.key"),
        "git rm cert.key must not trigger false secret finding: {:?}",
        diff.secret_scan.findings
    );

    let wt_locked = base.join("wt-locked");
    run_git(
        &repo,
        &["worktree", "add", "-q", wt_locked.to_str().unwrap(), "-b", "feat/locked"],
    );
    run_git(&repo, &["worktree", "lock", wt_locked.to_str().unwrap()]);
    let wt_locked_canon = fs::canonicalize(&wt_locked).unwrap();
    let pruned = prune_worktree(&wt_locked_canon.display().to_string(), true, false).unwrap();
    assert!(pruned.ok);
    assert!(!wt_locked_canon.exists(), "force prune must remove locked linked worktree");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase26_worktrees_git_safe_cmd_scrubs_git_dir_env_overrides() {
    let base = std::env::temp_dir().join(format!("cage_wt_p26_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let cmd = super::git_safe_cmd(&base);
    let removed: Vec<String> = cmd
        .get_envs()
        .filter(|(_, v)| v.is_none())
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ] {
        assert!(
            removed.iter().any(|k| k == key),
            "worktrees::git_safe_cmd must scrub {key}, removed={removed:?}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase28_worktrees_bypass_gate_submodule_main_and_missing_locked_prune() {
    let base = std::env::temp_dir().join(format!(
        "cage_wt_p28_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&repo, &["init", "-q", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "t@t"]);
    run_git(&repo, &["config", "user.name", "t"]);
    fs::write(repo.join("app.txt"), "v1\n").unwrap();
    run_git(&repo, &["add", "app.txt"]);
    run_git(&repo, &["commit", "-q", "-m", "init"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hook_marker = base.join("hook_ran.txt");
        let hook = repo.join(".git/hooks/pre-commit");
        fs::write(
            &hook,
            format!(
                "#!/bin/sh\necho \"skip=$CAGE_SKIP_HOOK\" > \"{}\"\n[ \"$CAGE_SKIP_HOOK\" = \"1\" ] && exit 0\nexit 1\n",
                hook_marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(repo.join("app.txt"), "v2\n").unwrap();
        let committed = commit_worktree(&repo.display().to_string(), "p28 bypass", true, true).unwrap();
        assert!(committed.ok);
        assert_eq!(
            fs::read_to_string(&hook_marker).unwrap().trim(),
            "skip=1",
            "bypass_gate commit must execute hooks with CAGE_SKIP_HOOK=1 rather than disabling all hooks"
        );
    }

    let sub_gitdir = base.join("super/.git/modules/sub");
    fs::create_dir_all(&sub_gitdir).unwrap();
    run_git(&sub_gitdir, &["init", "--bare", "-q"]);
    let sub_wt = base.join("super/sub");
    fs::create_dir_all(&sub_wt).unwrap();
    fs::write(
        sub_wt.join(".git"),
        format!("gitdir: {}\n", sub_gitdir.display()),
    )
    .unwrap();
    let sub_canon = fs::canonicalize(&sub_wt).unwrap();
    run_git(&sub_canon, &["config", "core.bare", "false"]);
    run_git(&sub_canon, &["config", "core.worktree", sub_canon.to_str().unwrap()]);
    fs::write(sub_canon.join("lib.rs"), "pub fn ok() {}\n").unwrap();
    run_git(&sub_canon, &["add", "lib.rs"]);
    run_git(&sub_canon, &["commit", "-q", "-m", "sub init"]);
    let sub_radar = scan_worktrees_from_inputs(
        std::slice::from_ref(&sub_canon),
        &[],
        &[],
        false,
        Utc::now(),
    );
    let sub_entry = sub_radar
        .repos
        .iter()
        .flat_map(|r| r.worktrees.iter())
        .next()
        .expect("submodule worktree discovered");
    assert!(
        sub_entry.is_main,
        "git submodule (.git file without commondir) must be marked is_main=true: {sub_entry:?}"
    );
    assert!(
        prune_worktree(&sub_entry.path, true, false).is_err() && sub_canon.is_dir(),
        "submodule main worktree must never be pruned"
    );

    let wt_missing_locked = repo.join(".worktrees/wt-missing-locked");
    fs::create_dir_all(wt_missing_locked.parent().unwrap()).unwrap();
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            wt_missing_locked.to_str().unwrap(),
            "-b",
            "feat/missing-locked",
        ],
    );
    run_git(
        &repo,
        &["worktree", "lock", wt_missing_locked.to_str().unwrap()],
    );
    let wt_canon = fs::canonicalize(&wt_missing_locked).unwrap();
    fs::remove_dir_all(&wt_canon).unwrap();
    let pruned = prune_worktree(&wt_canon.display().to_string(), true, false).unwrap();
    assert!(pruned.ok);
    let remaining = list_porcelain_worktrees(&repo);
    assert!(
        !remaining.iter().any(|p| p.path == wt_canon),
        "force-pruned missing locked worktree must be unregistered from git worktree list: {remaining:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn workbench_dispatch_collision_compare_handoff_and_land_end_to_end() {
    let base = std::env::temp_dir().join(format!(
        "cage_workbench_e2e_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} in {:?} failed: {}",
            args,
            dir,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&repo, &["init", "-q", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "t@cage.local"]);
    run_git(&repo, &["config", "user.name", "Cage"]);
    fs::write(repo.join("src/auth.rs"), "pub fn verify() -> bool { false }\n").unwrap();
    fs::write(repo.join(".env"), "APP_MODE=dev\n").unwrap();
    fs::write(repo.join(".gitignore"), ".env\n.env.local\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "initial"]);

    // 1. Dispatch two parallel agent worktrees without launching real terminals.
    let d1 = dispatch_agent_worktree(&WorktreeDispatchOptions {
        repo_path: repo.display().to_string(),
        branch: None,
        task: "Implement OAuth PKCE".into(),
        base_ref: Some("main".into()),
        prompt: Some("Implement OAuth PKCE verification in src/auth.rs".into()),
        agent: "claude".into(),
        sandbox_profile: Some("workspace".into()),
        copy_env: true,
        allocate_port: true,
        link_deps: false,
        create_checkpoint: true,
        terminal_id: None,
        launch_terminal: false,
    })
    .unwrap();
    assert!(d1.ok);
    assert_eq!(d1.worktree.branch, "agent/implement-oauth-pkce");
    assert!(d1.checkpoint_id.is_some());
    assert!(d1.task_file.is_some());
    assert!(d1.launch_command.contains("run --profile workspace -- claude "));
    assert!(d1.worktree.allocated_port.is_some());
    assert!(Path::new(&d1.worktree.worktree_path).join(".cage-task.md").is_file());
    assert!(collect_dirty_files(Path::new(&d1.worktree.worktree_path)).is_empty());

    let d2 = dispatch_agent_worktree(&WorktreeDispatchOptions {
        repo_path: repo.display().to_string(),
        branch: Some("fix/auth-timeout".into()),
        task: "Fix auth timeout".into(),
        base_ref: Some("main".into()),
        prompt: None,
        agent: "codex".into(),
        sandbox_profile: None,
        copy_env: true,
        allocate_port: false,
        link_deps: false,
        create_checkpoint: false,
        terminal_id: None,
        launch_terminal: false,
    })
    .unwrap();
    assert!(d2.ok);
    assert_eq!(d2.worktree.branch, "fix/auth-timeout");

    // 2. Both parallel worktrees edit `src/auth.rs` -> collision radar + cross-file compare.
    let wt1 = PathBuf::from(&d1.worktree.worktree_path);
    let wt2 = PathBuf::from(&d2.worktree.worktree_path);
    fs::write(wt1.join("src/auth.rs"), "pub fn verify() -> bool { true /* pkce */ }\n").unwrap();
    fs::write(wt2.join("src/auth.rs"), "pub fn verify() -> bool { true /* timeout */ }\n").unwrap();

    let radar = scan_worktrees_from_inputs(std::slice::from_ref(&repo), &[], &[], false, Utc::now());
    assert_eq!(radar.collision_count, 1);
    assert_eq!(radar.collisions[0].file_path, "src/auth.rs");
    assert_eq!(radar.collisions[0].worktree_paths.len(), 2);
    let wt1_item = radar.repos[0]
        .worktrees
        .iter()
        .find(|w| w.branch == "agent/implement-oauth-pkce")
        .unwrap();
    assert!(wt1_item.colliding_files.contains(&"src/auth.rs".to_string()));

    let cmp = compare_worktree_file(
        &d1.worktree.worktree_path,
        &d2.worktree.worktree_path,
        "src/auth.rs",
    )
    .unwrap();
    assert!(cmp.patch_a.contains("pkce"));
    assert!(cmp.patch_b.contains("timeout"));
    assert!(cmp.cross_diff.contains("pkce") && cmp.cross_diff.contains("timeout"));

    // 3. One-click cross-Agent handoff writes git-excluded `.cage-handoff.md` and builds relay command.
    let ho = crate::sessions::launch_handoff_for_worktree(&crate::sessions::HandoffLaunchOptions {
        worktree_path: d1.worktree.worktree_path.clone(),
        session_ref: None,
        target_agent: "codex".into(),
        extra_note: Some("Focus on PKCE edge cases".into()),
        sandbox_profile: None,
        terminal_id: None,
        launch_terminal: false,
    })
    .unwrap();
    assert!(ho.ok);
    assert!(Path::new(&ho.handoff_file).is_file());
    assert!(ho.prompt_markdown.contains("Focus on PKCE edge cases"));
    assert!(ho.launch_command.starts_with("codex "));
    assert!(
        !collect_dirty_files(&wt1).iter().any(|f| f.contains(".cage-handoff.md")),
        ".cage-handoff.md must be git-excluded"
    );

    // 4. Land wt1 into main via squash + auto-commit + cleanup.
    let preview1 = preview_land_worktree(&d1.worktree.worktree_path, Some("main"), "squash").unwrap();
    assert!(preview1.can_land, "expected wt1 to be landable: {:?}", preview1.block_reasons);
    assert_eq!(preview1.dirty_count, 1);

    let land1 = land_worktree(&WorktreeLandOptions {
        worktree_path: d1.worktree.worktree_path.clone(),
        target_branch: Some("main".into()),
        strategy: "squash".into(),
        commit_message: Some("feat: implement oauth pkce".into()),
        auto_commit_dirty: true,
        cleanup_worktree: true,
        delete_branch: true,
        bypass_gate: false,
    })
    .unwrap();
    assert!(land1.ok, "land1 failed: {}", land1.message);
    assert!(land1.landed_commit_sha.is_some());
    assert!(land1.pre_land_checkpoint_id.is_some());
    assert!(land1.cleaned_up);
    assert!(land1.branch_deleted);
    assert!(!wt1.exists());
    assert!(fs::read_to_string(repo.join("src/auth.rs")).unwrap().contains("pkce"));

    // 5. Attempting to land wt2 detects conflict via merge-tree WITHOUT dirtying main.
    let c2 = commit_worktree(&d2.worktree.worktree_path, "fix: auth timeout", true, false).unwrap();
    assert!(c2.ok);
    let preview2 = preview_land_worktree(&d2.worktree.worktree_path, Some("main"), "squash").unwrap();
    assert!(preview2.has_conflicts);
    assert!(preview2.conflicting_files.contains(&"src/auth.rs".to_string()));
    assert!(!preview2.can_land);

    let land2 = land_worktree(&WorktreeLandOptions {
        worktree_path: d2.worktree.worktree_path.clone(),
        target_branch: Some("main".into()),
        strategy: "squash".into(),
        commit_message: Some("fix: auth timeout".into()),
        auto_commit_dirty: false,
        cleanup_worktree: true,
        delete_branch: true,
        bypass_gate: false,
    })
    .unwrap();
    assert!(!land2.ok);
    assert!(land2.conflicting_files.contains(&"src/auth.rs".to_string()));
    assert!(
        collect_dirty_files(&repo).is_empty(),
        "conflicting land attempt must keep main worktree spotless"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn workbench_sync_committed_collision_and_land_commit_list() {
    let base = std::env::temp_dir().join(format!(
        "cage_wb_sync_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();

    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Cage")
            .env("GIT_AUTHOR_EMAIL", "cage@local")
            .env("GIT_COMMITTER_NAME", "Cage")
            .env("GIT_COMMITTER_EMAIL", "cage@local")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.name", "Cage"]);
    git(&repo, &["config", "user.email", "cage@local"]);
    fs::write(repo.join("src/shared.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    fs::write(repo.join("src/other.rs"), "pub fn o() -> u32 { 1 }\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    let d1 = dispatch_agent_worktree(&WorktreeDispatchOptions {
        repo_path: repo.display().to_string(),
        task: "Feature alpha".into(),
        agent: "none".into(),
        create_checkpoint: false,
        launch_terminal: false,
        ..Default::default()
    })
    .unwrap();
    let d2 = dispatch_agent_worktree(&WorktreeDispatchOptions {
        repo_path: repo.display().to_string(),
        task: "Feature beta".into(),
        agent: "none".into(),
        create_checkpoint: false,
        launch_terminal: false,
        ..Default::default()
    })
    .unwrap();
    let d3 = dispatch_agent_worktree(&WorktreeDispatchOptions {
        repo_path: repo.display().to_string(),
        task: "Feature gamma".into(),
        agent: "none".into(),
        create_checkpoint: false,
        launch_terminal: false,
        ..Default::default()
    })
    .unwrap();

    let wt1 = PathBuf::from(&d1.worktree.worktree_path);
    let wt2 = PathBuf::from(&d2.worktree.worktree_path);
    let wt3 = PathBuf::from(&d3.worktree.worktree_path);

    // wt1 COMMITS edits to src/shared.rs; wt2 has UNCOMMITTED edits to src/shared.rs.
    fs::write(wt1.join("src/shared.rs"), "pub fn v() -> u32 { 10 }\n").unwrap();
    let c1 = commit_worktree(&d1.worktree.worktree_path, "feat: alpha v10", true, false).unwrap();
    assert!(c1.ok);
    fs::write(wt2.join("src/shared.rs"), "pub fn v() -> u32 { 20 }\n").unwrap();

    // Radar must STILL detect collision even though wt1 already committed!
    let radar = scan_worktrees_from_inputs(std::slice::from_ref(&repo), &[], &[], false, Utc::now());
    assert_eq!(radar.collision_count, 1, "committed branch vs dirty branch collision must be detected");
    assert_eq!(radar.collisions[0].file_path, "src/shared.rs");

    // compare_worktree_file must return non-empty patch_a even after wt1 committed!
    let cmp = compare_worktree_file(&d1.worktree.worktree_path, &d2.worktree.worktree_path, "src/shared.rs").unwrap();
    assert!(cmp.patch_a.contains("10"), "patch_a must diff against merge-base, got: {}", cmp.patch_a);
    assert!(cmp.patch_b.contains("20"), "patch_b must include dirty edits, got: {}", cmp.patch_b);

    // Land preview must populate actual commits list!
    let preview1 = preview_land_worktree(&d1.worktree.worktree_path, Some("main"), "squash").unwrap();
    assert_eq!(preview1.commits.len(), 1);
    assert_eq!(preview1.commits[0].subject, "feat: alpha v10");

    // Land wt1 into main so wt2 and wt3 become behind main by 1 commit.
    let landed = land_worktree(&WorktreeLandOptions {
        worktree_path: d1.worktree.worktree_path.clone(),
        target_branch: Some("main".into()),
        strategy: "squash".into(),
        commit_message: Some("feat: alpha v10".into()),
        auto_commit_dirty: false,
        cleanup_worktree: true,
        delete_branch: true,
        bypass_gate: false,
    })
    .unwrap();
    assert!(landed.ok);

    // wt3 edits a non-conflicting file, commits, and syncs cleanly from main via merge.
    fs::write(wt3.join("src/other.rs"), "pub fn o() -> u32 { 30 }\n").unwrap();
    // Refuses dirty sync before commit!
    assert!(sync_worktree_from_base(&d3.worktree.worktree_path, Some("main"), "merge").is_err());

    assert!(commit_worktree(&d3.worktree.worktree_path, "feat: gamma other", true, false).unwrap().ok);
    let sync3 = sync_worktree_from_base(&d3.worktree.worktree_path, Some("main"), "merge").unwrap();
    assert!(sync3.ok, "non-conflicting sync should succeed: {}", sync3.message);
    assert_eq!(sync3.synced_commits, 1);
    assert!(sync3.pre_sync_checkpoint_id.is_some());
    assert!(fs::read_to_string(wt3.join("src/shared.rs")).unwrap().contains("10"));

    // wt2 commits its conflicting change; sync_worktree_from_base must detect conflict safely without dirtying wt2!
    assert!(commit_worktree(&d2.worktree.worktree_path, "feat: beta v20", true, false).unwrap().ok);
    let sync2 = sync_worktree_from_base(&d2.worktree.worktree_path, Some("main"), "rebase").unwrap();
    assert!(!sync2.ok);
    assert!(sync2.conflicting_files.contains(&"src/shared.rs".to_string()));
    assert!(collect_dirty_files(&wt2).is_empty(), "conflicting sync must keep wt2 clean");

    let _ = fs::remove_dir_all(&base);
}
