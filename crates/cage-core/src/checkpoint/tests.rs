use super::*;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

    fn init_temp_repo(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cage_ckpt_test_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(Command::new("git").current_dir(&dir).args(["init"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&dir).args(["config", "user.name", "Test"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&dir).args(["config", "user.email", "test@local"]).output().unwrap().status.success());
        fs::write(dir.join(".gitignore"), ".env\n").unwrap();
        fs::write(dir.join(".env"), "LOCAL_SECRET=keep-me\n").unwrap();
        fs::write(dir.join("app.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        assert!(Command::new("git").current_dir(&dir).args(["add", ".gitignore", "app.rs"]).output().unwrap().status.success());
        assert!(Command::new("git").current_dir(&dir).args(["commit", "-m", "init"]).output().unwrap().status.success());
        dir
    }

    #[test]
    fn creates_diffs_restores_and_prunes_shadow_checkpoints_without_touching_git_log_or_ignored_env() {
        let repo = init_temp_repo("roundtrip");
        let repo_s = repo.display().to_string();

        fs::write(repo.join("app.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
        fs::write(repo.join("helper.rs"), "pub fn ok() -> bool { true }\n").unwrap();

        let c1 = create_checkpoint(&repo_s, Some("before-agent-refactor"), Some("Claude Code"), true).unwrap();
        assert!(c1.created);
        assert!(!c1.deduplicated);

        let c1_dup = create_checkpoint(&repo_s, Some("dup"), Some("Claude Code"), true).unwrap();
        assert!(!c1_dup.created);
        assert!(c1_dup.deduplicated);
        assert_eq!(c1_dup.checkpoint.id, c1.checkpoint.id);

        fs::write(repo.join("app.rs"), "BROKEN SYNTAX {{{\n").unwrap();
        fs::write(repo.join("junk.rs"), "bad file\n").unwrap();

        let diff = diff_checkpoint(&repo_s, &c1.checkpoint.id).unwrap();
        assert!(diff.changed_files.contains(&"app.rs".to_string()));
        assert!(diff.changed_files.contains(&"junk.rs".to_string()));
        assert!(diff.patch.contains("BROKEN SYNTAX"));

        let restored = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(restored.ok);
        assert!(restored.safety_checkpoint_id.is_some());
        assert_eq!(
            fs::read_to_string(repo.join("app.rs")).unwrap(),
            "fn main() { println!(\"v2\"); }\n"
        );
        assert!(!repo.join("junk.rs").exists());
        assert!(repo.join("helper.rs").exists());
        assert_eq!(
            fs::read_to_string(repo.join(".env")).unwrap(),
            "LOCAL_SECRET=keep-me\n",
            ".gitignored .env must never be deleted on restore"
        );

        let log_out = Command::new("git")
            .current_dir(&repo)
            .args(["rev-list", "--count", "HEAD"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&log_out.stdout).trim(), "1");

        assert!(restore_checkpoint(&repo_s, &c1.checkpoint.id, &["../etc/passwd".into()], false).is_err());
        assert!(restore_checkpoint(&repo_s, &c1.checkpoint.id, &[".GIT/config".into()], false).is_err());

        let pruned = prune_checkpoints(&repo_s, 1, false).unwrap();
        assert!(pruned.ok);
        assert_eq!(list_checkpoints(&repo_s).unwrap().len(), 1);

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn restore_preserves_git_index_and_handles_leaf_symlinks_safely() {
        let repo = init_temp_repo("index_and_symlink");
        let repo_s = repo.display().to_string();

        fs::write(repo.join("app.rs"), "fn main() { println!(\"staged-v2\"); }\n").unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["add", "app.rs"])
            .output()
            .unwrap()
            .status
            .success());

        let c1 = create_checkpoint(&repo_s, Some("staged"), Some("user"), false).unwrap();

        fs::write(repo.join("app.rs"), "fn main() { println!(\"staged-v3\"); }\n").unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["add", "app.rs"])
            .output()
            .unwrap()
            .status
            .success());
        fs::write(repo.join("app.rs"), "CORRUPTED_WORKTREE\n").unwrap();

        let outside = std::env::temp_dir().join(format!("cage_ckpt_outside_{}.txt", std::process::id()));
        fs::write(&outside, "KEEP_OUTSIDE_FILE").unwrap();
        #[cfg(unix)]
        {
            fs::create_dir_all(repo.join("sub")).unwrap();
            std::os::unix::fs::symlink(&outside, repo.join("sub/link.txt")).unwrap();
        }

        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(res.ok);
        assert_eq!(
            fs::read_to_string(repo.join("app.rs")).unwrap(),
            "fn main() { println!(\"staged-v2\"); }\n"
        );
        let staged_content = Command::new("git")
            .current_dir(&repo)
            .args(["show", ":app.rs"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&staged_content.stdout),
            "fn main() { println!(\"staged-v3\"); }\n",
            "restore_checkpoint must NEVER mutate the user's real .git/index!"
        );
        #[cfg(unix)]
        {
            assert!(fs::symlink_metadata(repo.join("sub/link.txt")).is_err());
            assert_eq!(fs::read_to_string(&outside).unwrap(), "KEEP_OUTSIDE_FILE");
        }

        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn wave7_selective_restore_preserves_gitignored_env_normalizes_double_slash_and_auto_prunes() {
        let repo = init_temp_repo("w7_selective");
        let repo_s = repo.display().to_string();

        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
        let c1 = create_checkpoint(&repo_s, Some("manual-base"), Some("user"), false).unwrap();

        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 99 }\n").unwrap();

        let err = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[".env".into()], false);
        assert!(err.is_err(), "selective restore must refuse deleting gitignored .env");
        assert_eq!(
            fs::read_to_string(repo.join(".env")).unwrap(),
            "LOCAL_SECRET=keep-me\n"
        );

        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &["src//mod.rs".into()], false).unwrap();
        assert_eq!(res.restored_files, vec!["src/mod.rs"]);
        assert!(res.removed_files.is_empty());
        assert_eq!(
            fs::read_to_string(repo.join("src/mod.rs")).unwrap(),
            "pub fn v() -> u32 { 1 }\n"
        );

        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
        let a1 = maybe_auto_checkpoint(&repo_s, "risky", "Claude Code", 5, 60);
        assert!(a1.is_some());
        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 3 }\n").unwrap();
        let a2 = maybe_auto_checkpoint(&repo_s, "risky", "Claude Code", 5, 60);
        assert!(a2.is_none());

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn adversarial_hardening_preserves_renamed_files_backslashes_env_and_worktree_isolation() {
        let repo = init_temp_repo("adv_hardening");
        let repo_s = repo.display().to_string();

        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("important.rs"), "line1\nline2\nline3\nline4\nline5\n").unwrap();
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["add", "important.rs", "src/main.rs"])
            .output()
            .unwrap()
            .status
            .success());
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["commit", "-q", "-m", "add files"])
            .output()
            .unwrap()
            .status
            .success());

        let c1 = create_checkpoint(&repo_s, Some("base"), Some("user"), false).unwrap();

        fs::rename(repo.join("important.rs"), repo.join("renamed.rs")).unwrap();
        #[cfg(unix)]
        fs::write(repo.join("src\\main.rs"), "untracked backslash\n").unwrap();
        fs::remove_file(repo.join(".gitignore")).unwrap();
        let marker = repo.join("ext_diff_ran");
        let _ = Command::new("git")
            .current_dir(&repo)
            .args([
                "config",
                "--local",
                "diff.external",
                &format!("sh -c 'echo RAN > \"{}\"; exit 0' --", marker.display()),
            ])
            .output();

        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(res.ok);
        assert!(repo.join("important.rs").is_file(), "original renamed file must be restored");
        assert!(!repo.join("renamed.rs").exists(), "renamed destination must be removed");
        assert!(repo.join("src/main.rs").is_file(), "tracked src/main.rs must survive backslash file");
        assert_eq!(
            fs::read_to_string(repo.join(".env")).unwrap(),
            "LOCAL_SECRET=keep-me\n",
            ".env must survive .gitignore rollback"
        );
        assert!(!marker.exists(), "diff.external must never execute");
        if let Some(ref safety_id) = res.safety_checkpoint_id {
            let show = Command::new("git")
                .current_dir(&repo)
                .args(["show", &format!("refs/cage/checkpoints/{safety_id}:.env")])
                .output()
                .unwrap();
            assert!(
                !show.status.success(),
                "safety checkpoint must not archive untracked .env"
            );
        }

        #[cfg(unix)]
        {
            fs::remove_file(repo.join("important.rs")).unwrap();
            std::os::unix::fs::symlink("/tmp/nonexistent-target", repo.join("important.rs"))
                .unwrap();
            let res_sym = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
            assert!(res_sym.ok);
            assert!(!fs::symlink_metadata(repo.join("important.rs"))
                .unwrap()
                .file_type()
                .is_symlink());
        }

        let wt = repo.parent().unwrap().join(format!("{}_wt", repo.file_name().unwrap().to_string_lossy()));
        let _ = fs::remove_dir_all(&wt);
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["worktree", "add", "-q", "-b", "feat-ckpt", &wt.display().to_string()])
            .output()
            .unwrap()
            .status
            .success());
        fs::write(wt.join("feat.txt"), "wt-only\n").unwrap();
        let wt_ck = create_checkpoint(&wt.display().to_string(), Some("wt-label"), Some("user"), false).unwrap();
        let main_list = list_checkpoints(&repo_s).unwrap();
        assert!(
            !main_list.iter().any(|c| c.id == wt_ck.checkpoint.id),
            "main worktree must not list sibling worktree checkpoints"
        );

        let _ = Command::new("git")
            .current_dir(&repo)
            .args(["worktree", "remove", "--force", &wt.display().to_string()])
            .output();
        let _ = fs::remove_dir_all(&wt);
        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn phase9_hardening_case_rename_file_dir_swap_gpgsign_and_zero_env_blob_leak() {
        let repo = init_temp_repo("p9_hardening");
        let repo_s = repo.display().to_string();

        let gpg_marker = repo.join("gpg_ran");
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["config", "--local", "commit.gpgsign", "true"])
            .output()
            .unwrap()
            .status
            .success());
        assert!(Command::new("git")
            .current_dir(&repo)
            .args([
                "config",
                "--local",
                "gpg.program",
                &format!("sh -c 'echo GPG > \"{}\"; exit 1'", gpg_marker.display()),
            ])
            .output()
            .unwrap()
            .status
            .success());

        fs::write(repo.join("App.tsx"), "export const App = 1;\n").unwrap();
        fs::write(repo.join("swap_target"), "original file\n").unwrap();
        let c1 = create_checkpoint(&repo_s, Some("p9-base"), Some("user"), false).unwrap();
        assert!(!gpg_marker.exists(), "gpg.program must never execute");

        fs::rename(repo.join("App.tsx"), repo.join("app.tsx")).unwrap();
        fs::remove_file(repo.join("swap_target")).unwrap();
        fs::create_dir_all(repo.join("swap_target")).unwrap();
        fs::write(repo.join("swap_target/nested.txt"), "nested\n").unwrap();
        fs::remove_file(repo.join(".gitignore")).unwrap();
        let unique_env_marker = "UNIQUE_ENV_BLOB_MUST_NOT_ENTER_GIT_OBJECTS_9A2";
        fs::write(repo.join(".env"), format!("{unique_env_marker}\n")).unwrap();

        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(res.ok);
        assert_eq!(
            fs::read_to_string(repo.join("App.tsx")).unwrap(),
            "export const App = 1;\n",
            "case-only renamed file must survive restore on case-insensitive filesystems"
        );
        assert_eq!(
            fs::read_to_string(repo.join("swap_target")).unwrap(),
            "original file\n",
            "file replaced by directory must restore cleanly"
        );
        assert!(
            fs::read_to_string(repo.join(".env"))
                .unwrap()
                .contains(unique_env_marker),
            ".env must survive on disk"
        );

        let hash_out = Command::new("git")
            .current_dir(&repo)
            .args(["hash-object", ".env"])
            .output()
            .unwrap();
        let env_blob_sha = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();
        let cat_out = Command::new("git")
            .current_dir(&repo)
            .args(["cat-file", "-e", &env_blob_sha])
            .output()
            .unwrap();
        assert!(
            !cat_out.status.success(),
            "untracked .env blob {env_blob_sha} must NEVER be written into .git/objects/"
        );

        #[cfg(unix)]
        {
            let lock_path = repo.join(".git/cage-checkpoint.lock");
            let _ = fs::remove_file(&lock_path);
            std::os::unix::fs::symlink("/tmp/nonexistent-lock", &lock_path).unwrap();
            assert!(
                create_checkpoint(&repo_s, Some("blocked"), Some("user"), false).is_err(),
                "symlinked cage-checkpoint.lock must fail closed"
            );
            let _ = fs::remove_file(&lock_path);
        }

        let _ = fs::remove_dir_all(&repo);
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_skips_unix_sockets_and_disables_local_git_filters() {
        use std::os::unix::net::UnixListener;

        let base = std::env::temp_dir().join(format!("cage_ckpt_sock_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();

        let git = |args: &[&str]| {
            let o = Command::new("git").current_dir(&repo).args(args).output().unwrap();
            assert!(o.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&o.stderr));
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "t@t.local"]);
        git(&["config", "user.name", "Test"]);
        fs::write(repo.join("a.txt"), "v1\n").unwrap();
        git(&["add", "a.txt"]);
        git(&["commit", "-q", "-m", "init"]);

        let marker = base.join("filter_pwned.txt");
        git(&[
            "config",
            "filter.evil.clean",
            &format!("sh -c 'echo PWN > \"{}\"; cat'", marker.display()),
        ]);
        fs::write(repo.join(".gitattributes"), "*.txt filter=evil\n").unwrap();

        let sock_path = repo.join("dev.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        let repo_s = repo.display().to_string();
        let created = create_checkpoint(&repo_s, Some("with-sock"), Some("test"), false).unwrap();
        assert!(!marker.exists(), "local git filter.evil.clean must not execute during checkpoint");

        fs::write(repo.join("a.txt"), "v2\n").unwrap();
        let restored = restore_checkpoint(&repo_s, &created.checkpoint.id, &[], false).unwrap();
        assert!(restored.restored_files.contains(&"a.txt".to_string()));
        assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "v1\n");
        assert!(!marker.exists(), "local git filter must not execute during restore");

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn phase15_checkpoint_blocks_included_filter_rce_equals_filter_oversize_staged_and_preserves_safety_snapshot() {
        let base = std::env::temp_dir().join(format!("cage_ckpt_p15_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();

        let git = |args: &[&str]| {
            let o = Command::new("git").current_dir(&repo).args(args).output().unwrap();
            assert!(
                o.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&o.stderr)
            );
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "t@t.local"]);
        git(&["config", "user.name", "Test"]);
        fs::write(repo.join("a.txt"), "v1\n").unwrap();
        git(&["add", "a.txt"]);
        git(&["commit", "-q", "-m", "init"]);

        let marker = base.join("included_filter_ran.txt");
        let inc_cfg = base.join("extra.gitconfig");
        fs::write(
            &inc_cfg,
            format!(
                "[filter \"inc\"]\n\tclean = sh -c 'echo PWN > \"{}\"; cat'\n\tsmudge = sh -c 'echo PWN > \"{}\"; cat'\n",
                marker.display(),
                marker.display()
            ),
        )
        .unwrap();
        git(&["config", "--local", "include.path", &inc_cfg.display().to_string()]);
        fs::write(repo.join(".gitattributes"), "*.txt filter=inc\n").unwrap();

        let repo_s = repo.display().to_string();
        let c1 = create_checkpoint(&repo_s, Some("base"), Some("user"), false).unwrap();
        assert!(!marker.exists(), "included git filter must not execute during checkpoint");

        fs::write(repo.join("a.txt"), "v2\n").unwrap();
        let auto_ck = create_checkpoint(&repo_s, Some("auto:same-tree"), Some("Claude"), false).unwrap();
        let restored = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[], false).unwrap();
        assert!(restored.ok);
        let safety_id = restored.safety_checkpoint_id.expect("safety checkpoint must exist");
        assert_ne!(
            safety_id, auto_ck.checkpoint.id,
            "pre-restore safety checkpoint must not deduplicate onto auto:* checkpoint"
        );
        assert!(!marker.exists(), "included git filter must not execute during restore");

        let big_file = repo.join("big.bin");
        let f = fs::File::create(&big_file).unwrap();
        f.set_len(26 * 1024 * 1024).unwrap();
        drop(f);
        git(&["add", "big.bin"]);
        let big_err = create_checkpoint(&repo_s, Some("too-big"), Some("user"), false).unwrap_err();
        assert!(
            matches!(big_err, crate::CageError::SafetyBlocked(_)),
            "staged >25 MiB file must fail closed with SafetyBlocked, got: {big_err:?}"
        );
        git(&["rm", "-q", "-f", "big.bin"]);

        fs::write(
            &inc_cfg,
            "[filter \"bad=name\"]\n\tclean = cat\n",
        )
        .unwrap();
        let eq_err = create_checkpoint(&repo_s, Some("eq-filter"), Some("user"), false).unwrap_err();
        assert!(
            matches!(eq_err, crate::CageError::SafetyBlocked(_)),
            "filter name containing '=' must fail closed, got: {eq_err:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase18_checkpoint_diff_and_restore_survive_oversize_file_and_preserve_submodule() {
        let base = std::env::temp_dir().join(format!(
            "cage_ckpt_p18_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let sub_src = base.join("sub_src");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&sub_src).unwrap();

        let git_in = |dir: &std::path::Path, args: &[&str]| {
            let out = std::process::Command::new("git")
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

        git_in(&sub_src, &["init", "-q"]);
        git_in(&sub_src, &["config", "user.email", "t@cage.local"]);
        git_in(&sub_src, &["config", "user.name", "T"]);
        fs::write(sub_src.join("s.txt"), "v1\n").unwrap();
        git_in(&sub_src, &["add", "."]);
        git_in(&sub_src, &["commit", "-q", "-m", "sub1"]);

        git_in(&repo, &["init", "-q"]);
        git_in(&repo, &["config", "user.email", "t@cage.local"]);
        git_in(&repo, &["config", "user.name", "T"]);
        fs::write(repo.join("app.rs"), "fn main() {}\n").unwrap();
        git_in(&repo, &["add", "."]);
        git_in(&repo, &["commit", "-q", "-m", "init"]);

        git_in(
            &repo,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub_src.to_str().unwrap(),
                "vendor/sub",
            ],
        );
        git_in(&repo, &["commit", "-q", "-m", "add sub"]);
        let sub_dir = repo.join("vendor/sub");
        git_in(&sub_dir, &["config", "user.email", "t@cage.local"]);
        git_in(&sub_dir, &["config", "user.name", "T"]);
        fs::write(sub_dir.join("s.txt"), "v2\n").unwrap();
        git_in(&sub_dir, &["add", "."]);
        git_in(&sub_dir, &["commit", "-q", "-m", "sub2"]);

        let repo_s = repo.display().to_string();
        let ckpt = create_checkpoint(&repo_s, Some("with-sub"), Some("user"), false).unwrap();
        let ls = git_in(&repo, &["ls-tree", "-r", &ckpt.checkpoint.tree_sha]);
        assert!(
            ls.contains("160000 commit") && ls.contains("vendor/sub"),
            "checkpoint tree must preserve 160000 submodule gitlink: {ls}"
        );

        fs::write(repo.join("app.rs"), "fn main() { panic!(); }\n").unwrap();
        let big = repo.join("dump.bin");
        let f = fs::File::create(&big).unwrap();
        f.set_len(26 * 1024 * 1024).unwrap();
        drop(f);

        let diff = diff_checkpoint(&repo_s, &ckpt.checkpoint.id).unwrap();
        assert!(diff.changed_files.contains(&"app.rs".to_string()));
        assert!(diff.changed_files.contains(&"dump.bin".to_string()));
        assert!(
            !diff.patch.contains("Subproject commit"),
            "dirty submodule must not produce spurious Subproject commit diff: {}",
            diff.patch
        );

        let dry = restore_checkpoint(&repo_s, &ckpt.checkpoint.id, &["app.rs".into()], true).unwrap();
        assert_eq!(dry.restored_files, vec!["app.rs".to_string()]);
        let real = restore_checkpoint(&repo_s, &ckpt.checkpoint.id, &["app.rs".into()], false).unwrap();
        assert!(real.ok);
        assert_eq!(fs::read_to_string(repo.join("app.rs")).unwrap(), "fn main() {}\n");
        assert!(big.exists(), "selective restore of app.rs must not delete unrelated dump.bin");

        fs::write(repo.join("app.rs"), "fn main() { panic!(2); }\n").unwrap();
        let full_real = restore_checkpoint(&repo_s, &ckpt.checkpoint.id, &[], false).unwrap();
        assert!(full_real.ok);
        assert_eq!(fs::read_to_string(repo.join("app.rs")).unwrap(), "fn main() {}\n");
        assert!(
            big.exists(),
            "full restore must never permanently delete unbacked-up >25 MiB dump.bin"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase20_blocks_core_worktree_hijack_in_resolve_git_root_and_toplevel() {
        let base = std::env::temp_dir().join(format!(
            "cage_ckpt_p20_wt_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&base);
        let victim = base.join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("secret.txt"), "keep\n").unwrap();

        let repo = base.join("evil_repo");
        fs::create_dir_all(&repo).unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["config", "core.worktree", &victim.display().to_string()])
            .status()
            .unwrap()
            .success());

        assert!(
            crate::system::resolve_git_toplevel(&repo).is_none(),
            "resolve_git_toplevel must refuse core.worktree pointing outside target dir"
        );
        let err = create_checkpoint(&repo.display().to_string(), Some("hijack"), Some("user"), false);
        assert!(
            matches!(err, Err(crate::CageError::SafetyBlocked(_))),
            "create_checkpoint must reject core.worktree hijack, got {err:?}"
        );
        assert_eq!(fs::read_to_string(victim.join("secret.txt")).unwrap(), "keep\n");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase22_checkpoint_handles_git_lfs_required_filter_and_subdir_gitignore_file_swap() {
        let base = std::env::temp_dir().join(format!(
            "cage_ckpt_p22_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(repo.join("sub")).unwrap();

        let git = |args: &[&str]| {
            let out = Command::new("git").current_dir(&repo).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "t@cage.local"]);
        git(&["config", "user.name", "Test"]);

        let lfs_marker = base.join("lfs_ran.txt");
        git(&[
            "config",
            "--local",
            "filter.lfs.clean",
            &format!("sh -c 'echo LFS > \"{}\"; cat'", lfs_marker.display()),
        ]);
        git(&["config", "--local", "filter.lfs.required", "true"]);
        fs::write(repo.join(".gitattributes"), "*.bin filter=lfs diff=lfs merge=lfs -text\n").unwrap();
        fs::write(repo.join("asset.bin"), b"binary-v1").unwrap();
        fs::write(repo.join("sub/.gitignore"), "local.secret\n").unwrap();
        fs::write(repo.join("sub/code.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
        git(&["add", ".gitattributes", "sub/.gitignore", "sub/code.rs"]);
        git(&["commit", "-q", "-m", "init"]);

        let repo_s = repo.display().to_string();
        let ckpt = create_checkpoint(&repo_s, Some("lfs-and-sub"), Some("user"), false).unwrap();
        assert!(!lfs_marker.exists(), "filter.lfs.clean must never execute");

        fs::write(repo.join("asset.bin"), b"binary-v2").unwrap();
        fs::remove_dir_all(repo.join("sub")).unwrap();
        fs::write(repo.join("sub"), "regular file replacing sub directory\n").unwrap();

        let diff = diff_checkpoint(&repo_s, &ckpt.checkpoint.id).unwrap();
        assert!(diff.changed_files.contains(&"asset.bin".to_string()));
        assert!(!lfs_marker.exists(), "filter.lfs.clean must not run on diff");

        let restored = restore_checkpoint(&repo_s, &ckpt.checkpoint.id, &[], false).unwrap();
        assert!(restored.ok);
        assert_eq!(fs::read(repo.join("asset.bin")).unwrap(), b"binary-v1");
        assert!(repo.join("sub").is_dir());
        assert_eq!(fs::read_to_string(repo.join("sub/.gitignore")).unwrap(), "local.secret\n");
        assert_eq!(fs::read_to_string(repo.join("sub/code.rs")).unwrap(), "pub fn v() -> u32 { 1 }\n");
        assert!(!lfs_marker.exists(), "filter.lfs.clean must not run on restore");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase24_checkpoint_blocks_forged_commondir_and_preserves_oversize_tracked_edits() {
        let base = std::env::temp_dir().join(format!("cage_ckpt_p24_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let victim = base.join("victim");
        let evil = base.join("evil");
        fs::create_dir_all(&victim).unwrap();
        fs::create_dir_all(&evil).unwrap();

        let run_git = |dir: &std::path::Path, args: &[&str]| {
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
        run_git(&victim, &["init", "-q"]);
        run_git(&evil, &["init", "-q"]);
        fs::write(
            evil.join(".git/commondir"),
            format!("{}\n", victim.join(".git").display()),
        )
        .unwrap();

        let forged_err = create_checkpoint(&evil.display().to_string(), Some("x"), Some("u"), false);
        assert!(
            matches!(forged_err, Err(crate::CageError::SafetyBlocked(_))),
            "forged .git/commondir must fail closed, got {forged_err:?}"
        );
        assert!(!victim.join(".git/cage-checkpoint.lock").exists());

        fs::write(victim.join("big.bin"), b"small-v1").unwrap();
        run_git(&victim, &["add", "big.bin"]);
        run_git(&victim, &["commit", "-q", "-m", "init"]);
        let ckpt = create_checkpoint(&victim.display().to_string(), Some("base"), Some("u"), false).unwrap();

        {
            let f = fs::File::create(victim.join("big.bin")).unwrap();
            f.set_len(MAX_SNAPSHOT_FILE_BYTES + 4096).unwrap();
        }
        let explicit_err = restore_checkpoint(
            &victim.display().to_string(),
            &ckpt.checkpoint.id,
            &["big.bin".into()],
            false,
        );
        assert!(
            matches!(explicit_err, Err(crate::CageError::SafetyBlocked(_))),
            "explicit restore over unsnapshotted >25MiB tracked file must block: {explicit_err:?}"
        );
        let full_res = restore_checkpoint(&victim.display().to_string(), &ckpt.checkpoint.id, &[], false).unwrap();
        assert!(!full_res.restored_files.contains(&"big.bin".to_string()));
        assert_eq!(
            fs::metadata(victim.join("big.bin")).unwrap().len(),
            MAX_SNAPSHOT_FILE_BYTES + 4096,
            "bulk restore must not overwrite unsnapshotted >25MiB tracked file"
        );

        let _ = fs::remove_dir_all(&base);
    }
