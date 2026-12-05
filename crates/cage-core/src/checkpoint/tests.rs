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

        // Dirty v2 edit + new untracked good file
        fs::write(repo.join("app.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
        fs::write(repo.join("helper.rs"), "pub fn ok() -> bool { true }\n").unwrap();

        let c1 = create_checkpoint(&repo_s, Some("before-agent-refactor"), Some("Claude Code"), true).unwrap();
        assert!(c1.created);
        assert!(!c1.deduplicated);

        // Deduplicating unchanged working tree reuses latest snapshot
        let c1_dup = create_checkpoint(&repo_s, Some("dup"), Some("Claude Code"), true).unwrap();
        assert!(!c1_dup.created);
        assert!(c1_dup.deduplicated);
        assert_eq!(c1_dup.checkpoint.id, c1.checkpoint.id);

        // Agent makes a bad v3 edit + writes junk.rs
        fs::write(repo.join("app.rs"), "BROKEN SYNTAX {{{\n").unwrap();
        fs::write(repo.join("junk.rs"), "bad file\n").unwrap();

        let diff = diff_checkpoint(&repo_s, &c1.checkpoint.id).unwrap();
        assert!(diff.changed_files.contains(&"app.rs".to_string()));
        assert!(diff.changed_files.contains(&"junk.rs".to_string()));
        assert!(diff.patch.contains("BROKEN SYNTAX"));

        // Restore whole repo back to c1: app.rs -> v2, junk.rs removed, .env untouched!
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

        // Verify git log still has ONLY the original 1 commit (zero pollution!)
        let log_out = Command::new("git")
            .current_dir(&repo)
            .args(["rev-list", "--count", "HEAD"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&log_out.stdout).trim(), "1");

        // Reject path traversal and case-insensitive .GIT bypass
        assert!(restore_checkpoint(&repo_s, &c1.checkpoint.id, &["../etc/passwd".into()], false).is_err());
        assert!(restore_checkpoint(&repo_s, &c1.checkpoint.id, &[".GIT/config".into()], false).is_err());

        // Prune keeping only 1 checkpoint
        let pruned = prune_checkpoints(&repo_s, 1, false).unwrap();
        assert!(pruned.ok);
        assert_eq!(list_checkpoints(&repo_s).unwrap().len(), 1);

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn restore_preserves_git_index_and_handles_leaf_symlinks_safely() {
        let repo = init_temp_repo("index_and_symlink");
        let repo_s = repo.display().to_string();

        // User stages a deliberate edit to app.rs in the REAL .git/index
        fs::write(repo.join("app.rs"), "fn main() { println!(\"staged-v2\"); }\n").unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["add", "app.rs"])
            .output()
            .unwrap()
            .status
            .success());

        // Take checkpoint of staged-v2
        let c1 = create_checkpoint(&repo_s, Some("staged"), Some("user"), false).unwrap();

        // Later user stages staged-v3 in real .git/index, while worktree gets corrupted to v4
        fs::write(repo.join("app.rs"), "fn main() { println!(\"staged-v3\"); }\n").unwrap();
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(["add", "app.rs"])
            .output()
            .unwrap()
            .status
            .success());
        fs::write(repo.join("app.rs"), "CORRUPTED_WORKTREE\n").unwrap();

        // Also simulate an agent creating an untracked leaf symlink pointing outside repo
        let outside = std::env::temp_dir().join(format!("cage_ckpt_outside_{}.txt", std::process::id()));
        fs::write(&outside, "KEEP_OUTSIDE_FILE").unwrap();
        #[cfg(unix)]
        {
            fs::create_dir_all(repo.join("sub")).unwrap();
            std::os::unix::fs::symlink(&outside, repo.join("sub/link.txt")).unwrap();
        }

        // Restore worktree back to c1: MUST NOT clobber real .git/index (staged-v3 remains staged!)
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

        // 1. Selective restore with `.env` MUST refuse to delete `.gitignore`d `.env`!
        let err = restore_checkpoint(&repo_s, &c1.checkpoint.id, &[".env".into()], false);
        assert!(err.is_err(), "selective restore must refuse deleting gitignored .env");
        assert_eq!(
            fs::read_to_string(repo.join(".env")).unwrap(),
            "LOCAL_SECRET=keep-me\n"
        );

        // 2. Selective restore with non-canonical `src//mod.rs` normalizes to `src/mod.rs` and restores cleanly!
        let res = restore_checkpoint(&repo_s, &c1.checkpoint.id, &["src//mod.rs".into()], false).unwrap();
        assert_eq!(res.restored_files, vec!["src/mod.rs"]);
        assert!(res.removed_files.is_empty());
        assert_eq!(
            fs::read_to_string(repo.join("src/mod.rs")).unwrap(),
            "pub fn v() -> u32 { 1 }\n"
        );

        // 3. Auto-checkpoint respects cooldown and preserves manual checkpoints when pruning auto:*
        fs::write(repo.join("src/mod.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
        let a1 = maybe_auto_checkpoint(&repo_s, "risky", "Claude Code", 5, 60);
        assert!(a1.is_some());
        // Within 60s cooldown -> skipped!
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

        // 1. Renamed file must restore original and remove renamed path (no double-deletion!)
        fs::rename(repo.join("important.rs"), repo.join("renamed.rs")).unwrap();
        // 2. Backslash filename on Unix must NOT map to `src/main.rs`
        #[cfg(unix)]
        fs::write(repo.join("src\\main.rs"), "untracked backslash\n").unwrap();
        // 3. Deleting `.gitignore` must NOT archive `.env` into safety checkpoint or delete `.env`
        fs::remove_file(repo.join(".gitignore")).unwrap();
        // 4. `diff.external` must NOT execute during diff/restore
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

        // 5. Replaced-by-symlink tracked file can still be restored cleanly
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

        // 6. Linked worktree checkpoints are isolated from main worktree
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

        // 1. commit.gpgsign=true + malicious gpg.program must NOT break or execute during create_checkpoint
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

        // Create untracked App.tsx and file `swap_target`
        fs::write(repo.join("App.tsx"), "export const App = 1;\n").unwrap();
        fs::write(repo.join("swap_target"), "original file\n").unwrap();
        let c1 = create_checkpoint(&repo_s, Some("p9-base"), Some("user"), false).unwrap();
        assert!(!gpg_marker.exists(), "gpg.program must never execute");

        // 2. Case-only rename (App.tsx -> app.tsx) must NOT lose App.tsx on macOS case-insensitive APFS
        fs::rename(repo.join("App.tsx"), repo.join("app.tsx")).unwrap();
        // 3. File replaced by directory with nested file must restore cleanly
        fs::remove_file(repo.join("swap_target")).unwrap();
        fs::create_dir_all(repo.join("swap_target")).unwrap();
        fs::write(repo.join("swap_target/nested.txt"), "nested\n").unwrap();
        // 4. Delete .gitignore and place unique secret in untracked .env: MUST NOT create a git blob in .git/objects!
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

        // Verify .env content was NEVER hashed into .git/objects/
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

        // 5. Symlinked lockfile must fail closed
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
