use super::hooks::{
    strip_marker_block, HOOK_START_MARKER, PRE_COMMIT_END_MARKER, PRE_COMMIT_START_MARKER,
};
use super::sync::{apply_canonical_rule_sync_in, render_synced_target_content};
use super::*;
use crate::memory_fix::undo_memory_edit_in;
use crate::CageError;
use std::fs;

#[test]
fn canonical_rule_sync_preserves_custom_sections_updates_idempotently_and_undoes() {
    let root = std::env::temp_dir().join(format!("cage_rule_sync_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let bak = root.join(".bak");
    fs::create_dir_all(&bak).unwrap();

    fs::write(root.join("AGENTS.md"), "# Team Rules\n- Use pnpm\n").unwrap();
    fs::write(
        root.join("CLAUDE.md"),
        "# Claude Local Notes\n- Keep answers brief\n",
    )
    .unwrap();

    let plan = preview_canonical_rule_sync(root.to_str().unwrap(), Some("AGENTS.md")).unwrap();
    assert_eq!(plan.canonical_rel_path, "AGENTS.md");
    assert!(plan.targets.iter().any(|t| t.id == "claude" && t.status == "merge"));
    assert!(plan.targets.iter().any(|t| t.id == "cursor" && t.status == "create"));

    let res = apply_canonical_rule_sync_in(
        &bak,
        root.to_str().unwrap(),
        Some("AGENTS.md"),
        &["claude".into(), "cursor".into()],
        false,
    )
    .unwrap();
    assert_eq!(res.changed_files.len(), 2);

    let claude_after = fs::read_to_string(root.join("CLAUDE.md")).unwrap();
    assert!(claude_after.contains("# Claude Local Notes"));
    assert!(claude_after.contains("Use pnpm"));
    assert!(claude_after.contains("CAGE:SYNC:START"));

    let cursor_after =
        fs::read_to_string(root.join(".cursor/rules/cage-synced.mdc")).unwrap();
    assert!(cursor_after.contains("alwaysApply: true"));
    assert!(cursor_after.contains("Use pnpm"));

    let plan2 = preview_canonical_rule_sync(root.to_str().unwrap(), Some("AGENTS.md")).unwrap();
    assert!(plan2.targets.iter().find(|t| t.id == "claude").unwrap().in_sync);
    assert!(plan2.targets.iter().find(|t| t.id == "cursor").unwrap().in_sync);

    undo_memory_edit_in(&bak, &res.undo_id.unwrap()).unwrap();
    let claude_restored = fs::read_to_string(root.join("CLAUDE.md")).unwrap();
    assert!(!claude_restored.contains("CAGE:SYNC:START"));
    assert!(claude_restored.contains("# Claude Local Notes"));
    assert!(!root.join(".cursor/rules/cage-synced.mdc").exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn git_post_commit_hook_install_and_uninstall_preserve_existing_user_hook() {
    let root = std::env::temp_dir().join(format!("cage_git_hook_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join(".git/hooks")).unwrap();
    let hook = root.join(".git/hooks/post-commit");
    fs::write(&hook, "#!/bin/sh\necho \"custom user hook\"\n").unwrap();

    let st0 = get_memory_git_hook_status(root.to_str().unwrap()).unwrap();
    assert!(st0.is_git_repo);
    assert!(!st0.installed);
    assert!(st0.has_other_hooks);

    let inst = install_memory_git_hook(root.to_str().unwrap(), false).unwrap();
    assert!(inst.installed);
    let after_install = fs::read_to_string(&hook).unwrap();
    assert!(after_install.contains("echo \"custom user hook\""));
    assert!(after_install.contains(HOOK_START_MARKER));
    assert!(after_install.contains("--refresh-cache"));

    let st1 = get_memory_git_hook_status(root.to_str().unwrap()).unwrap();
    assert!(st1.installed);
    assert!(st1.has_other_hooks);

    let uninst = uninstall_memory_git_hook(root.to_str().unwrap()).unwrap();
    assert!(!uninst.installed);
    let after_uninstall = fs::read_to_string(&hook).unwrap();
    assert!(after_uninstall.contains("echo \"custom user hook\""));
    assert!(!after_uninstall.contains(HOOK_START_MARKER));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase5_rule_sync_blocks_env_symlinks_and_secret_exfiltration() {
    let base = std::env::temp_dir().join(format!(
        "cage_sync_p5_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let repo = base.join("repo");
    let outside = base.join("outside");
    let bak = base.join("_bak");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(repo.join(".env"), "API_KEY=plain\n").unwrap();
    assert!(matches!(
        apply_canonical_rule_sync_in(
            &bak,
            repo.to_str().unwrap(),
            Some(".env"),
            &["claude_md".into()],
            false,
        ),
        Err(CageError::SafetyBlocked(_))
    ));

    #[cfg(unix)]
    {
        let secret_doc = outside.join("private.md");
        fs::write(&secret_doc, "# Private Host Doc\n").unwrap();
        std::os::unix::fs::symlink(&secret_doc, repo.join("link.md")).unwrap();
        assert!(matches!(
            apply_canonical_rule_sync_in(
                &bak,
                repo.to_str().unwrap(),
                Some("link.md"),
                &["claude_md".into()],
                false,
            ),
            Err(CageError::SafetyBlocked(_))
        ));
    }

    let fake_key = format!("{}{}", "sk-ant-api03-", "SyncLeakSecret112233445566778899");
    fs::write(repo.join("AGENTS.md"), format!("# Rules\n- use {fake_key}\n")).unwrap();
    assert!(matches!(
        apply_canonical_rule_sync_in(
            &bak,
            repo.to_str().unwrap(),
            Some("AGENTS.md"),
            &["claude_md".into()],
            false,
        ),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(!repo.join("CLAUDE.md").exists());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase7_hardens_sync_symlinks_inline_end_marker_and_git_hooks() {
    let base = std::env::temp_dir().join(format!("cage_sync_p7_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let outside = base.join("outside");
    let bak = base.join("_bak");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(outside.join("rules")).unwrap();

    fs::write(
        repo.join("AGENTS.md"),
        "# Rules\n- Preserve `<!-- CAGE:SYNC:END -->` markers in docs.\n- Always run cargo test.\n",
    )
    .unwrap();
    apply_canonical_rule_sync_in(&bak, repo.to_str().unwrap(), Some("AGENTS.md"), &["claude".into()], false).unwrap();
    let first = fs::read_to_string(repo.join("CLAUDE.md")).unwrap();
    let second_res = apply_canonical_rule_sync_in(&bak, repo.to_str().unwrap(), Some("AGENTS.md"), &["claude".into()], false).unwrap();
    assert!(second_res.changed_files.is_empty(), "inline marker broke idempotency: {first}");
    let preview = preview_canonical_rule_sync(repo.to_str().unwrap(), Some("AGENTS.md")).unwrap();
    let claude_t = preview.targets.iter().find(|t| t.id == "claude").unwrap();
    assert!(claude_t.in_sync, "expected in_sync=true, got: {claude_t:?}");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, repo.join(".agent")).unwrap();
        assert!(matches!(
            preview_canonical_rule_sync(repo.to_str().unwrap(), Some("AGENTS.md")),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(matches!(
            apply_canonical_rule_sync_in(
                &bak,
                repo.to_str().unwrap(),
                Some("AGENTS.md"),
                &["antigravity".into()],
                false,
            ),
            Err(CageError::SafetyBlocked(_))
        ));
        assert!(!outside.join("rules/cage-synced.md").exists());
        fs::remove_file(repo.join(".agent")).unwrap();
    }

    let git = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .current_dir(&repo)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    let hooks_dir = repo.join(".git/hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let pre_hook = hooks_dir.join("pre-commit");
    fs::write(&pre_hook, "#!/bin/sh\nexec echo custom-user-hook\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pre_hook, fs::Permissions::from_mode(0o755)).unwrap();
    }
    install_pre_commit_git_hook(repo.to_str().unwrap(), false, false).unwrap();
    let installed_body = fs::read_to_string(&pre_hook).unwrap();
    let cage_pos = installed_body.find(PRE_COMMIT_START_MARKER).unwrap();
    let exec_pos = installed_body.find("exec echo custom-user-hook").unwrap();
    assert!(
        cage_pos < exec_pos,
        "pre-commit block must run BEFORE user exec:\n{installed_body}"
    );
    uninstall_pre_commit_git_hook(repo.to_str().unwrap()).unwrap();
    let after_uninst = fs::read_to_string(&pre_hook).unwrap();
    assert!(after_uninst.contains("exec echo custom-user-hook"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&pre_hook).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "uninstall must preserve 0755 execute bit");
    }

    let unclosed = format!("#!/bin/sh\n{PRE_COMMIT_START_MARKER}\necho user-line\n");
    assert_eq!(
        strip_marker_block(&unclosed, PRE_COMMIT_START_MARKER, PRE_COMMIT_END_MARKER),
        unclosed
    );

    git(&["config", "core.hooksPath", outside.to_str().unwrap()]);
    assert!(matches!(
        install_pre_commit_git_hook(repo.to_str().unwrap(), false, false),
        Err(CageError::SafetyBlocked(_))
    ));
    git(&["config", "--unset", "core.hooksPath"]);

    let fake_repo = base.join("fake_repo");
    fs::create_dir_all(&fake_repo).unwrap();
    fs::write(fake_repo.join(".git"), format!("gitdir: {}\n", outside.display())).unwrap();
    assert!(matches!(
        install_memory_git_hook(fake_repo.to_str().unwrap(), false),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(!outside.join("hooks/post-commit").exists());

    let victim_repo = base.join("victim_repo");
    fs::create_dir_all(&victim_repo).unwrap();
    assert!(std::process::Command::new("git")
        .current_dir(&victim_repo)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    let evil_dir = base.join("evil_cross_repo");
    fs::create_dir_all(&evil_dir).unwrap();
    fs::write(
        evil_dir.join(".git"),
        format!("gitdir: {}\n", victim_repo.join(".git").display()),
    )
    .unwrap();
    assert!(matches!(
        install_pre_commit_git_hook(evil_dir.to_str().unwrap(), false, false),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(!victim_repo.join(".git/hooks/pre-commit").exists());

    let evil_commondir = base.join("evil_commondir");
    fs::create_dir_all(&evil_commondir).unwrap();
    assert!(std::process::Command::new("git")
        .current_dir(&evil_commondir)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    fs::write(
        evil_commondir.join(".git/commondir"),
        format!("{}\n", victim_repo.join(".git").display()),
    )
    .unwrap();
    assert!(matches!(
        install_pre_commit_git_hook(evil_commondir.to_str().unwrap(), false, false),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(!victim_repo.join(".git/hooks/pre-commit").exists());

    let nested_sub = victim_repo.join("sub/dir");
    fs::create_dir_all(&nested_sub).unwrap();
    assert!(matches!(
        install_pre_commit_git_hook(nested_sub.to_str().unwrap(), false, false),
        Err(CageError::SafetyBlocked(_))
    ));

    let py_hook = victim_repo.join(".git/hooks/pre-commit");
    fs::write(&py_hook, "#!/usr/bin/env python3\nprint('ok')\n").unwrap();
    assert!(matches!(
        install_pre_commit_git_hook(victim_repo.to_str().unwrap(), false, false),
        Err(CageError::SafetyBlocked(_))
    ));
    assert_eq!(
        fs::read_to_string(&py_hook).unwrap(),
        "#!/usr/bin/env python3\nprint('ok')\n"
    );

    let doc_with_fence = "<!-- CAGE:SYNC:START source=\"AGENTS.md\" -->\nold\n<!-- CAGE:SYNC:END -->\n\n## Custom User Rules\nKeep me!\n```md\n<!-- CAGE:SYNC:END -->\n```\n";
    let rendered = render_synced_target_content(Some(doc_with_fence), "AGENTS.md", "new rule", false);
    assert!(
        rendered.contains("## Custom User Rules\nKeep me!"),
        "custom user rules between sync block and fenced example must survive:\n{rendered}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase13_blocks_forged_worktree_commondir_and_handles_nested_tilde_fence() {
    let base = std::env::temp_dir().join(format!(
        "cage_sync_p13_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    let victim = base.join("victim");
    let attacker = base.join("attacker");
    let fake_gitdir = base.join("fake_gitdir");
    fs::create_dir_all(&victim).unwrap();
    fs::create_dir_all(&attacker).unwrap();
    fs::create_dir_all(&fake_gitdir).unwrap();

    assert!(std::process::Command::new("git")
        .current_dir(&victim)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    fs::write(
        attacker.join(".git"),
        format!("gitdir: {}\n", fake_gitdir.display()),
    )
    .unwrap();
    fs::write(
        fake_gitdir.join("gitdir"),
        format!("{}\n", attacker.join(".git").display()),
    )
    .unwrap();
    fs::write(fake_gitdir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        fake_gitdir.join("commondir"),
        format!("{}\n", victim.join(".git").display()),
    )
    .unwrap();

    assert!(matches!(
        install_pre_commit_git_hook(attacker.to_str().unwrap(), false, false),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(!victim.join(".git/hooks/pre-commit").exists());

    let nested_fence_doc = "<!-- CAGE:SYNC:START source=\"AGENTS.md\" -->\nold\n<!-- CAGE:SYNC:END -->\n\n## Custom\n```md\n~~~\nexample\n~~~\n<!-- CAGE:SYNC:END -->\n```\nKeep trailing!\n";
    let rendered = render_synced_target_content(Some(nested_fence_doc), "AGENTS.md", "new", false);
    assert!(
        rendered.contains("Keep trailing!"),
        "nested tilde fence corrupted CAGE:SYNC span:\n{rendered}"
    );
    assert_eq!(rendered.matches("CAGE:SYNC:START").count(), 1);

    let crlf_existing =
        "# Header\r\n<!-- CAGE:SYNC:START source=\"AGENTS.md\" -->\r\nold\r\n<!-- CAGE:SYNC:END -->\r\nFooter\r\n";
    let crlf_rendered =
        render_synced_target_content(Some(crlf_existing), "AGENTS.md", "line1\nline2", false);
    assert!(
        !crlf_rendered.replace("\r\n", "").contains('\n'),
        "CRLF sync output must not contain stray bare LF:\n{crlf_rendered:?}"
    );

    let bom_py_repo = base.join("bom_py_repo");
    fs::create_dir_all(&bom_py_repo).unwrap();
    assert!(std::process::Command::new("git")
        .current_dir(&bom_py_repo)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    fs::write(
        bom_py_repo.join(".git/hooks/pre-commit"),
        "\u{FEFF}#!/usr/bin/env python3\nprint('hi')\n",
    )
    .unwrap();
    assert!(matches!(
        install_pre_commit_git_hook(bom_py_repo.to_str().unwrap(), false, false),
        Err(CageError::SafetyBlocked(_))
    ));

    let unclosed_repo = base.join("unclosed_hook_repo");
    fs::create_dir_all(&unclosed_repo).unwrap();
    assert!(std::process::Command::new("git")
        .current_dir(&unclosed_repo)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    fs::write(
        unclosed_repo.join(".git/hooks/post-commit"),
        "#!/bin/sh\n# CAGE-MEMORY-HOOK-START\necho custom\n",
    )
    .unwrap();
    assert!(matches!(
        install_memory_git_hook(unclosed_repo.to_str().unwrap(), false),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(matches!(
        uninstall_memory_git_hook(unclosed_repo.to_str().unwrap()),
        Err(CageError::SafetyBlocked(_))
    ));
    fs::write(
        unclosed_repo.join(".git/hooks/pre-commit"),
        "#!/bin/sh\n# CAGE-PRE-COMMIT-HOOK-START\necho custom\n",
    )
    .unwrap();
    assert!(matches!(
        uninstall_pre_commit_git_hook_with_dry_run(unclosed_repo.to_str().unwrap(), false),
        Err(CageError::SafetyBlocked(_))
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase23_sync_closes_unclosed_fence_idempotently_and_preserves_fenced_marker_examples() {
    let unclosed = "# Rules\n```bash\necho hi\n";
    let first = render_synced_target_content(None, "AGENTS.md", unclosed, false);
    let second = render_synced_target_content(Some(&first), "AGENTS.md", unclosed, false);
    assert_eq!(
        first, second,
        "re-syncing canonical doc with unclosed fence must be strictly idempotent"
    );
    assert_eq!(second.matches("CAGE:SYNC:START").count(), 1);
    assert_eq!(second.matches("CAGE:SYNC:END").count(), 1);

    let fenced_example = "# Guide\n```html\n<!-- CAGE:SYNC:START source=\"AGENTS.md\" -->\n<!-- CAGE:SYNC:END -->\n```\n";
    let synced_ex = render_synced_target_content(None, "AGENTS.md", fenced_example, false);
    assert_eq!(
        synced_ex.matches("CAGE:SYNC:START").count(),
        2,
        "fenced example marker inside canonical doc must be preserved"
    );
    let synced_ex2 =
        render_synced_target_content(Some(&synced_ex), "AGENTS.md", fenced_example, false);
    assert_eq!(synced_ex, synced_ex2);
}

#[cfg(unix)]
#[test]
fn phase26_git_hook_rejects_fifo_target() {
    use std::ffi::CString;
    let base = std::env::temp_dir().join(format!(
        "cage_msync_p26_fifo_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    assert!(std::process::Command::new("git")
        .current_dir(&base)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    let hooks_dir = base.join(".git/hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_fifo = hooks_dir.join("post-commit");
    let c_fifo = CString::new(hook_fifo.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o700) };
    assert_eq!(rc, 0);

    let res = install_memory_git_hook(base.to_str().unwrap(), false);
    assert!(
        matches!(res, Err(crate::CageError::SafetyBlocked(_))),
        "FIFO post-commit hook must fail closed with SafetyBlocked, got: {res:?}"
    );
    let _ = fs::remove_dir_all(&base);
}
