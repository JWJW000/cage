use super::analyze::analyze_context_diet_with_mcp;
use super::ignore::{git_ignored_set, is_rel_ignored_by_patterns, pattern_matches_rel_single};
use super::*;
use chrono::Utc;
use std::fs;

#[test]
fn analyzes_overlong_duplicates_and_writes_claudeignore() {
    let base = std::env::temp_dir().join(format!(
        "cage-diet-test-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(base.join("dist")).unwrap();

    let big_md = (0..240)
        .map(|i| format!("- Rule line {i}: always keep modules clean and tested"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(base.join("CLAUDE.md"), &big_md).unwrap();
    fs::write(base.join("AGENTS.md"), &big_md).unwrap();
    fs::write(base.join("dist/bundle.min.js"), vec![b'a'; 600 * 1024]).unwrap();

    let rep = analyze_context_diet_with_mcp(&base, None, false).unwrap();
    assert_eq!(rep.instruction_files.len(), 2);
    assert!(rep.instruction_files.iter().all(|f| f.over_budget));
    assert!(rep.instruction_files.iter().any(|f| f.duplicate_of.is_some()));
    assert!(rep
        .suggested_claudeignore_patterns
        .iter()
        .any(|p| p == "dist/"));
    assert!(rep.instruction_tokens > 2_000);

    let dry = apply_claudeignore_diet(
        &base.display().to_string(),
        &rep.suggested_claudeignore_patterns,
        true,
    )
    .unwrap();
    assert!(dry.added_patterns.contains(&"dist/".to_string()));
    assert!(!base.join(".claudeignore").exists());

    let applied = apply_claudeignore_diet(
        &base.display().to_string(),
        &rep.suggested_claudeignore_patterns,
        false,
    )
    .unwrap();
    assert!(applied.added_patterns.contains(&"dist/".to_string()));
    assert!(base.join(".claudeignore").is_file());

    let rep2 = analyze_context_diet_with_mcp(&base, None, false).unwrap();
    assert!(rep2.suggested_claudeignore_patterns.is_empty());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn wave7_diet_includes_opencode_antigravity_and_prioritizes_unignored_large_files_without_pipe_deadlock()
{
    let base = std::env::temp_dir().join(format!(
        "cage-diet-w7-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join(".agent/rules")).unwrap();
    fs::create_dir_all(base.join("ignored_dir")).unwrap();
    fs::create_dir_all(base.join("unignored_dir")).unwrap();
    assert!(std::process::Command::new("git")
        .current_dir(&base)
        .args(["init"])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(base.join(".gitignore"), "ignored_dir/\n").unwrap();
    fs::write(base.join("AGENTS.md"), "# Agent rules\n").unwrap();
    fs::write(base.join(".agent/rules/style.md"), "# Antigravity rule\n").unwrap();

    let big_ign = vec![b'x'; 2 * 1024 * 1024];
    for i in 0..15 {
        fs::write(base.join(format!("ignored_dir/blob_{i}.bin")), &big_ign).unwrap();
    }
    fs::write(base.join("unignored_dir/data.jsonl"), vec![b'a'; 600 * 1024]).unwrap();

    let many_paths: Vec<String> = (0..1_500)
        .map(|i| format!("ignored_dir/very_long_synthetic_path_segment_for_pipe_buffer_{i}.bin"))
        .collect();
    let ignored = git_ignored_set(&base, &many_paths);
    assert_eq!(ignored.len(), 1_500);

    let rep = analyze_context_diet_with_mcp(&base, None, false).unwrap();
    assert!(
        rep.by_agent.iter().any(|a| a.agent_id == "opencode"),
        "expected opencode in by_agent"
    );
    assert!(
        rep.by_agent.iter().any(|a| a.agent_id == "antigravity"),
        "expected antigravity in by_agent"
    );
    assert!(
        rep.large_unignored_files
            .iter()
            .any(|f| f.relative_path == "unignored_dir/data.jsonl" && !f.already_ignored),
        "unignored large file must survive truncate(12) ahead of gitignored blobs"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adversarial_hardening_preserves_non_utf8_claudeignore_and_escapes_hash_bang_patterns() {
    let base = std::env::temp_dir().join(format!(
        "cage-diet-adv-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let orig_bytes = b"secrets/\n# latin1 \xff\nvendor/\n";
    fs::write(base.join(".claudeignore"), orig_bytes).unwrap();
    let err = apply_claudeignore_diet(&base.display().to_string(), &["huge.dat".into()], false);
    assert!(
        err.is_err(),
        "non-UTF8 .claudeignore must not be silently truncated"
    );
    assert_eq!(fs::read(base.join(".claudeignore")).unwrap(), orig_bytes);

    fs::remove_file(base.join(".claudeignore")).unwrap();
    let r1 = apply_claudeignore_diet(
        &base.display().to_string(),
        &["#dump.bin".into(), "!important.bin".into(), "dist/".into()],
        false,
    )
    .unwrap();
    assert_eq!(
        r1.added_patterns,
        vec!["\\#dump.bin", "\\!important.bin", "dist/"]
    );
    let r2 = apply_claudeignore_diet(
        &base.display().to_string(),
        &["#dump.bin".into(), "!important.bin".into(), "dist".into()],
        false,
    )
    .unwrap();
    assert!(r2.added_patterns.is_empty(), "second apply must be idempotent");

    assert!(analyze_context_diet_for_agent(
        &base.display().to_string(),
        Some("unknown_agent_xyz")
    )
    .is_err());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase9_hardening_escaped_ignore_roundtrip_globs_symlink_owners_and_global_confinement() {
    let root = std::env::temp_dir().join(format!(
        "cage-diet-p9-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&root);
    let repo = root.join("repo");
    let fake_home = root.join("home");
    let outside = root.join("outside");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(repo.join("#dump.bin"), vec![b'a'; 600 * 1024]).unwrap();
    let rep1 = analyze_context_diet_with_mcp(&repo, None, false).unwrap();
    assert!(rep1
        .suggested_claudeignore_patterns
        .contains(&"\\#dump.bin".to_string()));
    let applied = apply_claudeignore_diet(
        &repo.display().to_string(),
        &rep1.suggested_claudeignore_patterns,
        false,
    )
    .unwrap();
    assert_eq!(applied.added_patterns, vec!["\\#dump.bin"]);
    let rep2 = analyze_context_diet_with_mcp(&repo, None, false).unwrap();
    assert!(
        rep2.large_unignored_files
            .iter()
            .all(|f| f.relative_path != "#dump.bin" || f.already_ignored),
        "escaped \\#dump.bin must match #dump.bin after apply: {:?}",
        rep2.large_unignored_files
    );

    let pats = vec![
        "**/dist/".into(),
        "**/*.log".into(),
        "data/*.bin".into(),
        "!data/keep.bin".into(),
    ];
    assert!(is_rel_ignored_by_patterns(&pats, "packages/web/dist/bundle.js"));
    assert!(is_rel_ignored_by_patterns(&pats, "a/b/debug.log"));
    assert!(is_rel_ignored_by_patterns(&pats, "data/blob.bin"));
    assert!(!is_rel_ignored_by_patterns(&pats, "data/keep.bin"));

    let wild = apply_claudeignore_diet(
        &repo.display().to_string(),
        &["*".into(), "**".into(), "**/*".into()],
        false,
    )
    .unwrap();
    assert!(
        wild.added_patterns.is_empty(),
        "catch-all wildcards must be rejected"
    );

    #[cfg(unix)]
    {
        fs::write(
            repo.join("AGENTS.md"),
            "# Shared engineering rules\n".repeat(40),
        )
        .unwrap();
        std::os::unix::fs::symlink(repo.join("AGENTS.md"), repo.join("CLAUDE.md")).unwrap();
        fs::write(outside.join("secret.md"), "# OUTSIDE_SECRET_DOC\n".repeat(30)).unwrap();
        std::os::unix::fs::symlink(
            outside.join("secret.md"),
            fake_home.join(".claude/CLAUDE.md"),
        )
        .unwrap();

        let rep3 = analyze_context_diet_with_mcp(&repo, Some(&fake_home), false).unwrap();
        assert_eq!(
            rep3.instruction_files.len(),
            1,
            "global escaping symlink must be excluded and repo symlink deduplicated"
        );
        let claude_tok = rep3
            .by_agent
            .iter()
            .find(|a| a.agent_id == "claude")
            .unwrap()
            .instruction_tokens;
        let codex_tok = rep3
            .by_agent
            .iter()
            .find(|a| a.agent_id == "codex")
            .unwrap()
            .instruction_tokens;
        assert!(
            claude_tok > 0,
            "claude must inherit tokens from CLAUDE.md -> AGENTS.md symlink"
        );
        assert!(codex_tok > 0, "codex must retain tokens from AGENTS.md");
        assert_eq!(claude_tok, codex_tok);
    }

    let _ = fs::remove_dir_all(&root);

    let evil_glob = format!("{}secret.txt", "**/".repeat(10_000));
    assert!(pattern_matches_rel_single(&evil_glob, "a/b/c/secret.txt"));
    assert!(!pattern_matches_rel_single(&evil_glob, "a/b/c/other.txt"));

    let anchored_pats = vec!["/build/".into(), "dist/".into()];
    assert!(is_rel_ignored_by_patterns(&anchored_pats, "build/app.js"));
    assert!(!is_rel_ignored_by_patterns(&anchored_pats, "packages/web/build/app.js"));
    assert!(is_rel_ignored_by_patterns(&anchored_pats, "packages/web/dist/bundle.js"));
    assert!(is_rel_ignored_by_patterns(&anchored_pats, "dist/bundle.js"));

    let p15_repo = std::env::temp_dir().join(format!(
        "cage-diet-p15-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&p15_repo);
    fs::create_dir_all(&p15_repo).unwrap();
    fs::write(p15_repo.join(".claudeignore"), "/dist/\n").unwrap();
    let dedup_res = apply_claudeignore_diet(&p15_repo.display().to_string(), &["dist/".into()], false).unwrap();
    assert!(
        dedup_res.added_patterns.is_empty(),
        "/dist/ in .claudeignore must deduplicate dist/"
    );
    let _ = fs::remove_dir_all(&p15_repo);
}

#[test]
fn phase18_diet_honors_gitignore_inside_monorepo_subdirectory() {
    let base = std::env::temp_dir().join(format!(
        "cage-diet-p18-mono-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&base);
    let sub = base.join("apps/web");
    fs::create_dir_all(&sub).unwrap();
    let st = std::process::Command::new("git")
        .current_dir(&base)
        .args(["init", "-q"])
        .status()
        .unwrap();
    assert!(st.success());
    fs::write(base.join(".gitignore"), "*.bin\n").unwrap();
    fs::write(sub.join("ignored.bin"), vec![b'x'; 600 * 1024]).unwrap();
    fs::write(sub.join("unignored.dat"), vec![b'y'; 600 * 1024]).unwrap();

    let rep = analyze_context_diet_with_mcp(&sub, None, false).unwrap();
    assert!(
        rep.large_unignored_files
            .iter()
            .any(|f| f.relative_path == "ignored.bin" && f.already_ignored),
        "monorepo subdir must mark root .gitignore file ignored.bin as already_ignored: {:?}",
        rep.large_unignored_files
    );
    assert!(
        !rep.suggested_claudeignore_patterns
            .contains(&"ignored.bin".to_string()),
        "gitignored file must not be suggested for .claudeignore: {:?}",
        rep.suggested_claudeignore_patterns
    );
    assert!(
        rep.large_unignored_files
            .iter()
            .any(|f| f.relative_path == "unignored.dat" && !f.already_ignored),
        "unignored.dat must still be reported"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase24_diet_cjk_token_estimate_blocks_home_claudeignore_and_includes_project_mcp() {
    let cjk = "安全护栏".repeat(1000);
    let est = estimate_text_tokens(&cjk);
    assert!(
        est >= 5_500,
        "4000 CJK chars should estimate ~6000 tokens (1.5x), got {est}"
    );

    if let Some(home) = dirs::home_dir() {
        let err = apply_claudeignore_diet(&home.display().to_string(), &["*.log".into()], false);
        assert!(
            matches!(err, Err(crate::CageError::SafetyBlocked(_))),
            "apply_claudeignore_diet must refuse writing to $HOME: {err:?}"
        );
    }
    let tmp_err = apply_claudeignore_diet("/tmp", &["*.log".into()], false);
    assert!(
        matches!(tmp_err, Err(crate::CageError::SafetyBlocked(_))),
        "apply_claudeignore_diet must refuse writing to /tmp: {tmp_err:?}"
    );

    let base = std::env::temp_dir().join(format!("cage_diet_p24_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let proj = base.join("proj");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join(".mcp.json"),
        r#"{"mcpServers":{"playwright":{"command":"npx","args":["@playwright/mcp@latest"]}}}"#,
    )
    .unwrap();
    let rep = analyze_context_diet_with_mcp(&proj, Some(&home), true).unwrap();
    assert!(
        rep.mcp_schema_tokens > 0
            && rep
                .heavy_mcp_servers
                .iter()
                .any(|m| m.name == "playwright" && m.source_id == "project-mcp"),
        "project .mcp.json servers must be included in context diet with custom home: {:?}",
        rep.heavy_mcp_servers
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase27_diet_ignore_root_anchoring_and_single_star_segment_boundaries() {
    let patterns = vec![
        "/*.log".to_string(),
        "dist/*.js".to_string(),
        "assets/**/*.png".to_string(),
        "*.tmp".to_string(),
    ];
    assert!(super::ignore::is_rel_ignored_by_patterns(&patterns, "root.log"));
    assert!(
        !super::ignore::is_rel_ignored_by_patterns(&patterns, "sub/a.log"),
        "root-anchored /*.log must not ignore nested sub/a.log"
    );
    assert!(super::ignore::is_rel_ignored_by_patterns(&patterns, "dist/bundle.js"));
    assert!(
        !super::ignore::is_rel_ignored_by_patterns(&patterns, "dist/nested/bundle.js"),
        "single-star dist/*.js must not cross directory separator"
    );
    assert!(super::ignore::is_rel_ignored_by_patterns(&patterns, "assets/logo.png"));
    assert!(super::ignore::is_rel_ignored_by_patterns(
        &patterns,
        "assets/deep/icons/logo.png"
    ));
    assert!(super::ignore::is_rel_ignored_by_patterns(&patterns, "nested/x.tmp"));
}
