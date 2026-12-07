use super::*;
use super::apply::{
    apply_line_replacements_in, replace_memory_line_checked_in, replace_memory_line_in,
    resolve_memory_conflict_in, synthesize_conflict_replacement,
};
use super::llm_promote::{
    detect_text_lang, parse_fact_analysis_json, parse_rewrite_draft_json, promote_memory_to_doc_in,
};


#[test]
fn suggests_git_rename_fuzzy_path_and_pm_replacements() {
    let script_re =
        Regex::new(r"(?i)\b(npm|yarn|pnpm|bun)\s+(?:run\s+)?([a-zA-Z0-9:_-]{2,32})").unwrap();

    let mut rel_paths = HashSet::new();
    rel_paths.insert("src/app/router.tsx".to_string());
    rel_paths.insert("src/components/memory_panel.tsx".to_string());
    let mut renamed = HashMap::new();
    renamed.insert("src/old_router.tsx".to_string(), "src/app/router.tsx".to_string());
    let mut pms = HashSet::new();
    pms.insert("pnpm".to_string());
    let mut scripts = HashSet::new();
    scripts.insert("build".to_string());

    let fix_rename = compute_suggested_fix(
        "- 路由入口位于 `src/old_router.tsx`，禁止随意改动。",
        &[PathCheck {
            path: "src/old_router.tsx".into(),
            exists: false,
        }],
        &rel_paths,
        &renamed,
        &pms,
        &scripts,
        &script_re,
    )
    .unwrap();
    assert_eq!(fix_rename.kind, "path_rename");
    assert_eq!(fix_rename.confidence, "high");
    assert!(fix_rename.replacement_line.contains("src/app/router.tsx"));

    let fix_fuzzy = compute_suggested_fix(
        "- 记忆面板在 `src/views/memory_panel.tsx`。",
        &[PathCheck {
            path: "src/views/memory_panel.tsx".into(),
            exists: false,
        }],
        &rel_paths,
        &HashMap::new(),
        &pms,
        &scripts,
        &script_re,
    )
    .unwrap();
    assert_eq!(fix_fuzzy.kind, "path_fuzzy");
    assert_eq!(fix_fuzzy.new_token, "src/components/memory_panel.tsx");

    let fix_pm = compute_suggested_fix(
        "- 打包请运行 `npm run build`。",
        &[],
        &rel_paths,
        &HashMap::new(),
        &pms,
        &scripts,
        &script_re,
    )
    .unwrap();
    assert_eq!(fix_pm.kind, "command_pm");
    assert_eq!(fix_pm.confidence, "high");
    assert_eq!(fix_pm.replacement_line, "- 打包请运行 `pnpm run build`。");

    let mut generic_paths = rel_paths.clone();
    generic_paths.insert("flutter/android/app/src".to_string());
    let no_bad_fix = compute_suggested_fix(
        "- Web 逻辑位于 `flutter/web/js/src/`。",
        &[PathCheck {
            path: "flutter/web/js/src/".into(),
            exists: false,
        }],
        &generic_paths,
        &HashMap::new(),
        &pms,
        &scripts,
        &script_re,
    );
    assert!(no_bad_fix.is_none());
}

#[test]
fn replaces_line_with_cross_file_sync_and_undoes_atomically() {
    let root = std::env::temp_dir().join(format!("cage_mfix_sync_{}", std::process::id()));
    let bak = root.join("_bak");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let agents_md = root.join("AGENTS.md");
    let claude_md = root.join("CLAUDE.md");
    fs::write(&agents_md, "# 约定\n- 入口在 `src/old.rs`\n").unwrap();
    fs::write(&claude_md, "# Claude\n- 入口文件 `src/old.rs`\n").unwrap();

    let syncs = find_cross_file_occurrences(
        root.to_str().unwrap(),
        agents_md.to_str().unwrap(),
        "src/old.rs",
        "src/new.rs",
    );
    assert_eq!(syncs.len(), 1);
    assert_eq!(syncs[0].label, "CLAUDE.md");

    let res = replace_memory_line_in(
        &bak,
        root.to_str().unwrap(),
        agents_md.to_str().unwrap(),
        2,
        "- 入口在 `src/new.rs`",
        &[CrossFileSyncItem {
            path: syncs[0].path.clone(),
            line_number: syncs[0].line_number,
            new_line: syncs[0].new_line.clone(),
            expected_old_line: None,
            expected_file_sha256: None,
        }],
        false,
    )
    .unwrap();
    assert_eq!(res.changed_files.len(), 2);
    assert!(fs::read_to_string(&agents_md).unwrap().contains("src/new.rs"));
    assert!(fs::read_to_string(&claude_md).unwrap().contains("src/new.rs"));

    let undo_id = res.undo_id.unwrap();
    let undo_res = undo_memory_edit_in(&bak, &undo_id).unwrap();
    assert_eq!(undo_res.changed_files.len(), 2);
    assert!(fs::read_to_string(&agents_md).unwrap().contains("src/old.rs"));
    assert!(fs::read_to_string(&claude_md).unwrap().contains("src/old.rs"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn promotes_readonly_fact_to_agents_md_and_undoes_cleanly() {
    let root = std::env::temp_dir().join(format!("cage_mfix_prom_{}", std::process::id()));
    let bak = root.join("_bak");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let res = promote_memory_to_doc_in(
        &bak,
        root.to_str().unwrap(),
        "AGENTS.md",
        "默认使用 pnpm 管理前端依赖",
        None,
        false,
    )
    .unwrap();
    let target = root.join("AGENTS.md");
    assert!(target.exists());
    assert!(fs::read_to_string(&target)
        .unwrap()
        .contains("- 默认使用 pnpm 管理前端依赖"));

    undo_memory_edit_in(&bak, &res.undo_id.unwrap()).unwrap();
    assert!(!target.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn resolves_cross_doc_conflict_and_undoes() {
    let root = std::env::temp_dir().join(format!("cage_mfix_conf_{}", std::process::id()));
    let bak = root.join("_bak");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("docs")).unwrap();

    let agents_md = root.join("AGENTS.md");
    let old_notes = root.join("docs/old-notes.md");
    fs::write(&agents_md, "- 生产数据库统一使用 PostgreSQL 存储核心业务数据。\n").unwrap();
    fs::write(&old_notes, "- 数据库默认采用 SQLite 本地嵌入式文件存储。\n").unwrap();

    let detail = inspect_project_memory(root.to_str().unwrap()).unwrap();
    assert!(!detail.conflicts.is_empty());
    let conf = &detail.conflicts[0];
    let (winner_id, loser_id) = if conf.left_label == "AGENTS.md" {
        (&conf.left_fact_id, &conf.right_fact_id)
    } else {
        (&conf.right_fact_id, &conf.left_fact_id)
    };

    let preview = resolve_memory_conflict_in(
        &bak,
        root.to_str().unwrap(),
        winner_id,
        loser_id,
        None,
        true,
    )
    .unwrap();
    assert!(preview.dry_run);
    assert_eq!(preview.diffs.len(), 1);
    assert!(preview.diffs[0].new_line.contains("PostgreSQL"));
    assert!(fs::read_to_string(&old_notes).unwrap().contains("SQLite"));

    let applied = resolve_memory_conflict_in(
        &bak,
        root.to_str().unwrap(),
        winner_id,
        loser_id,
        None,
        false,
    )
    .unwrap();
    assert!(fs::read_to_string(&old_notes).unwrap().contains("PostgreSQL"));

    undo_memory_edit_in(&bak, &applied.undo_id.unwrap()).unwrap();
    assert!(fs::read_to_string(&old_notes).unwrap().contains("SQLite"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn batch_applies_multi_file_fixes_and_undoes_atomically() {
    let root = std::env::temp_dir().join(format!("cage_mfix_batch_{}", std::process::id()));
    let bak = root.join("_bak");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let f1 = root.join("AGENTS.md");
    let f2 = root.join("CLAUDE.md");
    fs::write(&f1, "# A\n- Run `npm run build`\n- Entry `src/old.rs`\n").unwrap();
    fs::write(&f2, "# C\n- Run `npm run test`\n").unwrap();

    let items = vec![
        BatchFixItem {
            source_path: f1.display().to_string(),
            line_number: 2,
            new_line: "- Run `pnpm run build`".into(),
            expected_old_line: None,
            expected_file_sha256: None,
        },
        BatchFixItem {
            source_path: f1.display().to_string(),
            line_number: 3,
            new_line: "- Entry `src/new.rs`".into(),
            expected_old_line: None,
            expected_file_sha256: None,
        },
        BatchFixItem {
            source_path: f2.display().to_string(),
            line_number: 2,
            new_line: "- Run `pnpm run test`".into(),
            expected_old_line: None,
            expected_file_sha256: None,
        },
    ];

    let res = apply_line_replacements_in(
        &bak,
        root.to_str().unwrap(),
        "batch",
        "批量修复 3 处记忆漂移",
        &items,
        false,
    )
    .unwrap();
    assert_eq!(res.changed_files.len(), 2);
    assert_eq!(res.diffs.len(), 3);
    assert!(fs::read_to_string(&f1).unwrap().contains("pnpm run build"));
    assert!(fs::read_to_string(&f1).unwrap().contains("src/new.rs"));
    assert!(fs::read_to_string(&f2).unwrap().contains("pnpm run test"));

    undo_memory_edit_in(&bak, &res.undo_id.unwrap()).unwrap();
    assert!(fs::read_to_string(&f1).unwrap().contains("npm run build"));
    assert!(fs::read_to_string(&f1).unwrap().contains("src/old.rs"));
    assert!(fs::read_to_string(&f2).unwrap().contains("npm run test"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn detects_lang_and_parses_ai_analysis_and_guided_rewrite_json() {
    assert_eq!(
        detect_text_lang("- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`."),
        "en"
    );
    assert_eq!(detect_text_lang("- 默认使用 pnpm 管理前端依赖。"), "zh");

    let raw_analysis = r#"```json
    {"zh_translation":"对应的 Web 端逻辑必须使用 TS/JS 编写并放置在 `flutter/web/js/src/` 目录下。","verdict":"outdated","analysis":"当前仓库中该路径已不存在，前端逻辑已迁移。","recommended_action":"rewrite","recommended_direction":"核实当前 Web 目录位置后更新路径，保留语言约束。"}
    ```"#;
    let analysis = parse_fact_analysis_json(
        "fact-en-1",
        "- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`.".into(),
        "en".into(),
        raw_analysis,
        "DeepSeek / deepseek-reasoner".into(),
        612,
    )
    .unwrap();
    assert_eq!(analysis.verdict, "outdated");
    assert_eq!(analysis.recommended_action, "rewrite");
    assert!(analysis.zh_translation.contains("flutter/web/js/src/"));

    let raw_draft = r#"{"replacement_line":"- The matching Web-side logic must be written in TypeScript under `web/src/`.","zh_preview":"对应的 Web 端逻辑必须使用 TypeScript 编写在 `web/src/` 目录下。","reason":"已按用户意见保留英文并将路径更新为 web/src/"}"#;
    let draft = parse_rewrite_draft_json(
        "fact-en-1",
        "- The matching Web-side logic must be written in TS/JS under `flutter/web/js/src/`.".into(),
        raw_draft,
        "DeepSeek / deepseek-chat".into(),
        390,
    )
    .unwrap();
    assert!(draft.suggested_line.contains("web/src/"));
    assert!(draft.zh_preview.unwrap().contains("TypeScript"));
}

#[test]
fn promote_memory_to_doc_inserts_under_existing_section_before_next_heading() {
    let root = std::env::temp_dir().join(format!(
        "cage_promote_section_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    let bak = root.join(".bak");
    fs::create_dir_all(&bak).unwrap();
    let doc = root.join("AGENTS.md");
    fs::write(
        &doc,
        "# 规范\n\n## 项目关键记忆\n\n- 旧规则一\n\n## 发布流程\n\n- 使用 git tag\n",
    )
    .unwrap();

    let res = promote_memory_to_doc_in(
        &bak,
        root.to_str().unwrap(),
        "AGENTS.md",
        "新规则二",
        None,
        false,
    )
    .unwrap();
    let content = fs::read_to_string(&doc).unwrap();
    let idx_new = content.find("- 新规则二").expect("new bullet present");
    let idx_next = content.find("## 发布流程").expect("next heading present");
    assert!(
        idx_new < idx_next,
        "new bullet should be inserted inside ## 项目关键记忆 before ## 发布流程, got:\n{content}"
    );
    assert_eq!(res.diffs[0].line_number, 6);

    let dup = promote_memory_to_doc_in(
        &bak,
        root.to_str().unwrap(),
        "AGENTS.md",
        "新规则二",
        None,
        false,
    )
    .unwrap();
    assert!(dup.changed_files.is_empty());
    assert_eq!(fs::read_to_string(&doc).unwrap().matches("新规则二").count(), 1);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fm2_negation_guard_prevents_inverting_rules_and_corrupting_lockfiles() {
    let script_re =
        Regex::new(r"(?i)\b(npm|yarn|pnpm|bun)\s+(?:run\s+)?([a-zA-Z0-9:_-]{2,32})").unwrap();
    let mut pms = HashSet::new();
    pms.insert("pnpm".to_string());
    let mut scripts = HashSet::new();
    scripts.insert("build".to_string());

    let fix = compute_suggested_fix(
        "- 禁止运行 `npm run build`，请统一使用 `pnpm run build`。",
        &[],
        &HashSet::new(),
        &HashMap::new(),
        &pms,
        &scripts,
        &script_re,
    );
    assert!(
        fix.is_none(),
        "negated command must not trigger inverted fix, got: {fix:?}"
    );

    let replaced = synthesize_conflict_replacement(
        "- 依赖锁文件是 `pnpm-lock.yaml`，构建请执行 `pnpm run build`。",
        "- 构建使用 `npm run build`。",
    );
    assert!(
        replaced.contains("pnpm-lock.yaml"),
        "lockfile name must stay intact, got: {replaced}"
    );
    assert!(
        replaced.contains("npm run build"),
        "command invocation should update to npm run build, got: {replaced}"
    );

    let root = std::env::temp_dir().join(format!("cage_mfix_bounds_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let src_doc = root.join("AGENTS.md");
    let sibling = root.join("CLAUDE.md");
    fs::write(&src_doc, "- 入口 `src/app`\n").unwrap();
    fs::write(
        &sibling,
        "# Notes\n\
         - 配置在 `src/app_config.rs` 中\n\
         - 禁止修改 `src/app` 旧入口\n\
         ```\n\
         src/app\n\
         ```\n\
         - 真实入口为 `src/app` 目录\n",
    )
    .unwrap();
    let cands = find_cross_file_occurrences(
        root.to_str().unwrap(),
        src_doc.to_str().unwrap(),
        "src/app",
        "src/runtime",
    );
    assert_eq!(cands.len(), 1, "expected only 1 safe match, got: {cands:?}");
    assert_eq!(cands[0].line_number, 7);
    assert_eq!(cands[0].new_line, "- 真实入口为 `src/runtime` 目录");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fm5_cas_guards_reject_stale_edits_and_protect_undo_from_silent_clobber() {
    let root = std::env::temp_dir().join(format!("cage_mfix_cas_{}", std::process::id()));
    let bak = root.join("_bak");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let doc = root.join("AGENTS.md");
    fs::write(&doc, "# 规范\n- 旧规则 A\n").unwrap();
    let old_sha = sha256_text(&fs::read_to_string(&doc).unwrap());

    fs::write(&doc, "# 规范\n- 外部刚插入的新行\n- 旧规则 A\n").unwrap();

    let err = replace_memory_line_checked_in(
        &bak,
        root.to_str().unwrap(),
        BatchFixItem {
            source_path: doc.to_str().unwrap().to_string(),
            line_number: 2,
            new_line: "- 新规则 B".to_string(),
            expected_old_line: Some("- 旧规则 A".to_string()),
            expected_file_sha256: Some(old_sha.clone()),
        },
        &[],
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err, CageError::Conflict { line_number: 2, .. }),
        "expected CageError::Conflict, got: {err:?}"
    );
    assert!(fs::read_to_string(&doc).unwrap().contains("外部刚插入的新行"));

    let fresh_sha = sha256_text(&fs::read_to_string(&doc).unwrap());
    let applied = replace_memory_line_checked_in(
        &bak,
        root.to_str().unwrap(),
        BatchFixItem {
            source_path: doc.to_str().unwrap().to_string(),
            line_number: 3,
            new_line: "- 新规则 B".to_string(),
            expected_old_line: Some("- 旧规则 A".to_string()),
            expected_file_sha256: Some(fresh_sha.clone()),
        },
        &[],
        false,
    )
    .unwrap();
    let undo_id = applied.undo_id.unwrap();

    fs::write(&doc, "# 规范\n- 外部刚插入的新行\n- 新规则 B\n- 人工追加的重要备注\n").unwrap();
    let undo_err = undo_memory_edit_checked_in(&bak, &undo_id, false).unwrap_err();
    assert!(
        matches!(undo_err, CageError::Conflict { .. }),
        "non-forced undo after external modification must return Conflict, got: {undo_err:?}"
    );

    let bak_count_before = fs::read_dir(&bak).unwrap().count();
    let forced = undo_memory_edit_checked_in(&bak, &undo_id, true).unwrap();
    assert!(forced.message.contains("撤销前已自动保留当前版本快照"));
    assert!(fs::read_to_string(&doc).unwrap().contains("旧规则 A"));
    let bak_count_after = fs::read_dir(&bak).unwrap().count();
    assert!(
        bak_count_after > bak_count_before,
        "forced undo must save a pre-undo safety snapshot"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fm7_rejects_writes_outside_project_confinement() {
    let base = std::env::temp_dir().join(format!("cage_mfix_confine_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let outside = base.join("outside");
    let bak = base.join("_bak");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let outside_md = outside.join("secret.md");
    fs::write(&outside_md, "# Outside\n- do not touch\n").unwrap();

    let err = replace_memory_line_checked_in(
        &bak,
        repo.to_str().unwrap(),
        BatchFixItem {
            source_path: outside_md.to_str().unwrap().to_string(),
            line_number: 2,
            new_line: "- hacked".to_string(),
            expected_old_line: None,
            expected_file_sha256: None,
        },
        &[],
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err, CageError::SafetyBlocked(_)),
        "expected SafetyBlocked for out-of-repo write, got: {err:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase5_memory_fix_blocks_root_home_confinement_and_build_txt_manifests() {
    assert!(!is_writable_memory_doc(Path::new("/repo/CMakeLists.txt")));
    assert!(!is_writable_memory_doc(Path::new("/repo/requirements.txt")));
    assert!(!is_writable_memory_doc(Path::new("/repo/.env.md")));
    assert!(is_writable_memory_doc(Path::new("/repo/AGENTS.md")));
    assert!(is_writable_memory_doc(Path::new("/repo/.cursorrules")));

    let base = std::env::temp_dir().join(format!(
        "cage_mfix_p5_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir_all(&base).unwrap();
    let target = base.join("note.md");
    fs::write(&target, "# Note\n").unwrap();

    assert!(matches!(
        ensure_writable_memory_path_confined("/", &target),
        Err(CageError::SafetyBlocked(_))
    ));
    if let Some(home) = dirs::home_dir() {
        assert!(matches!(
            ensure_writable_memory_path_confined(&home.display().to_string(), &target),
            Err(CageError::SafetyBlocked(_))
        ));
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase10_hardening_traversal_tautology_dedup_selfsync_fence_crlf_mode_and_script_span() {
    let base = std::env::temp_dir().join(format!(
        "cage_mfix_p10_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let outside = base.join("outside");
    let bak = base.join("bak");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("notes.md"), "# Outside\n- untouched\n").unwrap();

    let evil_traversal = repo.join("nonexistent/../..").join("outside/notes.md");
    assert!(matches!(
        ensure_writable_memory_path_confined(repo.to_str().unwrap(), &evil_traversal),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(matches!(
        ensure_repo_relative_memory_path_confined(&repo, ".GIT/notes.md"),
        Err(CageError::SafetyBlocked(_))
    ));

    let outside_doc = outside.join("notes.md");
    assert!(matches!(
        remove_memory_line_checked_in(&bak, None, outside_doc.to_str().unwrap(), 2, None, None, false),
        Err(CageError::SafetyBlocked(_))
    ));

    let doc = repo.join("AGENTS.md");
    fs::write(&doc, "# Rules\r\n- line one\r\n- line two\r\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&doc, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let canon_doc = fs::canonicalize(&doc).unwrap();
    let batch = vec![
        BatchFixItem {
            source_path: doc.display().to_string(),
            line_number: 2,
            new_line: "- line one updated".into(),
            expected_old_line: Some("- line one".into()),
            expected_file_sha256: None,
        },
        BatchFixItem {
            source_path: canon_doc.display().to_string(),
            line_number: 3,
            new_line: "- line two updated".into(),
            expected_old_line: Some("- line two".into()),
            expected_file_sha256: None,
        },
    ];
    let res = apply_line_replacements_in(&bak, repo.to_str().unwrap(), "p10", "batch", &batch, false).unwrap();
    assert!(res.ok);
    let after = fs::read_to_string(&doc).unwrap();
    assert!(after.contains("- line one updated\r\n- line two updated\r\n"), "got: {after:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&doc).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "atomic_write_text must preserve existing 0o600 mode");
    }

    let fake_sk = format!("{}{}", "sk-ant-api03-", "BlockedMemFixSecret1234567890abcd");
    let bad_batch = vec![BatchFixItem {
        source_path: doc.display().to_string(),
        line_number: 2,
        new_line: format!("- key={fake_sk}"),
        expected_old_line: None,
        expected_file_sha256: None,
    }];
    assert!(matches!(
        apply_line_replacements_in(&bak, repo.to_str().unwrap(), "dlp", "batch", &bad_batch, false),
        Err(CageError::SafetyBlocked(_))
    ));

    let fenced_doc = repo.join("AGENTS.md");
    fs::write(
        &fenced_doc,
        "<!-- CAGE:SYNC:START source=\"OTHER.md\" -->\n## 项目关键记忆\n- synced copy\n<!-- CAGE:SYNC:END -->\n\n## 项目关键记忆\n```bash\n# shell comment inside fence\necho ok\n```\n\n## Next\n",
    )
    .unwrap();
    let pres = promote_candidate_with_optional_sync_in(
        &bak,
        repo.to_str().unwrap(),
        "cand-p10",
        "./AGENTS.md",
        "核心规则写入真实段尾",
        true,
        false,
    )
    .unwrap();
    assert!(pres.ok);
    let promoted = fs::read_to_string(&fenced_doc).unwrap();
    assert_eq!(
        promoted.matches("CAGE:SYNC:START").count(),
        1,
        "./AGENTS.md must not append self-sync block: {promoted}"
    );
    let idx_fence_end = promoted.find("```\n\n- 核心规则写入真实段尾").or_else(|| promoted.find("```\n- 核心规则写入真实段尾"));
    assert!(
        idx_fence_end.is_some(),
        "promoted bullet must be placed AFTER the code fence, not inside it:\n{promoted}"
    );

    let script_re = Regex::new(r"(?i)\b(npm|yarn|pnpm|bun)\s+(?:run\s+)?([a-zA-Z0-9:_-]{2,32})").unwrap();
    let mut pms = HashSet::new();
    pms.insert("npm".to_string());
    let mut scripts = HashSet::new();
    scripts.insert("runs".to_string());
    let fix = compute_suggested_fix(
        "- Execute `npm run run` to start",
        &[],
        &HashSet::new(),
        &HashMap::new(),
        &pms,
        &scripts,
        &script_re,
    )
    .expect("fuzzy script fix");
    assert_eq!(fix.new_token, "npm run runs");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase13_project_confinement_blocks_global_claude_and_allows_project_claude_memory() {
    let base = std::env::temp_dir().join(format!(
        "cage_mfix_p13_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();

    if let Some(home) = dirs::home_dir() {
        let global_claude = home.join(".claude/CLAUDE.md");
        assert!(
            matches!(
                ensure_writable_memory_path_confined(repo.to_str().unwrap(), &global_claude),
                Err(CageError::SafetyBlocked(_))
            ),
            "project-scoped edit must not be allowed to write global ~/.claude/CLAUDE.md"
        );
        let global_agents = home.join(".agents/AGENTS.md");
        assert!(
            matches!(
                ensure_writable_memory_path_confined(repo.to_str().unwrap(), &global_agents),
                Err(CageError::SafetyBlocked(_))
            ),
            "project-scoped edit must not be allowed to write global ~/.agents/AGENTS.md"
        );
        let claude_root = home.join(".claude");
        if claude_root.is_dir() {
            assert!(
                matches!(
                    ensure_repo_relative_memory_path_confined(&claude_root, "CLAUDE.md"),
                    Err(CageError::SafetyBlocked(_))
                ),
                "~/.claude must be rejected as a project root"
            );
        }
    }

    assert!(matches!(
        ensure_repo_relative_memory_path_confined(Path::new("/tmp"), "AGENTS.md"),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(matches!(
        ensure_repo_relative_memory_path_confined(&std::env::temp_dir(), "AGENTS.md"),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(matches!(
        ensure_repo_relative_memory_path_confined(&repo, "docs\nAGENTS.md"),
        Err(CageError::SafetyBlocked(_))
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase21_suggested_path_fix_uses_token_boundaries() {
    let script_re =
        Regex::new(r"(?i)\b(npm|yarn|pnpm|bun)\s+(?:run\s+)?([a-zA-Z0-9:_-]{2,32})").unwrap();
    let mut rel_paths = HashSet::new();
    rel_paths.insert("src/new_app".to_string());
    rel_paths.insert("src/app/v2/index.ts".to_string());
    let mut renamed = HashMap::new();
    renamed.insert("src/app".to_string(), "src/new_app".to_string());

    let missing = vec![crate::memory::PathCheck {
        path: "src/app".to_string(),
        exists: false,
    }];
    let fix = compute_suggested_fix(
        "- Compare `src/app/v2/index.ts` against legacy `src/app`",
        &missing,
        &rel_paths,
        &renamed,
        &HashSet::new(),
        &HashSet::new(),
        &script_re,
    )
    .expect("bounded path rename fix");
    assert_eq!(
        fix.replacement_line,
        "- Compare `src/app/v2/index.ts` against legacy `src/new_app`",
        "must not corrupt longer path prefix `src/app/v2/index.ts`"
    );
}

#[test]
fn phase22_memory_fix_redacts_original_line_and_blocks_symlink_lock_and_backup_dirs() {
    let secret = ["sk-ant-", "api03-", "Phase22MemFixOrigLineSecret123456"].concat();
    let orig = format!("- Never hardcode {secret}");

    let analysis = llm_promote::parse_fact_analysis_json(
        "f1",
        orig.clone(),
        "en".into(),
        r#"{"zh_translation":"不要硬编码凭据","analysis":"含密钥","verdict":"incorrect","recommended_action":"rewrite","recommended_direction":"移除密钥"}"#,
        "test/model".into(),
        10,
    )
    .unwrap();
    assert!(
        !analysis.original_line.contains("Phase22MemFixOrigLineSecret123456"),
        "analysis.original_line must be redacted: {}",
        analysis.original_line
    );

    let draft = llm_promote::parse_rewrite_draft_json(
        "f1",
        orig,
        r#"{"reason":"脱敏","replacement_line":"- Use env vars for secrets","zh_preview":"使用环境变量"}"#,
        "test/model".into(),
        10,
    )
    .unwrap();
    assert!(
        !draft.original_line.contains("Phase22MemFixOrigLineSecret123456"),
        "draft.original_line must be redacted: {}",
        draft.original_line
    );

    #[cfg(unix)]
    {
        let base = std::env::temp_dir().join(format!("cage_mfix_p22_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_parent = base.join("sym_parent");
        std::os::unix::fs::symlink(&outside, &sym_parent).unwrap();

        let lock_err = with_state_file_lock(&sym_parent.join("history.json"), || Ok(()));
        assert!(
            matches!(lock_err, Err(CageError::SafetyBlocked(_))),
            "with_state_file_lock must reject symlinked parent dir, got: {lock_err:?}"
        );

        let bak_err = undo::create_file_backup_from_content(
            &sym_parent.join("sub"),
            &base.join("CLAUDE.md"),
            0,
            Some("body"),
        );
        assert!(
            matches!(bak_err, Err(CageError::SafetyBlocked(_))),
            "create_file_backup_from_content must reject symlinked bak_dir, got: {bak_err:?}"
        );
        assert!(!outside.join("sub").exists());

        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn phase24_force_undo_records_recoverable_pre_undo_snapshot_in_history() {
    let root = std::env::temp_dir().join(format!(
        "cage_mfix_p24_snap_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    let bak = root.join("_bak");
    fs::create_dir_all(&bak).unwrap();

    let doc = root.join("AGENTS.md");
    fs::write(&doc, "# Rules\n- Use npm test\n").unwrap();

    let edit = apply_line_replacements_in(
        &bak,
        root.to_str().unwrap(),
        "replace",
        "改为 pnpm test",
        &[BatchFixItem {
            source_path: doc.display().to_string(),
            line_number: 2,
            new_line: "- Use pnpm test".into(),
            expected_old_line: None,
            expected_file_sha256: None,
        }],
        false,
    )
    .unwrap();
    let uid = edit.undo_id.unwrap();

    fs::write(&doc, "# Rules\n- Use pnpm test\n- Manual user rule\n").unwrap();

    assert!(matches!(
        undo_memory_edit_checked_in(&bak, &uid, false),
        Err(CageError::Conflict { .. })
    ));
    undo_memory_edit_checked_in(&bak, &uid, true).unwrap();
    assert_eq!(fs::read_to_string(&doc).unwrap(), "# Rules\n- Use npm test\n");

    let history = undo::load_undo_history_in(&bak, root.to_str().unwrap());
    let snap_entry = history
        .iter()
        .find(|e| e.action_kind == "pre_undo_snapshot" && !e.undone)
        .expect("force-undo must record a recoverable pre_undo_snapshot in history.json");

    undo_memory_edit_checked_in(&bak, &snap_entry.id, false).unwrap();
    assert!(
        fs::read_to_string(&doc).unwrap().contains("Manual user rule"),
        "undoing pre_undo_snapshot must recover the user's manual edits"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase26_promote_respects_commonmark_nested_and_tilde_fences() {
    let doc = "# Guide\n````md\n```sh\necho hi\n```\n## Rules\nfake\n````\n~~~md\n## Rules\ntilde-fake\n~~~\n## Rules\n- real rule\n";
    let (updated, line_no) = llm_promote::insert_bullet_into_memory_section(
        doc,
        "## Rules",
        "- promoted rule",
    );
    assert_eq!(line_no, 15, "must insert under real ## Rules after fences, got:\n{updated}");
    assert!(updated.ends_with("- real rule\n- promoted rule\n"));
}

#[cfg(unix)]
#[test]
fn phase26_confined_read_and_atomic_write_reject_fifo() {
    use std::ffi::CString;
    let root = std::env::temp_dir().join(format!(
        "cage_mfix_p26_fifo_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let fifo = root.join("AGENTS.md");
    let c_fifo = CString::new(fifo.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0);

    assert!(matches!(
        read_confined_text_capped(&fifo, 4096),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(matches!(
        atomic_write_text(&fifo, "# overwrite"),
        Err(CageError::SafetyBlocked(_))
    ));
    assert!(fs::symlink_metadata(&fifo).is_ok());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn phase28_symlink_parent_blocked_and_undo_cas_distinguishes_deleted_vs_empty() {
    let base = std::env::temp_dir().join(format!("cage_mfix_p28_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let outside = base.join("outside");
    let bak = base.join("bak");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&bak).unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, repo.join("docs")).unwrap();
        let err = atomic_write_text(&repo.join("docs/AGENTS.md"), "# escape").unwrap_err();
        assert!(
            matches!(err, CageError::SafetyBlocked(_)),
            "atomic_write_text must reject symlinked parent dir: {err:?}"
        );
        assert!(!outside.join("AGENTS.md").exists());
    }

    let doc = repo.join("AGENTS.md");
    fs::write(&doc, "- only line\n").unwrap();
    let rm_res = undo::remove_memory_line_checked_in(
        &bak,
        Some(&repo.display().to_string()),
        &doc.display().to_string(),
        1,
        None,
        None,
        false,
    )
    .unwrap();
    let uid = rm_res.undo_id.expect("undo_id created");
    assert_eq!(fs::read_to_string(&doc).unwrap(), "");
    fs::remove_file(&doc).unwrap();

    let conflict_err = undo::undo_memory_edit_checked_in(&bak, &uid, false).unwrap_err();
    assert!(
        matches!(conflict_err, CageError::Conflict { .. }),
        "external deletion of emptied file must trigger CAS Conflict when force=false: {conflict_err:?}"
    );

    let _ = fs::remove_dir_all(&base);
}
