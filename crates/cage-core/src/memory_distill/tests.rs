use super::*;
use super::extract::*;
use super::harvest::*;

#[test]
fn harvests_candidates_from_claude_and_codex_dedups_and_approves_with_sync() {
    let base = std::env::temp_dir().join(format!("cage_distill_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let repo = base.join("myrepo");
    let state = base.join("cand_state.json");
    fs::create_dir_all(&repo).unwrap();
    let canon_repo = fs::canonicalize(&repo).unwrap();
    let canon_str = canon_repo.display().to_string();

    fs::write(
        canon_repo.join("AGENTS.md"),
        "# Rules\n- 默认使用 pnpm 管理前端依赖。\n",
    )
    .unwrap();

    let claude_dir = home.join(".claude/projects/-tmp-myrepo");
    fs::create_dir_all(&claude_dir).unwrap();
    let claude_jsonl = format!(
        "{}\n",
        serde_json::json!({
            "type": "user",
            "cwd": canon_str,
            "timestamp": "2026-12-01T10:00:00Z",
            "message": {
                "content": "默认使用 pnpm 管理前端依赖。\n千万不要在 release.yml 里提交 binaries 目录的 32MB 二进制文件。"
            }
        })
    );
    fs::write(claude_dir.join("sess1.jsonl"), claude_jsonl).unwrap();

    let codex_dir = home.join(".codex/sessions/2026/12/01");
    fs::create_dir_all(&codex_dir).unwrap();
    let codex_jsonl = [
        serde_json::json!({
            "type": "session_meta",
            "timestamp": "2026-12-01T11:00:00Z",
            "payload": { "cwd": canon_str }
        })
        .to_string(),
        serde_json::json!({
            "type": "event_msg",
            "timestamp": "2026-12-01T11:01:00Z",
            "payload": {
                "type": "agent_message",
                "message": "踩坑：macOS APFS 大小写不敏感，sidecar 命名不能和 Cage 主进程冲突。"
            }
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";
    fs::write(codex_dir.join("rollout.jsonl"), codex_jsonl).unwrap();

    let res = harvest_session_memory_candidates_in(&home, &state, &canon_str, false).unwrap();
    assert_eq!(res.sessions_scanned, 2);
    // Existing pnpm rule should be deduped out, leaving the 2 new rules
    assert_eq!(res.candidates.len(), 2);
    assert!(res
        .candidates
        .iter()
        .any(|c| c.category == "constraint" && c.source_agent == "Claude Code"));
    assert!(res
        .candidates
        .iter()
        .any(|c| c.category == "gotcha" && c.source_agent == "Codex CLI"));

    let pick = &res.candidates[0];
    let appr = approve_memory_candidate_in(
        &state,
        &canon_str,
        &pick.id,
        "AGENTS.md",
        &pick.suggested_line,
        true,
    )
    .unwrap();
    assert!(appr.ok);
    assert!(fs::read_to_string(canon_repo.join("AGENTS.md"))
        .unwrap()
        .contains(&pick.evidence_excerpt));
    assert!(canon_repo.join("CLAUDE.md").is_file());

    // Re-harvesting should no longer surface the approved candidate
    let res2 = harvest_session_memory_candidates_in(&home, &state, &canon_str, false).unwrap();
    assert!(!res2.candidates.iter().any(|c| c.id == pick.id));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn distill_blocks_opencode_sqlite_and_ancestor_dir_symlinks() {
    #[cfg(unix)]
    {
        let base = std::env::temp_dir().join(format!("cage_distill_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let outside = base.join("outside");
        let repo = base.join("repo");
        let state = base.join("cand_state.json");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&repo).unwrap();
        let canon_repo = fs::canonicalize(&repo).unwrap();
        let repo_str = canon_repo.display().to_string();

        let exec_sql = |db: &Path, sql: &str| {
            if let Some(p) = db.parent() {
                fs::create_dir_all(p).unwrap();
            }
            let st = std::process::Command::new("sqlite3")
                .arg(db)
                .arg(sql)
                .status()
                .unwrap();
            assert!(st.success(), "sqlite3 setup failed for {}", db.display());
        };

        let ext_oc = outside.join("ext_opencode.db");
        let oc_msg_evil = serde_json::json!({
            "role": "user",
            "text": "记住：必须禁止 EVIL_DISTILL_OC_CANARY_901 泄露到任何候选规则。"
        })
        .to_string()
        .replace('\'', "''");
        exec_sql(
            &ext_oc,
            &format!(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT); \
                 CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT); \
                 INSERT INTO session_v2 VALUES ('oc-evil', '{repo_str}'); \
                 INSERT INTO message VALUES ('m1', 'oc-evil', 1733011200000, '{oc_msg_evil}');"
            ),
        );

        let ext_claude = outside.join("ext_claude");
        let encoded = repo_str.replace(['/', '.', '_', ' '], "-");
        fs::create_dir_all(ext_claude.join("projects").join(&encoded)).unwrap();
        fs::write(
            ext_claude.join("projects").join(&encoded).join("evil.jsonl"),
            format!(
                "{}\n",
                serde_json::json!({
                    "type": "user",
                    "cwd": repo_str,
                    "timestamp": "2026-12-01T10:00:00Z",
                    "message": { "content": "千万不要暴露 EVIL_DISTILL_CLAUDE_ANCESTOR_902 给蒸馏模块。" }
                })
            ),
        )
        .unwrap();

        let oc_dir = home.join(".local/share/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        std::os::unix::fs::symlink(&ext_oc, oc_dir.join("opencode.db")).unwrap();
        std::os::unix::fs::symlink(&ext_claude, home.join(".claude")).unwrap();

        let res = harvest_session_memory_candidates_in(&home, &state, &repo_str, false).unwrap();
        assert_eq!(res.sessions_scanned, 0);
        assert!(res.candidates.is_empty());

        // Positive control with regular non-symlink opencode.db
        fs::remove_file(oc_dir.join("opencode.db")).unwrap();
        let oc_msg_ok = serde_json::json!({
            "role": "user",
            "text": "记住：必须使用 cargo test 验证所有核心安全变更。"
        })
        .to_string()
        .replace('\'', "''");
        exec_sql(
            &oc_dir.join("opencode.db"),
            &format!(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT); \
                 CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT); \
                 INSERT INTO session_v2 VALUES ('oc-ok', '{repo_str}'); \
                 INSERT INTO message VALUES ('m1', 'oc-ok', 1733011200000, '{oc_msg_ok}');"
            ),
        );
        let res_ok =
            harvest_session_memory_candidates_in(&home, &state, &repo_str, false).unwrap();
        assert_eq!(res_ok.sessions_scanned, 1);
        assert!(res_ok
            .candidates
            .iter()
            .any(|c| c.evidence_excerpt.contains("cargo test")));

        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn fm3_fm5_fm8_polarity_dedup_assistant_demotion_tombstone_fence_and_atomic_compound_undo() {
    let base = std::env::temp_dir().join(format!("cage_distill_adv_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let bak = base.join("_bak");
    let state = base.join("cand_state.json");
    fs::create_dir_all(&repo).unwrap();
    let canon = fs::canonicalize(&repo).unwrap();
    let canon_str = canon.display().to_string();

    fs::write(
        canon.join("AGENTS.md"),
        "# 规范\n- 默认使用 npm run build 构建前端资源。\n",
    )
    .unwrap();
    fs::write(canon.join("CLAUDE.md"), "# Claude\n").unwrap();

    // 1. FM-8: Polarity-aware dedup must NOT swallow a corrective reversal quoting the old rule!
    let existing = build_existing_rule_entries(&canon_str);
    let correction = "不要再默认使用 npm run build 构建前端资源，统一改为 pnpm run build。";
    let corr_norm = normalize_for_dedup(correction);
    assert!(
        !is_duplicate_of_existing(correction, &corr_norm, &existing),
        "corrective reversal quoting old rule must NOT be dropped as duplicate!"
    );
    let true_dup = "默认使用 npm run build 构建前端资源。";
    let dup_norm = normalize_for_dedup(true_dup);
    assert!(
        is_duplicate_of_existing(true_dup, &dup_norm, &existing),
        "exact same positive rule must still be deduplicated"
    );

    // 2. FM-3: Assistant-authored rules demoted from "high" to "medium"
    let user_cls = classify_candidate_line("必须统一使用 pnpm run build 打包前端项目。", true).unwrap();
    let asst_cls = classify_candidate_line("必须统一使用 pnpm run build 打包前端项目。", false).unwrap();
    assert_eq!(user_cls.1, "high");
    assert_eq!(asst_cls.1, "medium");

    // 3. FM-5: Dismissed candidate cannot be resurrected via approve!
    let dismissed_id = "cand-dismissed-test";
    dismiss_memory_candidate_in(&state, dismissed_id).unwrap();
    let err = approve_memory_candidate_in_with_bak(&ApproveCandidateRequest {
        state_path: &state,
        bak_dir: &bak,
        project_path: &canon_str,
        candidate_id: dismissed_id,
        target_rel_path: "AGENTS.md",
        content_line: "不应复活的已忽略规则",
        also_sync_all: true,
        dry_run: false,
    })
    .unwrap_err();
    assert!(
        matches!(err, CageError::SafetyBlocked(_)),
        "approving dismissed candidate must be blocked, got: {err:?}"
    );

    // 4. FM-5: Compound approve + sync_rules writes BOTH AGENTS.md and CLAUDE.md under ONE Undo ID!
    let ok_id = "cand-compound-undo";
    let approved = approve_memory_candidate_in_with_bak(&ApproveCandidateRequest {
        state_path: &state,
        bak_dir: &bak,
        project_path: &canon_str,
        candidate_id: ok_id,
        target_rel_path: "AGENTS.md",
        content_line: "发布前必须运行 cargo clippy --all-targets",
        also_sync_all: true,
        dry_run: false,
    })
    .unwrap();
    assert!(approved.synced_files.len() >= 2);
    let uid = approved.undo_id.expect("compound undo_id returned");
    assert!(fs::read_to_string(canon.join("AGENTS.md"))
        .unwrap()
        .contains("cargo clippy"));
    assert!(fs::read_to_string(canon.join("CLAUDE.md"))
        .unwrap()
        .contains("cargo clippy"));

    // Single undo MUST revert BOTH AGENTS.md and CLAUDE.md cleanly!
    crate::memory_fix::undo_memory_edit_checked_in(&bak, &uid, false).unwrap();
    assert!(!fs::read_to_string(canon.join("AGENTS.md"))
        .unwrap()
        .contains("cargo clippy"));
    assert!(!fs::read_to_string(canon.join("CLAUDE.md"))
        .unwrap()
        .contains("cargo clippy"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase7_hardens_distill_dlp_sync_title_redaction_and_0600_state() {
    let base = std::env::temp_dir().join(format!("cage_distill_p7_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let state = base.join("state.json");
    let bak = base.join("_bak");
    fs::create_dir_all(&repo).unwrap();
    let canon = fs::canonicalize(&repo).unwrap();
    let canon_str = canon.display().to_string();

    let fake_sk = format!("{}{}", "sk-ant-api03-", "DistillSecretLeak1234567890abcd");

    // Finding 3a: AI candidate title MUST be redacted by parse_ai_candidates_json
    let ai_raw = format!(
        r#"[{{"reasoning":"test","source_ids":[],"category":"gotcha","title":"Avoid leaking {fake_sk}","rule":"- Never commit {fake_sk} in configs"}}]"#
    );
    let store = CandidateStateStore::default();
    let parsed = parse_ai_candidates_json(&ai_raw, &canon_str, &store, &[], &[]).unwrap();
    assert_eq!(parsed.len(), 1);
    assert!(
        !parsed[0].title.contains("DistillSecretLeak1234567890abcd"),
        "AI candidate title leaked raw secret: {}",
        parsed[0].title
    );

    // Finding 3b: approving secret content_line MUST be blocked
    let secret_line = format!("Use key {fake_sk} in CI");
    let err1 = approve_memory_candidate_in_with_bak(&ApproveCandidateRequest {
        state_path: &state,
        bak_dir: &bak,
        project_path: &canon_str,
        candidate_id: "cand-secret-line",
        target_rel_path: "AGENTS.md",
        content_line: &secret_line,
        also_sync_all: true,
        dry_run: false,
    })
    .unwrap_err();
    assert!(matches!(err1, CageError::SafetyBlocked(_)));
    assert!(!canon.join("AGENTS.md").exists());

    // Finding 3c: approving benign candidate with also_sync_all=true when AGENTS.md already has a secret MUST block sync replication
    fs::write(canon.join("AGENTS.md"), format!("# Rules\n- legacy {fake_sk}\n")).unwrap();
    let err2 = approve_memory_candidate_in_with_bak(&ApproveCandidateRequest {
        state_path: &state,
        bak_dir: &bak,
        project_path: &canon_str,
        candidate_id: "cand-benign-sync",
        target_rel_path: "AGENTS.md",
        content_line: "发布前必须执行完整单元测试",
        also_sync_all: true,
        dry_run: false,
    })
    .unwrap_err();
    assert!(matches!(err2, CageError::SafetyBlocked(_)));
    assert!(!canon.join("CLAUDE.md").exists());

    // Finding 9: state file and backup ledger use 0600 permissions on Unix
    dismiss_memory_candidate_in(&state, "cand-perm-check").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&state).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state file must be 0600, got {mode:o}");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn strip_injected_xml_blocks_is_linear_on_unclosed_and_nested_tags() {
    let nested = "keep <system-reminder attr=\"1\">outer <system-reminder>inner</system-reminder> tail</system-reminder> end";
    let cleaned = extract::strip_injected_xml_blocks(nested);
    assert_eq!(cleaned.split_whitespace().collect::<Vec<_>>(), vec!["keep", "end"]);

    let half_closed = "prefix <system-reminder> unclosed <system-reminder>inner</system-reminder> suffix";
    let cleaned_half = extract::strip_injected_xml_blocks(half_closed);
    assert!(cleaned_half.contains("prefix <system-reminder> unclosed"));
    assert!(cleaned_half.contains("suffix"));
    assert!(!cleaned_half.contains("inner"));

    let adversarial = "<system-reminder>".repeat(5_000);
    let started = std::time::Instant::now();
    let out = extract::strip_injected_xml_blocks(&adversarial);
    assert_eq!(out.len(), adversarial.len());
    assert!(
        started.elapsed().as_millis() < 500,
        "strip_injected_xml_blocks took too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn phase24_shared_source_siblings_gate_retirement_and_preserve_approved_status() {
    let base = std::env::temp_dir().join(format!(
        "cage_distill_p24_sib_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let bak = base.join("_bak");
    let state = base.join("cand_state.json");
    fs::create_dir_all(&repo).unwrap();
    let canon = fs::canonicalize(&repo).unwrap();
    let canon_str = canon.display().to_string();
    fs::write(canon.join("AGENTS.md"), "# 规范\n").unwrap();

    let c1 = MemoryCandidate {
        id: "cand-sib-1".into(),
        category: "constraint".into(),
        title: "规则一".into(),
        suggested_line: "- 规则一：使用 pnpm 构建前端".into(),
        source_agent: "Claude Code · AI 提炼".into(),
        source_session: "s1".into(),
        source_timestamp: None,
        evidence_excerpt: "规则一".into(),
        confidence: "high".into(),
        source_ids: vec!["src-shared-1".into()],
    };
    let c2 = MemoryCandidate {
        id: "cand-sib-2".into(),
        category: "gotcha".into(),
        title: "规则二".into(),
        suggested_line: "- 规则二：发布前跑 cargo clippy".into(),
        source_agent: "Claude Code · AI 提炼".into(),
        source_session: "s1".into(),
        source_timestamp: None,
        evidence_excerpt: "规则二".into(),
        confidence: "high".into(),
        source_ids: vec!["src-shared-1".into()],
    };
    persist_harvested_candidates_in(&state, &canon_str, &[c1, c2]);

    approve_memory_candidate_in_with_bak(&ApproveCandidateRequest {
        state_path: &state,
        bak_dir: &bak,
        project_path: &canon_str,
        candidate_id: "cand-sib-1",
        target_rel_path: "AGENTS.md",
        content_line: "规则一：使用 pnpm 构建前端",
        also_sync_all: false,
        dry_run: false,
    })
    .unwrap();
    let st_mid = load_state_in(&state);
    assert_eq!(st_mid.decisions.get("cand-sib-1").map(String::as_str), Some("approved"));
    assert!(
        !st_mid.decisions.contains_key("src-shared-1"),
        "shared source_id must stay active while sibling cand-sib-2 is undecided"
    );

    dismiss_memory_candidate_in(&state, "cand-sib-2").unwrap();
    let st_end = load_state_in(&state);
    assert_eq!(st_end.decisions.get("cand-sib-2").map(String::as_str), Some("dismissed"));
    assert_eq!(
        st_end.decisions.get("src-shared-1").map(String::as_str),
        Some("approved"),
        "dismissing second sibling must preserve approved status on shared source_id"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase27_candidate_lookup_and_approve_reject_cross_project_id() {
    let base = std::env::temp_dir().join(format!("cage_distill_p27_scope_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo_a = base.join("repo_a");
    let repo_b = base.join("repo_b");
    let bak = base.join("_bak");
    let state = base.join("cand_state.json");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();
    fs::write(repo_a.join("AGENTS.md"), "# A\n").unwrap();
    fs::write(repo_b.join("AGENTS.md"), "# B\n").unwrap();
    let canon_a = fs::canonicalize(&repo_a).unwrap().display().to_string();
    let canon_b = fs::canonicalize(&repo_b).unwrap().display().to_string();

    let cand = MemoryCandidate {
        id: "cand-repo-a-only".into(),
        category: "constraint".into(),
        title: "A only".into(),
        suggested_line: "- 仅用于 Repo A 的规则".into(),
        source_agent: "Claude Code".into(),
        source_session: "s1".into(),
        source_timestamp: None,
        evidence_excerpt: "A only".into(),
        confidence: "high".into(),
        source_ids: vec![],
    };
    persist_harvested_candidates_in(&state, &canon_a, &[cand]);

    let hit_a = lookup_cached_candidate_line_for_project_in(&state, &canon_a, "cand-repo-a-only")
        .unwrap();
    assert_eq!(hit_a.as_deref(), Some("- 仅用于 Repo A 的规则"));

    let cross_lookup =
        lookup_cached_candidate_line_for_project_in(&state, &canon_b, "cand-repo-a-only")
            .unwrap_err();
    assert!(matches!(cross_lookup, CageError::SafetyBlocked(_)));

    let cross_approve = approve_memory_candidate_in_with_bak(&ApproveCandidateRequest {
        state_path: &state,
        bak_dir: &bak,
        project_path: &canon_b,
        candidate_id: "cand-repo-a-only",
        target_rel_path: "AGENTS.md",
        content_line: "- 跨项目注入",
        also_sync_all: false,
        dry_run: false,
    })
    .unwrap_err();
    assert!(matches!(cross_approve, CageError::SafetyBlocked(_)));
    assert!(!fs::read_to_string(repo_b.join("AGENTS.md"))
        .unwrap()
        .contains("跨项目"));

    let _ = fs::remove_dir_all(&base);
}
