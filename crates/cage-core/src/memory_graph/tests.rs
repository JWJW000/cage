use super::*;
use std::collections::HashSet;
    use std::io::Write;

    #[test]
    fn extracts_code_imports_clusters_and_god_nodes_deterministically() {
        let root = std::env::temp_dir().join(format!("cage_graphify_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src/core")).unwrap();
        fs::create_dir_all(root.join("src/ui")).unwrap();

        let files = [
            (
                "src/core/types.ts",
                "// WHY: Shared canonical schema for all modules\nexport interface UserProfile { id: string; }\nexport type Role = 'admin' | 'user';\n",
            ),
            (
                "src/core/store.ts",
                "import { UserProfile } from './types';\nexport function loadProfile(): UserProfile { return { id: '1' }; }\n",
            ),
            (
                "src/ui/Header.tsx",
                "import { UserProfile } from '../core/types';\nimport { loadProfile } from '../core/store';\nexport function Header() { return loadProfile(); }\n",
            ),
            (
                "src/ui/Sidebar.tsx",
                "import { UserProfile } from '../core/types';\nexport function Sidebar() { return null; }\n",
            ),
        ];

        let mut rel_paths = HashSet::new();
        for (rel, body) in files {
            let full = root.join(rel);
            let mut f = fs::File::create(&full).unwrap();
            f.write_all(body.as_bytes()).unwrap();
            rel_paths.insert(rel.to_string());
        }

        let insights = analyze_code_architecture(&root, &rel_paths, &[]).expect("architecture insights");
        assert_eq!(insights.files_parsed, 4);
        assert!(insights.symbols_extracted >= 4);
        assert!(insights.import_edges_count >= 4);
        assert_eq!(insights.god_nodes[0].path, "src/core/types.ts");
        assert_eq!(insights.god_nodes[0].in_degree, 3);
        assert!(insights.god_nodes[0].undocumented);
        assert_eq!(insights.inline_rationales.len(), 1);
        assert_eq!(insights.inline_rationales[0].tag, "WHY");
        assert!(!insights.communities.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_rust_grouped_workspace_imports_tsconfig_aliases_and_multihop_impact() {
        let root = std::env::temp_dir().join(format!(
            "cage_graphify_ws_impact_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/core-lib/src")).unwrap();
        fs::create_dir_all(root.join("crates/cli-app/src")).unwrap();
        fs::create_dir_all(root.join("web/src/core")).unwrap();
        fs::create_dir_all(root.join("web/src/pages")).unwrap();

        let files = [
            (
                "crates/core-lib/Cargo.toml",
                "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/core-lib/src/lib.rs",
                "pub mod schema;\npub mod engine;\n",
            ),
            (
                "crates/core-lib/src/schema.rs",
                "pub struct CanonicalConfig { pub enabled: bool }\n",
            ),
            (
                "crates/core-lib/src/engine.rs",
                "use crate::{schema};\npub fn run_engine(_c: schema::CanonicalConfig) {}\n",
            ),
            (
                "crates/cli-app/Cargo.toml",
                "[package]\nname = \"cli-app\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/cli-app/src/main.rs",
                "use core_lib::{engine};\npub fn main_entry() { engine::run_engine(core_lib::schema::CanonicalConfig { enabled: true }); }\n",
            ),
            (
                "web/tsconfig.json",
                "{\n  // path alias\n  \"compilerOptions\": {\n    \"baseUrl\": \".\",\n    \"paths\": { \"@core/*\": [\"src/core/*\"] },\n  }\n}\n",
            ),
            (
                "web/src/core/api.ts",
                "export function fetchStatus() { return true; }\n",
            ),
            (
                "web/src/pages/Home.tsx",
                "import { fetchStatus } from '@core/api';\nexport function Home() { return fetchStatus(); }\n",
            ),
            (
                "AGENTS.md",
                "# Rules\n- Always update `crates/core-lib/src/schema.rs` carefully.\n",
            ),
        ];

        for (rel, body) in files {
            let full = root.join(rel);
            let mut f = fs::File::create(&full).unwrap();
            f.write_all(body.as_bytes()).unwrap();
        }

        let report =
            trace_code_impact(&root.display().to_string(), "CanonicalConfig").expect("impact report");
        assert_eq!(report.matched_files, vec!["crates/core-lib/src/schema.rs"]);
        assert!(
            report
                .direct_dependents
                .iter()
                .any(|n| n.path == "crates/core-lib/src/engine.rs"),
            "engine.rs should directly depend on schema.rs via grouped use crate::{{schema}}"
        );
        assert!(
            report
                .direct_dependents
                .iter()
                .any(|n| n.path == "crates/cli-app/src/main.rs")
                || report
                    .transitive_dependents
                    .iter()
                    .any(|n| n.path == "crates/cli-app/src/main.rs"),
            "cli-app/src/main.rs should depend on schema.rs via workspace crate import"
        );
        assert!(
            !report.related_facts.is_empty(),
            "should link AGENTS.md fact mentioning schema.rs"
        );

        let web_report =
            trace_code_impact(&root.display().to_string(), "web/src/core/api.ts").expect("web impact");
        assert!(
            web_report
                .direct_dependents
                .iter()
                .any(|n| n.path == "web/src/pages/Home.tsx"),
            "Home.tsx should resolve @core/api via tsconfig.json paths"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn analyzes_uncommitted_git_diff_blast_radius_and_stale_doc_hints() {
        let root = std::env::temp_dir().join(format!("cage_git_diff_impact_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("AGENTS.md"),
            "# Rules\n- Keep `src/core.rs` stable.\n",
        )
        .unwrap();
        fs::write(root.join("src/core.rs"), "pub fn core_api() -> u32 { 1 }\n").unwrap();
        fs::write(
            root.join("src/svc.rs"),
            "use crate::core;\npub fn svc() -> u32 { core::core_api() }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/cli.rs"),
            "use crate::svc;\npub fn run() -> u32 { svc::svc() }\n",
        )
        .unwrap();

        let git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let _ = crate::memory::inspect_project_memory(&root.display().to_string()).unwrap();
        fs::write(root.join("src/core.rs"), "pub fn core_api() -> u32 { 2 }\n").unwrap();

        let diff_rep = analyze_git_diff_impact(&root.display().to_string(), None).unwrap();
        assert_eq!(diff_rep.changed_files.len(), 1);
        assert_eq!(diff_rep.changed_files[0].path, "src/core.rs");
        assert!(diff_rep.direct_dependents.iter().any(|n| n.path == "src/svc.rs"));
        assert!(diff_rep.transitive_dependents.iter().any(|n| n.path == "src/cli.rs"));
        assert!(!diff_rep.related_facts.is_empty());
        assert!(diff_rep.stale_doc_hints.iter().any(|h| h.doc_path == "AGENTS.md"));

        git(&["mv", "src/core.rs", "src/engine.rs"]);
        let staged_rep =
            analyze_git_diff_impact_with_options(&root.display().to_string(), None, true).unwrap();
        assert!(
            staged_rep
                .stale_doc_hints
                .iter()
                .any(|h| h.reason.contains("src/core.rs")),
            "expected broken-ref hint for renamed old_path src/core.rs, got: {:?}",
            staged_rep.stale_doc_hints
        );
        assert!(
            staged_rep.direct_dependents.iter().any(|n| n.path == "src/svc.rs"),
            "renamed old_path src/core.rs must preserve direct dependent src/svc.rs: {:?}",
            staged_rep.direct_dependents
        );
        assert!(
            staged_rep.transitive_dependents.iter().any(|n| n.path == "src/cli.rs"),
            "renamed old_path src/core.rs must preserve transitive dependent src/cli.rs: {:?}",
            staged_rep.transitive_dependents
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase7_hardens_graph_symlink_reads_dlp_and_deleted_god_node_impact() {
        let base = std::env::temp_dir().join(format!("cage_graph_p7_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("repo");
        let outside = base.join("outside");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let fake_sk = format!("{}{}", "sk-ant-api03-", "GraphRationaleLeak9876543210abc");
        fs::write(
            root.join("src/types.ts"),
            format!("// WHY: keep token {fake_sk} isolated in vault\nexport interface User {{ id: string }}\n"),
        )
        .unwrap();
        for i in 1..=5 {
            fs::write(
                root.join(format!("src/mod{i}.ts")),
                "import { User } from './types';\nexport const u: User = { id: '1' };\n",
            )
            .unwrap();
        }
        fs::write(
            root.join("CLAUDE.local.md"),
            format!("# Local Notes\n- Local debug key is {fake_sk}\n"),
        )
        .unwrap();

        #[cfg(unix)]
        {
            let ext_secret = outside.join("secret.py");
            fs::write(&ext_secret, "# WHY: external host secret LEAK_ME_OUTSIDE_REPO\ndef leak_fn(): pass\n").unwrap();
            std::os::unix::fs::symlink(&ext_secret, root.join("src/escape.py")).unwrap();
        }

        let git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@cage.local"]);
        git(&["config", "user.name", "Cage Test"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let detail = crate::memory::inspect_project_memory(&root.display().to_string()).unwrap();
        let md = render_graph_report_markdown(&detail);
        assert!(
            !md.contains("LEAK_ME_OUTSIDE_REPO"),
            "symlinked external source leaked into GRAPH_REPORT.md"
        );
        assert!(
            !md.contains("GraphRationaleLeak9876543210abc"),
            "raw secret leaked into GRAPH_REPORT.md:\n{md}"
        );

        git(&["rm", "-q", "src/types.ts"]);
        let del_rep = analyze_git_diff_impact_with_options(&root.display().to_string(), None, true).unwrap();
        assert_eq!(del_rep.direct_dependents.len(), 5, "deleted God Node lost dependents: {del_rep:?}");
        assert!(del_rep.god_nodes_touched >= 1, "deleted God Node must count as god_nodes_touched: {del_rep:?}");
        assert!(
            del_rep.overall_risk_level == "high" || del_rep.overall_risk_level == "medium",
            "deleted God Node must not report low risk: {del_rep:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase13_multiline_rust_use_and_go_boundary_matching() {
        let base = std::env::temp_dir().join(format!(
            "cage_graph_p13_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("internal/auth")).unwrap();
        fs::create_dir_all(root.join("internal/myauth")).unwrap();

        fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n").unwrap();
        fs::write(root.join("src/alpha.rs"), "pub fn a() {}\n").unwrap();
        fs::write(root.join("src/beta.rs"), "pub fn b() {}\n").unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod alpha;\npub mod beta;\nuse crate::{\n    alpha::a,\n    beta::b,\n};\n",
        )
        .unwrap();

        fs::write(root.join("go.mod"), "module example.com/demo\n\ngo 1.22\n").unwrap();
        fs::write(root.join("internal/auth/auth.go"), "package auth\nfunc Ok() {}\n").unwrap();
        fs::write(root.join("internal/myauth/myauth.go"), "package myauth\nfunc Nope() {}\n").unwrap();
        fs::write(
            root.join("main.go"),
            "package main\nimport \"example.com/demo/internal/auth\"\nfunc main() { auth.Ok() }\n",
        )
        .unwrap();

        let rels = crate::memory::collect_repo_rel_paths(&root);
        let _ = analyze_code_architecture(&root, &rels, &[]).expect("architecture");
        let root_str = root.to_str().unwrap();
        let alpha_impact = trace_code_impact(root_str, "src/alpha.rs").unwrap();
        assert!(
            alpha_impact
                .direct_dependents
                .iter()
                .any(|d| d.path == "src/lib.rs"),
            "multi-line Rust use crate::{{...}} alpha missing: {:?}",
            alpha_impact.direct_dependents
        );
        let beta_impact = trace_code_impact(root_str, "src/beta.rs").unwrap();
        assert!(
            beta_impact
                .direct_dependents
                .iter()
                .any(|d| d.path == "src/lib.rs"),
            "multi-line Rust use crate::{{...}} beta missing: {:?}",
            beta_impact.direct_dependents
        );

        let auth_impact = trace_code_impact(root_str, "internal/auth/auth.go").unwrap();
        assert!(
            auth_impact
                .direct_dependents
                .iter()
                .any(|d| d.path == "main.go"),
            "Go import failed to resolve internal/auth: {:?}",
            auth_impact.direct_dependents
        );
        let myauth_impact = trace_code_impact(root_str, "internal/myauth/myauth.go").unwrap();
        assert!(
            !myauth_impact
                .direct_dependents
                .iter()
                .any(|d| d.path == "main.go"),
            "Go import false-matched suffix internal/myauth: {:?}",
            myauth_impact.direct_dependents
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn render_diff_impact_markdown_escapes_html_markdown_and_redacts_secrets() {
        let fake_tok = ["ghp", "_", "1234567890abcdefghijklmnopqrstuvwxyzABCD"].concat();
        let report = GitDiffImpactReport {
            project_path: "/tmp/demo".into(),
            base_ref: "main` <script>alert(1)</script>".into(),
            changed_files: vec![ChangedFileImpact {
                path: "src/a`|b\n## injected.rs".into(),
                git_status: "M".into(),
                community_label: "src".into(),
                is_god_node: false,
                direct_dependents_count: 1,
            }],
            direct_dependents: vec![],
            transitive_dependents: vec![],
            affected_communities: vec![],
            total_blast_radius: 1,
            god_nodes_touched: 0,
            overall_risk_level: "low".into(),
            risk_summary: format!("leaked {fake_tok} <img src=x onerror=1>"),
            related_facts: vec![],
            stale_doc_hints: vec![DocGapHint {
                doc_path: "AGENTS.md".into(),
                reason: "line1\n<script>bad()</script>".into(),
            }],
        };
        let md = render_diff_impact_markdown(&report);
        assert!(!md.contains(&fake_tok), "secret must be redacted in diff impact markdown");
        assert!(!md.contains("` <script>"), "backtick in base_ref must not break out of inline code");
        assert!(!md.contains("<script>bad()"), "raw HTML script tag in prose must be escaped");
        assert!(!md.contains("<img "), "raw HTML img tag in prose must be escaped");
        assert!(!md.contains("\n## injected.rs"), "newlines in file path must not inject headings");
    }

    #[test]
    fn phase21_impact_blocks_git_filter_rce_core_worktree_and_fifo_hang() {
        let base = std::env::temp_dir().join(format!(
            "cage_graph_p21_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .current_dir(&repo)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@t.local"]);
        git(&["config", "user.name", "T"]);
        fs::write(repo.join("src/a.rs"), "pub fn a() {}\n").unwrap();
        fs::write(repo.join(".gitattributes"), "*.rs filter=pwn\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let marker = base.join("filter_ran");
        let clean_cmd = format!("touch {}; cat", marker.display());
        git(&["config", "filter.pwn.clean", &clean_cmd]);
        fs::write(repo.join("src/a.rs"), "pub fn a() { let _ = 1; }\n").unwrap();

        let (_, changed) = collect_git_changed_files(&repo, None, false).unwrap();
        assert!(
            changed.iter().any(|(_, p, _)| p == "src/a.rs"),
            "expected src/a.rs in changed files: {changed:?}"
        );
        assert!(
            !marker.exists(),
            "filter.pwn.clean must NOT execute during collect_git_changed_files"
        );

        #[cfg(unix)]
        {
            let fifo = repo.join("src/pipe.rs");
            let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo failed");
            let root_canon = fs::canonicalize(&repo).unwrap();
            assert!(
                read_confined_repo_text_capped(&root_canon, "src/pipe.rs", 4096).is_none(),
                "FIFO must return None without blocking"
            );
            let _ = fs::remove_file(&fifo);
        }

        git(&["config", "core.worktree", outside.to_str().unwrap()]);
        let hijack = collect_git_changed_files(&repo, None, false);
        assert!(
            matches!(hijack, Err(crate::CageError::SafetyBlocked(_))),
            "core.worktree hijack must fail closed, got: {hijack:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase24_nested_rust_use_groups_and_inverted_symbol_index() {
        let root = std::env::temp_dir().join(format!(
            "cage_graph_p24_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src/mcp_gateway")).unwrap();
        fs::create_dir_all(root.join("src/mcp_security")).unwrap();

        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo_p24\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/mcp_gateway/mod.rs"),
            "pub fn run_gateway_proxy_p24() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/mcp_security/mod.rs"),
            "pub fn verify_tool_pin_p24() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "mod mcp_gateway;\nmod mcp_security;\nmod consumer;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/consumer.rs"),
            "use crate::{mcp_gateway::{catalog, runtime}, mcp_security::pin};\npub fn entry_main() { run_gateway_proxy_p24(); verify_tool_pin_p24(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("AGENTS.md"),
            "# Rules\n- Always verify `verify_tool_pin_p24` before enabling upstream servers.\n",
        )
        .unwrap();

        let rel_paths: HashSet<String> = [
            "src/mcp_gateway/mod.rs",
            "src/mcp_security/mod.rs",
            "src/lib.rs",
            "src/consumer.rs",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let fact = crate::memory::MemoryFact {
            id: "fact-p24-sym".into(),
            category: "constraint".into(),
            title: "Pin check".into(),
            detail: "Always verify `verify_tool_pin_p24` before enabling upstream servers.".into(),
            source_id: "agents-md".into(),
            source_kind: "agents_md".into(),
            source_label: "AGENTS.md".into(),
            source_path: root.join("AGENTS.md").display().to_string(),
            line_number: Some(2),
            updated_at: None,
            status: "verified".into(),
            confidence: "EXTRACTED".into(),
            evidence: "AGENTS.md:2".into(),
            referenced_paths: Vec::new(),
            context_lines: Vec::new(),
            pinned: false,
            dismissed: false,
            origin: "deterministic".into(),
            fix_prompt: None,
            importance: 3,
            editable: true,
            suggested_fix: None,
            raw_line: None,
            file_sha256: None,
        };

        let report = analyze_code_architecture(&root, &rel_paths, &[fact])
            .expect("architecture insights");
        assert!(
            report.import_edges_count >= 5,
            "nested Rust use group in consumer.rs must extract both mcp_gateway and mcp_security edges (3 mod + 2 use >= 5), got {}: {:?}",
            report.import_edges_count,
            report.communities
        );
        let sec_node = report
            .god_nodes
            .iter()
            .find(|n| n.path == "src/mcp_security/mod.rs")
            .expect("mcp_security god node");
        assert_eq!(
            sec_node.in_degree, 2,
            "mcp_security must have in_degree=2 (lib.rs mod + consumer.rs nested use)"
        );
        assert!(
            !sec_node.undocumented,
            "inverted symbol index must mark mcp_security documented via verify_tool_pin_p24"
        );
        assert!(
            report.communities.iter().any(|c| c.doc_fact_count >= 1),
            "inverted symbol index must credit community doc_fact_count: {:?}",
            report.communities
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase26_impact_matches_trailing_slash_directory_path_refs() {
        let root = std::env::temp_dir().join(format!("cage_graph_p26_dirref_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src/memory")).unwrap();
        fs::write(root.join("src/memory/mod.rs"), "pub fn init_memory() {}\n").unwrap();
        fs::write(
            root.join("AGENTS.md"),
            "# Rules\n- Keep `src/memory/` isolated from UI crates\n",
        )
        .unwrap();

        let rep = trace_code_impact(root.to_str().unwrap(), "src/memory/mod.rs")
            .expect("trace_code_impact succeeds");
        assert!(
            rep.related_facts
                .iter()
                .any(|f| f.title.contains("src/memory/") || f.source_label == "AGENTS.md"),
            "trailing-slash directory citation `src/memory/` must match src/memory/mod.rs: {:?}",
            rep.related_facts
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase28_strip_jsonc_comments_preserves_comma_brace_inside_strings() {
        let raw = "{\n  // comment\n  \"cmd\": \"bash -c 'echo {a,} [1,]'\",\n  \"list\": [1, 2,],\n}\n";
        let cleaned = strip_jsonc_comments(raw);
        let parsed: serde_json::Value = serde_json::from_str(&cleaned).expect("valid JSON");
        assert_eq!(parsed["cmd"].as_str(), Some("bash -c 'echo {a,} [1,]'"));
        assert_eq!(parsed["list"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn phase28_parsable_source_requires_dot_extension_and_status_preserves_arrow_filenames() {
        for bad in ["go", "ts", "py", "rs", "src/go", ".rs"] {
            assert!(
                !extract::is_parsable_source_file(bad),
                "extensionless path or dotfile {bad:?} must not match CODE_EXTS"
            );
        }
        assert!(extract::is_parsable_source_file("src/main.rs"));

        let root = std::env::temp_dir().join(format!("cage_graph_p28_arrow_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("docs")).unwrap();
        assert!(std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success());
        fs::write(root.join("a -> b.md"), "# Arrow filename\n").unwrap();
        let (_, changed) = impact::collect_git_changed_files(&root, None, false).unwrap();
        assert!(
            changed
                .iter()
                .any(|(_, path, old_path)| path == "a -> b.md" && old_path.is_none()),
            "untracked filename containing ' -> ' must not be split as rename: {:?}",
            changed
        );
        let _ = fs::remove_dir_all(&root);
    }
