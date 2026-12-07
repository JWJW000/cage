use super::input::*;
use super::state::*;
use super::views::*;
use cage_core::approval::PendingApprovalRequest;
use cage_core::attention::{AttentionEvent, AttentionKind};
use cage_core::checkpoint::CheckpointItem;
use cage_core::cost::CacheWasteReport;
use cage_core::doctor::DoctorReport;
use cage_core::sessions::{LiveAgentSession, LiveSessionsReport};
use cage_core::trace::ToolTraceReport;
use cage_core::worktrees::{WorktreeDiffReport, WorktreeItem, WorktreeRadarReport};
use cage_core::StatusSnapshot;
use crossterm::event::{KeyCode, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::Terminal;
use std::path::PathBuf;
use cage_core::agents::DetectedAgent;
use cage_core::audit::{AuditFinding, AuditReport, DockerSummary, Severity};
use cage_core::cleaner::CleanerReport;
use cage_core::config::CageConfig;
use cage_core::cost::{ActiveBlock5h, CostReport, TokenBucket};
use cage_core::git_gate::StagedSecretsReport;
use cage_core::guard::{GuardDecision, GuardEvent};
use cage_core::mcp::McpOverview;
use cage_core::memory::MemoryOverview;
use cage_core::system::SystemMetrics;
use cage_core::worktrees::{WorktreeDiffFile, WorktreeRepoGroup};
use chrono::Utc;
use ratatui::backend::TestBackend;

fn empty_collected_state() -> CollectedState {
    let now = Utc::now();
    let empty_cost = CostReport {
        days_window: Some(30),
        files_scanned: 0,
        total: TokenBucket::default(),
        by_source: Vec::new(),
        by_model: Vec::new(),
        by_project: Vec::new(),
        by_day: Vec::new(),
        top_sessions: Vec::new(),
        notes: Vec::new(),
    };
    let snapshot = StatusSnapshot {
        generated_at: now,
        system: SystemMetrics {
            cpu_percent: 12.0,
            memory_used_bytes: 1024 * 1024 * 1024,
            memory_total_bytes: 16 * 1024 * 1024 * 1024,
            memory_percent: 6.2,
            disk_used_bytes: 50 * 1024 * 1024 * 1024,
            disk_total_bytes: 200 * 1024 * 1024 * 1024,
            disk_free_bytes: 150 * 1024 * 1024 * 1024,
            uptime_secs: 3600,
        },
        ports: Vec::new(),
        dev_port_count: 0,
        total_dev_memory_bytes: 0,
        today_cost_usd: 0.0,
        active_block_5h: ActiveBlock5h {
            active: false,
            block_start: None,
            block_end: None,
            reset_in_minutes: 0,
            cost_usd: 0.0,
            usd_per_hour: 0.0,
            projected_usd: 0.0,
            tokens: 0,
            turns: 0,
            limit_usd: 20.0,
            status: "ok".into(),
            sparkline: Vec::new(),
        },
        cost_7d: empty_cost.clone(),
        cost_30d: empty_cost,
        audit: AuditReport {
            score: 100,
            grade: "A".into(),
            findings: Vec::new(),
            mcp_servers: Vec::new(),
            ai_processes: Vec::new(),
            docker: DockerSummary {
                available: false,
                running_containers: 0,
                stopped_containers: 0,
                containers: Vec::new(),
            },
        },
        mcp_overview: McpOverview {
            servers: Vec::new(),
            enabled_count: 0,
            total_raw_tokens: 0,
            effective_tokens: 0,
            tool_search_enabled: false,
            duplicate_browser_warning: false,
            skills: Vec::new(),
            measured_server_count: 0,
            monthly_overhead_usd: 0.0,
            idle_bloat_count: 0,
            pinned_count: 0,
        },
        cleaner: CleanerReport {
            total_reclaimable_bytes: 0,
            safe_reclaimable_bytes: 0,
            categories: Vec::new(),
            items: Vec::new(),
        },
        guard_installed: false,
        agent_hooks: Vec::new(),
        guard_rules: Vec::new(),
        guard_events: Vec::new(),
        detected_agents: Vec::<DetectedAgent>::new(),
        memory_overview: MemoryOverview {
            projects: Vec::new(),
            total_projects: 0,
            total_sources: 0,
            total_hallucinations: 0,
            total_conflicts: 0,
        },
        installed_apps: Vec::new(),
        config: CageConfig::default(),
        autostart_enabled: false,
    };
    CollectedState {
        snapshot,
        sessions: LiveSessionsReport {
            generated_at: now,
            working_count: 0,
            waiting_count: 0,
            stalled_count: 0,
            total_count: 0,
            sessions: Vec::new(),
        },
        attention_events: Vec::new(),
        pending_approvals: Vec::new(),
        worktrees: WorktreeRadarReport {
            generated_at: now,
            total_repos: 0,
            multi_worktree_repos: 0,
            total_worktrees: 0,
            collision_count: 0,
            critical_collisions: 0,
            missing_env_count: 0,
            prunable_count: 0,
            total_bloat_bytes: 0,
            repos: Vec::new(),
            collisions: Vec::new(),
        },
        orphans: Vec::new(),
        quotas: Vec::new(),
        cache_waste: CacheWasteReport {
            days_window: 30,
            total_cost_usd: 0.0,
            total_wasted_usd: 0.0,
            ttl_expiry_waste_usd: 0.0,
            cache_thrash_waste_usd: 0.0,
            uncompacted_tail_waste_usd: 0.0,
            ttl_expiry_events: 0,
            thrash_events: 0,
            uncompacted_turns: 0,
            overall_cache_hit_pct: 0,
            top_waste_sessions: Vec::new(),
        },
        tool_trace: ToolTraceReport {
            hours_window: 24,
            total_calls: 0,
            error_calls: 0,
            blocked_calls: 0,
            error_rate_pct: 0,
            avg_latency_ms: 0,
            total_response_tokens_est: 0,
            loop_alerts: Vec::new(),
            top_servers: Vec::new(),
            top_bloated_tools: Vec::new(),
            recent_events: Vec::new(),
        },
        doctor: DoctorReport {
            generated_at: now,
            score: 100,
            healthy_count: 8,
            warn_count: 0,
            fail_count: 0,
            fixed_count: 0,
            checks: Vec::new(),
        },
        checkpoints: Vec::new(),
    }
}

fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn tab_index_and_7_tab_cycling_wrap_around() {
    assert_eq!(Tab::from_index(0), Tab::Overview);
    assert_eq!(Tab::from_index(1), Tab::Sessions);
    assert_eq!(Tab::from_index(2), Tab::Worktrees);
    assert_eq!(Tab::from_index(3), Tab::Ports);
    assert_eq!(Tab::from_index(4), Tab::Cost);
    assert_eq!(Tab::from_index(5), Tab::Guard);
    assert_eq!(Tab::from_index(6), Tab::Checkpoints);
    assert_eq!(Tab::from_index(7), Tab::Overview);

    let mut app = AppState::from_parts(None, empty_collected_state());
    for expected in [
        Tab::Sessions,
        Tab::Worktrees,
        Tab::Ports,
        Tab::Cost,
        Tab::Guard,
        Tab::Checkpoints,
        Tab::Overview,
    ] {
        assert!(handle_key_event(&mut app, KeyCode::Tab).is_continue());
        assert_eq!(app.tab, expected);
    }
    assert!(handle_key_event(&mut app, KeyCode::BackTab).is_continue());
    assert_eq!(app.tab, Tab::Checkpoints);
}

#[test]
fn key_handling_jumps_tabs_toggles_diff_modal_and_esc_closes_modal_before_quit() {
    let mut app = AppState::from_parts(None, empty_collected_state());
    assert!(handle_key_event(&mut app, KeyCode::Char('2')).is_continue());
    assert_eq!(app.tab, Tab::Sessions);
    assert!(handle_key_event(&mut app, KeyCode::Char('3')).is_continue());
    assert_eq!(app.tab, Tab::Worktrees);
    assert!(handle_key_event(&mut app, KeyCode::Char('6')).is_continue());
    assert_eq!(app.tab, Tab::Guard);

    app.diff_modal = Some(DiffModalState {
        worktree_path: "/tmp/wt".into(),
        report: None,
        error: Some("none".into()),
        loading: false,
        scroll: 0,
    });
    assert!(handle_key_event(&mut app, KeyCode::Char('j')).is_continue());
    assert_eq!(app.diff_modal.as_ref().unwrap().scroll, 1);
    assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
    assert!(app.diff_modal.is_none());

    app.diff_modal = Some(DiffModalState {
        worktree_path: "/tmp/wt".into(),
        report: None,
        error: Some("none".into()),
        loading: false,
        scroll: 0,
    });
    assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('q'), KeyModifiers::ALT).is_break());
    assert!(app.diff_modal.is_none());

    assert!(handle_key_event(&mut app, KeyCode::Char('q')).is_break());
}

#[test]
fn test_backend_renders_all_6_tabs_and_redacts_secrets_in_sessions_diff_modal_and_guard() {
    let secret = ["sk-", "ant-", "api03-", "TUITESTREDACTSECRET123456"].concat();
    let mut state = empty_collected_state();
    let now = Utc::now();

    state.sessions.total_count = 1;
    state.sessions.waiting_count = 1;
    state.sessions.sessions.push(LiveAgentSession {
        id: "s1".into(),
        agent_id: "claude".into(),
        agent_name: "Claude Code".into(),
        project_name: "moves".into(),
        project_path: "/tmp/moves".into(),
        state: "waiting_approval".into(),
        model: Some("claude-sonnet-4-5".into()),
        last_tool: Some(format!("Bash: echo {secret}")),
        git_branch: Some("main".into()),
        attention_message: Some(format!("Approve {secret}")),
        last_activity_at: now.to_rfc3339(),
        active_duration_secs: 60,
        idle_secs: 5,
        turns: 3,
        context_tokens: 42_000,
        context_limit_tokens: 100_000,
        context_pct: 42,
        pid: None,
        start_time: None,
        memory_bytes: 0,
        session_cost_usd: 1.25,
        cache_hit_pct: 80,
        transcript_path: None,
    });
    state.attention_events.push(AttentionEvent {
        id: "att-1".into(),
        agent: "Claude".into(),
        event_type: AttentionKind::ApprovalWait,
        project: "moves".into(),
        message: format!("Need key {secret}"),
        cwd: None,
        timestamp: now,
        acknowledged: false,
    });
    state.worktrees.total_repos = 1;
    state.worktrees.total_worktrees = 1;
    state.worktrees.repos.push(WorktreeRepoGroup {
        repo_name: "moves".into(),
        common_dir: "/tmp/moves/.git".into(),
        main_worktree_path: "/tmp/moves".into(),
        worktrees: vec![WorktreeItem {
            path: "/tmp/moves".into(),
            name: "moves".into(),
            branch: "feat/test".into(),
            head_short: "abc1234".into(),
            is_main: true,
            is_detached: false,
            is_locked: false,
            is_prunable: false,
            is_merged: false,
            is_stale_clean: false,
            dirty_files: vec!["app.py".into()],
            dirty_count: 1,
            bloat_bytes: 0,
            last_commit_at: None,
            missing_env_files: Vec::new(),
            active_sessions: Vec::new(),
            active_ports: Vec::new(),
            safe_to_prune: false,
            prune_block_reason: Some("main worktree".into()),
        }],
        collisions: Vec::new(),
        total_bloat_bytes: 0,
    });
    state.snapshot.guard_events.push(GuardEvent {
        timestamp: now,
        tool_name: "Bash".into(),
        decision: GuardDecision::Block,
        rule_id: Some("DLP-01".into()),
        reason: format!("Blocked {secret}"),
        excerpt: format!("export K={secret}"),
    });
    state.snapshot.audit.findings.push(AuditFinding {
        id: "AUD-1".into(),
        severity: Severity::High,
        category: "secret".into(),
        title: format!("Key {secret}"),
        target: ".env".into(),
        detail: "secret".into(),
        remediation: "remove".into(),
    });

    let mut app = AppState::from_parts(None, state);
    let backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(backend).unwrap();

    for tab in [
        Tab::Overview,
        Tab::Sessions,
        Tab::Worktrees,
        Tab::Ports,
        Tab::Cost,
        Tab::Guard,
        Tab::Checkpoints,
    ] {
        app.tab = tab;
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
        let rendered = buffer_to_string(&terminal);
        for title in [
            "Overview",
            "Sessions",
            "Worktrees",
            "Ports",
            "Cost",
            "Guard",
            "Checkpoints",
        ] {
            assert!(rendered.contains(title), "missing tab header {title}");
        }
        assert!(
            !rendered.contains(&secret),
            "raw secret leaked on tab {tab:?}: {rendered}"
        );
    }

    app.tab = Tab::Worktrees;
    app.diff_modal = Some(DiffModalState {
        worktree_path: "/tmp/moves".into(),
        report: Some(WorktreeDiffReport {
            worktree_path: "/tmp/moves".into(),
            branch: format!("feat/{secret}"),
            base_ref: format!("origin/{secret}"),
            total_files: 1,
            total_additions: 1,
            total_deletions: 0,
            truncated_total: false,
            files: vec![WorktreeDiffFile {
                path: "app.py".into(),
                status: "M".into(),
                additions: 1,
                deletions: 0,
                is_binary: false,
                truncated: false,
                patch: format!("+API_KEY = \"{secret}\"\n"),
            }],
            secret_scan: StagedSecretsReport {
                repo_path: "/tmp/moves".into(),
                mode: "working-tree".into(),
                scanned_files: 1,
                skipped_ignored_files: 0,
                findings: Vec::new(),
            },
            diff_impact: None,
        }),
        error: None,
        loading: false,
        scroll: 0,
    });
    terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    let modal_out = buffer_to_string(&terminal);
    assert!(!modal_out.contains(&secret), "raw secret leaked in diff modal");
}

#[test]
fn empty_state_renders_all_6_tabs_without_panic() {
    let mut app = AppState::from_parts(None, empty_collected_state());
    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).unwrap();
    for tab in [
        Tab::Overview,
        Tab::Sessions,
        Tab::Worktrees,
        Tab::Ports,
        Tab::Cost,
        Tab::Guard,
    ] {
        app.tab = tab;
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    }
}

#[test]
fn tui_v2_ctrl_c_help_filter_and_diff_paging_work() {
    let mut app = AppState::from_parts(None, empty_collected_state());
    assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
    assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL).is_break());

    assert!(handle_key_event(&mut app, KeyCode::Char('?')).is_continue());
    assert!(app.help_modal);
    assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
    assert!(!app.help_modal);

    assert!(handle_key_event(&mut app, KeyCode::Char('/')).is_continue());
    assert!(app.filter_mode);
    assert!(handle_key_event(&mut app, KeyCode::Char('c')).is_continue());
    assert!(handle_key_event(&mut app, KeyCode::Char('l')).is_continue());
    assert!(handle_key_event(&mut app, KeyCode::Enter).is_continue());
    assert!(!app.filter_mode);
    assert_eq!(app.filter_query, "cl");
    assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
    assert!(app.filter_query.is_empty());

    app.diff_modal = Some(DiffModalState {
        worktree_path: "/tmp/wt".into(),
        report: None,
        error: None,
        loading: false,
        scroll: 0,
    });
    assert!(handle_key_event(&mut app, KeyCode::PageDown).is_continue());
    assert_eq!(app.diff_modal.as_ref().unwrap().scroll, 15);
    assert!(handle_key_event(&mut app, KeyCode::Char('g')).is_continue());
    assert_eq!(app.diff_modal.as_ref().unwrap().scroll, 0);
    assert!(handle_key_event(&mut app, KeyCode::Char('G')).is_continue());
    assert!(app.diff_modal.as_ref().unwrap().scroll > 100);
    app.diff_modal = None;

    assert!(handle_key_event(&mut app, KeyCode::Char('6')).is_continue());
    assert_eq!(app.tab, Tab::Guard);
    assert!(!app.guard_show_trace);
    assert!(handle_key_event(&mut app, KeyCode::Char('t')).is_continue());
    assert!(app.guard_show_trace);

    assert!(handle_key_event(&mut app, KeyCode::Char('7')).is_continue());
    assert_eq!(app.tab, Tab::Checkpoints);
    let now = Utc::now();
    app.checkpoints.push(CheckpointItem {
        id: "cp-1".into(),
        ref_name: "refs/cage/checkpoints/cp-1".into(),
        commit_sha: "abc".into(),
        tree_sha: "def".into(),
        label: "first".into(),
        agent: "manual".into(),
        branch: "main".into(),
        head_sha: "111".into(),
        changed_files: 1,
        created_at: now,
    });
    app.checkpoints.push(CheckpointItem {
        id: "cp-2".into(),
        ref_name: "refs/cage/checkpoints/cp-2".into(),
        commit_sha: "abc2".into(),
        tree_sha: "def2".into(),
        label: "second".into(),
        agent: "manual".into(),
        branch: "main".into(),
        head_sha: "111".into(),
        changed_files: 2,
        created_at: now,
    });
    app.clamp_selections();
    let backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    let tr = app.main_table_rect;
    let clicked = handle_mouse_event(
        &mut app,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: tr.x + 3,
            row: tr.y + 3,
            modifiers: KeyModifiers::NONE,
        },
    );
    assert!(clicked);
    assert_eq!(app.checkpoint_table.selected(), Some(1));
    assert!(handle_key_event(&mut app, KeyCode::Char('R')).is_continue());
    assert_eq!(app.confirm_restore.as_ref().map(|c| c.id.as_str()), Some("cp-2"));
    assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
    assert!(app.confirm_restore.is_none());
}

#[test]
fn tui_v35_narrow_80x24_tabs_global_approval_strip_and_prune_confirm() {
    let now = Utc::now();
    let mut state = empty_collected_state();
    state.pending_approvals.push(PendingApprovalRequest {
        request_id: "req-w7-1".into(),
        agent: "Claude".into(),
        project: "acme-api".into(),
        cwd: Some("/tmp/acme-api".into()),
        tool_name: "Bash".into(),
        summary: "npm publish --dry-run".into(),
        rule_verdict: Some("warn".into()),
        created_at: now,
        expires_at: now + chrono::Duration::seconds(30),
    });
    let mut app = AppState::from_parts(Some(PathBuf::from("/tmp/acme-api")), state);

    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).unwrap();
    for tab in [
        Tab::Overview,
        Tab::Sessions,
        Tab::Worktrees,
        Tab::Ports,
        Tab::Cost,
        Tab::Guard,
        Tab::Checkpoints,
    ] {
        app.tab = tab;
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
        let rendered = buffer_to_string(&terminal);
        assert!(
            rendered.contains("[7]Checkpoints"),
            "80x24 tab bar clipped [7]Checkpoints on {tab:?}:\n{rendered}"
        );
        assert!(
            rendered.contains("APPROVAL · 1") && rendered.contains("[A] Allow"),
            "global approval strip missing on {tab:?}:\n{rendered}"
        );
    }

    let ultra_backend = TestBackend::new(64, 24);
    let mut ultra_term = Terminal::new(ultra_backend).unwrap();
    ultra_term.draw(|f| draw_ui(f, &mut app)).unwrap();
    let ultra_out = buffer_to_string(&ultra_term);
    assert!(
        ultra_out.contains("[7]Ckpt"),
        "64x24 ultra-narrow tab bar clipped [7]Ckpt:\n{ultra_out}"
    );

    app.tab = Tab::Overview;
    terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    let ckpt_box = app
        .tab_hitboxes
        .iter()
        .find(|(t, _, _)| *t == Tab::Checkpoints)
        .copied()
        .expect("Checkpoints hitbox recorded");
    let tab_row = app.tab_bar_rect.y + 1;
    let switched = handle_mouse_event(
        &mut app,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: ckpt_box.1,
            row: tab_row,
            modifiers: KeyModifiers::NONE,
        },
    );
    assert!(switched);
    assert_eq!(app.tab, Tab::Checkpoints);

    assert!(handle_key_event(&mut app, KeyCode::Char('v')).is_continue());
    assert_eq!(
        app.approval_inspect_modal.as_ref().map(|r| r.request_id.as_str()),
        Some("req-w7-1")
    );
    terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    let inspect_out = buffer_to_string(&terminal);
    assert!(inspect_out.contains("PermissionRequest Inspector"));
    assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
    assert!(app.approval_inspect_modal.is_none());

    assert!(handle_key_event(&mut app, KeyCode::Char('p')).is_continue());
    assert_eq!(app.confirm_prune, Some(DEFAULT_PRUNE_KEEP));
    terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    let prune_out = buffer_to_string(&terminal);
    assert!(prune_out.contains("Confirm Checkpoint Prune"));
    assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
    assert!(app.confirm_prune.is_none());

    app.snapshot.dev_port_count = 1;
    app.snapshot.total_dev_memory_bytes = 123_456;
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(FastCollectedState {
        sessions: app.sessions.clone(),
        attention_events: Vec::new(),
        pending_approvals: Vec::new(),
        orphans: Vec::new(),
        tool_trace: app.tool_trace.clone(),
        checkpoints: Vec::new(),
        ports: Some(Vec::new()),
    })
    .unwrap();
    app.fast_refresh_rx = Some(rx);
    assert!(app.poll_refresh_rx());
    assert_eq!(app.snapshot.dev_port_count, 0);
    assert_eq!(app.snapshot.total_dev_memory_bytes, 0);
    assert!(app.snapshot.ports.is_empty());
}

#[test]
fn tui_phase8_approval_modal_targets_exact_id_handles_disconnects_and_cjk_width() {
    let now = Utc::now();
    let req_a = PendingApprovalRequest {
        request_id: "req-a".into(),
        agent: "Claude".into(),
        project: "proj-a".into(),
        cwd: Some("/tmp/a".into()),
        tool_name: "Bash".into(),
        summary: "ls -la".into(),
        rule_verdict: Some("warn".into()),
        created_at: now,
        expires_at: now + chrono::Duration::seconds(30),
    };
    let req_b = PendingApprovalRequest {
        request_id: "req-b".into(),
        agent: "Codex".into(),
        project: "proj-b".into(),
        cwd: Some("/tmp/b".into()),
        tool_name: "Bash".into(),
        summary: "terraform destroy".into(),
        rule_verdict: Some("block".into()),
        created_at: now,
        expires_at: now + chrono::Duration::seconds(30),
    };

    let mut state = empty_collected_state();
    state.pending_approvals = vec![req_a.clone()];
    let mut app = AppState::from_parts(None, state);

    assert!(handle_key_event(&mut app, KeyCode::Char('v')).is_continue());
    assert_eq!(
        app.approval_inspect_modal.as_ref().map(|r| r.request_id.as_str()),
        Some("req-a")
    );
    app.pending_approvals = vec![req_b.clone()];
    assert!(handle_key_event(&mut app, KeyCode::Char('A')).is_continue());
    assert_eq!(app.pending_approvals.len(), 1);
    assert_eq!(app.pending_approvals[0].request_id, "req-b");

    let (tx, rx) = std::sync::mpsc::channel::<CollectedState>();
    drop(tx);
    app.refresh_rx = Some(rx);
    app.refreshing = true;
    assert!(app.poll_refresh_rx());
    assert!(!app.refreshing);
    assert!(app.refresh_rx.is_none());

    let cjk_lines = vec![ratatui::text::Line::from("中文测试一行")];
    assert_eq!(super::modals::wrapped_line_count(&cjk_lines, 6), 2);

    let word_lines = vec![ratatui::text::Line::from("abcd efghij kl")];
    assert!(
        super::modals::wrapped_line_count(&word_lines, 8) >= 3,
        "word-wrapped line count must account for word boundaries"
    );

    app.filter_mode = true;
    let click = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: 1,
        row: 1,
        modifiers: KeyModifiers::NONE,
    };
    assert!(handle_mouse_event(&mut app, click));
    assert!(!app.filter_mode, "mouse click must exit filter_mode");

    let secret_tok = format!("{}{}", "sk-ant-api03-", "TuiToastLeakTest1234567890abcdef");
    app.toast = format!("failed with {secret_tok}");
    let backend = TestBackend::new(100, 24);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    let rendered = buffer_to_string(&terminal);
    assert!(
        !rendered.contains("TuiToastLeakTest1234567890abcdef"),
        "TUI toast footer must redact secret tokens"
    );

    assert!(
        handle_key_event_with_mods(&mut app, KeyCode::Char('q'), KeyModifiers::CONTROL).is_continue(),
        "Ctrl+Q must be ignored instead of quitting"
    );
    assert!(
        handle_key_event_with_mods(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL).is_break(),
        "Ctrl+C must still exit cleanly"
    );

    assert!(handle_key_event(&mut app, KeyCode::Char('/')).is_continue());
    assert!(app.filter_mode);
    assert!(handle_key_event(&mut app, KeyCode::Char('a')).is_continue());
    assert_eq!(app.filter_query, "a");
    assert!(
        handle_key_event_with_mods(&mut app, KeyCode::Char('q'), KeyModifiers::ALT).is_continue(),
        "Alt+<char> in filter_mode must exit filter_mode instead of appending or quitting"
    );
    assert!(!app.filter_mode);
    assert!(app.filter_query.is_empty());
}

#[test]
fn phase21_alt_key_cancels_destructive_and_approval_modals() {
    let mut app = AppState::from_parts(None, empty_collected_state());
    let now = Utc::now();

    app.help_modal = true;
    assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('y'), KeyModifiers::ALT).is_continue());
    assert!(!app.help_modal);

    app.confirm_kill = Some(KillTarget::Session {
        pid: 999_999,
        start_time: None,
        agent_name: "Claude".into(),
        project_name: "demo".into(),
        memory_bytes: 0,
    });
    assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('y'), KeyModifiers::ALT).is_continue());
    assert!(app.confirm_kill.is_none());
    assert_eq!(app.toast, "Termination cancelled.");

    app.confirm_restore = Some(CheckpointItem {
        id: "ckpt-1".into(),
        ref_name: "refs/cage/checkpoints/ckpt-1".into(),
        commit_sha: "1111111".into(),
        tree_sha: "0000000".into(),
        head_sha: "abcdef1".into(),
        branch: "main".into(),
        label: "pre-edit".into(),
        agent: "claude".into(),
        created_at: now,
        changed_files: 1,
    });
    assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('y'), KeyModifiers::ALT).is_continue());
    assert!(app.confirm_restore.is_none());
    assert_eq!(app.toast, "Restore cancelled.");

    app.confirm_prune = Some(5);
    assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('y'), KeyModifiers::ALT).is_continue());
    assert!(app.confirm_prune.is_none());
    assert_eq!(app.toast, "Prune cancelled.");

    app.pending_approvals.push(PendingApprovalRequest {
        request_id: "req-alt-1".into(),
        agent: "claude".into(),
        project: "demo".into(),
        cwd: Some("/tmp/demo".into()),
        tool_name: "Bash".into(),
        summary: "rm -rf /tmp/foo".into(),
        rule_verdict: Some("block".into()),
        created_at: now,
        expires_at: now + chrono::Duration::seconds(60),
    });
    app.approval_inspect_modal = Some(app.pending_approvals[0].clone());
    assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('A'), KeyModifiers::ALT).is_continue());
    assert!(app.approval_inspect_modal.is_none());
    assert_eq!(
        app.pending_approvals.len(),
        1,
        "Alt+A must close approval modal without approving the pending request"
    );
    assert!(app.recently_resolved_approvals.is_empty());
}

#[test]
fn phase22_tui_checkpoint_mutating_prevents_concurrent_restore_prune_and_create() {
    let mut app = AppState::from_parts(Some(std::env::temp_dir()), empty_collected_state());
    app.checkpoint_mutating = true;

    app.spawn_create_checkpoint();
    assert!(!app.checkpoint_creating);
    assert!(app.toast.contains("already in progress"));

    app.toast.clear();
    app.spawn_prune_checkpoints(5);
    assert!(app.toast.contains("already in progress"));

    app.toast.clear();
    let ckpt = CheckpointItem {
        id: "ckpt-dup".into(),
        ref_name: "refs/cage/checkpoints/ckpt-dup".into(),
        commit_sha: "1111111".into(),
        tree_sha: "0000000".into(),
        head_sha: "abcdef1".into(),
        branch: "main".into(),
        label: "dup".into(),
        agent: "tui".into(),
        created_at: chrono::Utc::now(),
        changed_files: 1,
    };
    app.spawn_restore_checkpoint(ckpt);
    assert!(app.toast.contains("already in progress"));

    app.ckpt_action_tx
        .send(CheckpointActionResult::Pruned {
            toast: "done".into(),
            checkpoints: None,
        })
        .unwrap();
    assert!(app.poll_ckpt_action_rx());
    assert!(!app.checkpoint_mutating);
}

#[test]
fn phase24_tui_fast_refresh_dedups_port_ram_invalidates_races_and_guards_kill() {
    let mut app = AppState::from_parts(Some(std::env::temp_dir()), empty_collected_state());

    let (ftx, frx) = std::sync::mpsc::channel();
    app.fast_refresh_rx = Some(frx);
    let make_port = |port: u16, pid: u32, mem: u64| cage_core::ports::PortEntry {
        port,
        address: "127.0.0.1".into(),
        pid,
        process_name: "node".into(),
        command: "node dev".into(),
        cwd: Some("/tmp/demo".into()),
        memory_bytes: mem,
        cpu_percent: 0.0,
        git_repo: None,
        is_dev: true,
        framework: "Vite".into(),
    };
    ftx.send(FastCollectedState {
        sessions: empty_collected_state().sessions,
        attention_events: Vec::new(),
        pending_approvals: Vec::new(),
        orphans: Vec::new(),
        tool_trace: empty_collected_state().tool_trace,
        checkpoints: Vec::new(),
        ports: Some(vec![
            make_port(5173, 9999, 100 * 1024 * 1024),
            make_port(5174, 9999, 100 * 1024 * 1024),
            make_port(3000, 8888, 50 * 1024 * 1024),
        ]),
    })
    .unwrap();
    assert!(app.poll_refresh_rx());
    assert_eq!(app.snapshot.dev_port_count, 3);
    assert_eq!(app.snapshot.total_dev_memory_bytes, 150 * 1024 * 1024);

    let (_ftx2, frx2) = std::sync::mpsc::channel();
    app.fast_refresh_rx = Some(frx2);
    app.refreshing = true;
    app.pending_refresh_dirty = false;
    app.ckpt_action_tx
        .send(CheckpointActionResult::Created {
            toast: "created".into(),
            checkpoints: Some(Vec::new()),
        })
        .unwrap();
    assert!(app.poll_ckpt_action_rx());
    assert!(app.fast_refresh_rx.is_none());
    assert!(app.pending_refresh_dirty);

    app.kill_in_flight = Some(4242);
    app.spawn_kill_target(KillTarget::Session {
        pid: 9999,
        start_time: Some(12345),
        agent_name: "Claude".into(),
        project_name: "demo".into(),
        memory_bytes: 0,
    });
    assert_eq!(app.kill_in_flight, Some(4242));
    assert!(app.toast.contains("already in progress"));
    app.kill_action_tx.send(Err("aborted".into())).unwrap();
    assert!(app.poll_kill_action_rx());
    assert!(app.kill_in_flight.is_none());
}

#[test]
fn phase27_tui_overview_applies_filter_and_hides_zero_block_limit() {
    let mut state = empty_collected_state();
    state.snapshot.active_block_5h.active = true;
    state.snapshot.active_block_5h.cost_usd = 3.5;
    state.snapshot.active_block_5h.limit_usd = 0.0;
    state.snapshot.audit.findings = vec![
        cage_core::audit::AuditFinding {
            id: "F1".into(),
            category: "mcp".into(),
            severity: cage_core::audit::Severity::High,
            title: "AlphaFinding".into(),
            target: "a".into(),
            detail: "d".into(),
            remediation: "r".into(),
        },
        cage_core::audit::AuditFinding {
            id: "F2".into(),
            category: "dotfile".into(),
            severity: cage_core::audit::Severity::Medium,
            title: "BetaFinding".into(),
            target: "b".into(),
            detail: "d".into(),
            remediation: "r".into(),
        },
    ];
    let mut app = AppState::from_parts(None, state);
    app.tab = Tab::Overview;
    app.filter_query = "AlphaFinding".into();

    let backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    let rendered = buffer_to_string(&terminal);
    assert!(rendered.contains("AlphaFinding"), "matching finding should render");
    assert!(
        !rendered.contains("BetaFinding"),
        "non-matching finding must be filtered out on Overview"
    );
    assert!(
        rendered.contains("5h Block: $3.50") && !rendered.contains("5h Block: $3.50 /"),
        "zero block limit must omit denominator: {rendered}"
    );
}

#[test]
fn phase28_tui_approval_modal_pins_footer_and_session_kill_captures_start_time() {
    let now = Utc::now();
    let mut state = empty_collected_state();
    state.pending_approvals.push(PendingApprovalRequest {
        request_id: "req-p28-long".into(),
        agent: "Claude".into(),
        project: "long-proj".into(),
        cwd: Some("/tmp/long-proj".into()),
        tool_name: "Bash".into(),
        summary: "echo very-long-command-argument ".repeat(24),
        rule_verdict: Some("warn".into()),
        created_at: now,
        expires_at: now + chrono::Duration::seconds(45),
    });
    state.sessions.sessions.push(cage_core::sessions::LiveAgentSession {
        id: "claude:p28-sess".into(),
        agent_id: "claude".into(),
        agent_name: "Claude Code".into(),
        pid: Some(424242),
        start_time: Some(1_700_000_999),
        state: "working".into(),
        project_name: "long-proj".into(),
        project_path: "/tmp/long-proj".into(),
        git_branch: None,
        model: None,
        context_tokens: 0,
        context_limit_tokens: 200_000,
        context_pct: 0,
        session_cost_usd: 0.0,
        cache_hit_pct: 0,
        turns: 1,
        idle_secs: 0,
        active_duration_secs: 0,
        memory_bytes: 0,
        last_activity_at: now.to_rfc3339(),
        last_tool: None,
        attention_message: None,
        transcript_path: None,
    });
    let mut app = AppState::from_parts(None, state);
    app.approval_inspect_modal = Some(app.pending_approvals[0].clone());

    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
    let rendered = buffer_to_string(&terminal);
    assert!(
        rendered.contains("[A/y] Allow") && rendered.contains("[D/n] Deny"),
        "long 512+ char approval summary on 80x24 must keep action footer pinned visible:\n{rendered}"
    );
    app.approval_inspect_modal = None;

    app.tab = Tab::Sessions;
    app.clamp_selections();
    assert!(handle_key_event(&mut app, KeyCode::Char('x')).is_continue());
    match app.confirm_kill {
        Some(KillTarget::Session {
            pid, start_time, ..
        }) => {
            assert_eq!(pid, 424242);
            assert_eq!(start_time, Some(1_700_000_999));
        }
        other => panic!("expected KillTarget::Session with start_time, got {other:?}"),
    }
}
