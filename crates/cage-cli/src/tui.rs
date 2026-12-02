use crate::format::{format_bytes, format_countdown, format_tokens, format_usd};
use cage_core::attention::{acknowledge_attention_event, read_attention_events, AttentionEvent, AttentionKind};
use cage_core::audit::Severity;
use cage_core::cost::{analyze_cache_waste, CacheWasteReport};
use cage_core::guard::redact_secrets_in_text;
use cage_core::orphans::{scan_orphan_processes, OrphanProcess};
use cage_core::ports::PortEntry;
use cage_core::quota::{collect_subscription_quotas, SubscriptionQuota};
use cage_core::sessions::{scan_live_sessions, LiveAgentSession, LiveSessionsReport};
use cage_core::system::safe_kill_managed_pid;
use cage_core::worktrees::{
    inspect_worktree_diff, scan_worktrees, WorktreeDiffReport, WorktreeItem, WorktreeRadarReport,
};
use cage_core::{collect_status, collect_status_fresh, StatusSnapshot};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use std::io::{self, IsTerminal};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview = 0,
    Sessions = 1,
    Worktrees = 2,
    Ports = 3,
    Cost = 4,
    Guard = 5,
}

impl Tab {
    fn from_index(i: usize) -> Self {
        match i % 6 {
            0 => Tab::Overview,
            1 => Tab::Sessions,
            2 => Tab::Worktrees,
            3 => Tab::Ports,
            4 => Tab::Cost,
            _ => Tab::Guard,
        }
    }
}

#[derive(Debug, Clone)]
enum KillTarget {
    Port(PortEntry),
    Session {
        pid: u32,
        agent_name: String,
        project_name: String,
        memory_bytes: u64,
    },
}

#[derive(Debug, Clone)]
struct DiffModalState {
    worktree_path: String,
    report: Option<WorktreeDiffReport>,
    error: Option<String>,
    loading: bool,
    scroll: u16,
}

struct CollectedState {
    snapshot: StatusSnapshot,
    sessions: LiveSessionsReport,
    attention_events: Vec<AttentionEvent>,
    worktrees: WorktreeRadarReport,
    orphans: Vec<OrphanProcess>,
    quotas: Vec<SubscriptionQuota>,
    cache_waste: CacheWasteReport,
}

fn collect_all_state(cwd: Option<&Path>, fresh: bool) -> CollectedState {
    let cfg = cage_core::config::load_config();
    let (snapshot, sessions, attention_events, worktrees, orphans, cache_waste, quotas) =
        std::thread::scope(|s| {
            let h_snap = s.spawn(move || {
                if fresh {
                    collect_status_fresh(cwd)
                } else {
                    collect_status(cwd)
                }
            });
            let h_sess = s.spawn(|| scan_live_sessions(90));
            let h_attn = s.spawn(|| read_attention_events(50));
            let h_wt = s.spawn(move || {
                let extra: Vec<PathBuf> = cwd.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
                scan_worktrees(&extra, false)
            });
            let h_orphans = s.spawn(scan_orphan_processes);
            let h_waste = s.spawn(|| analyze_cache_waste(30));
            let cfg_ref = &cfg;
            let h_quotas = s.spawn(move || collect_subscription_quotas(cfg_ref));

            let snapshot = h_snap.join().unwrap_or_else(|_| collect_status(cwd));
            let sessions = h_sess.join().unwrap_or_else(|_| scan_live_sessions(90));
            let attention_events = h_attn.join().unwrap_or_default();
            let worktrees = h_wt.join().unwrap_or_else(|_| WorktreeRadarReport {
                generated_at: chrono::Utc::now(),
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
            });
            let orphans = h_orphans.join().unwrap_or_default();
            let cache_waste = h_waste.join().unwrap_or_else(|_| analyze_cache_waste(30));
            let quotas = h_quotas.join().unwrap_or_default();

            (
                snapshot,
                sessions,
                attention_events,
                worktrees,
                orphans,
                cache_waste,
                quotas,
            )
        });

    CollectedState {
        snapshot,
        sessions,
        attention_events,
        worktrees,
        orphans,
        quotas,
        cache_waste,
    }
}

type DiffRx = std::sync::mpsc::Receiver<(String, Result<WorktreeDiffReport, String>)>;

struct AppState {
    tab: Tab,
    snapshot: StatusSnapshot,
    sessions: LiveSessionsReport,
    attention_events: Vec<AttentionEvent>,
    worktrees: WorktreeRadarReport,
    orphans: Vec<OrphanProcess>,
    quotas: Vec<SubscriptionQuota>,
    cache_waste: CacheWasteReport,
    cwd: Option<PathBuf>,
    show_all_ports: bool,
    session_table: TableState,
    worktree_table: TableState,
    port_table: TableState,
    guard_table: TableState,
    confirm_kill: Option<KillTarget>,
    diff_modal: Option<DiffModalState>,
    diff_rx: Option<DiffRx>,
    banner: String,
}

impl AppState {
    fn new(cwd: Option<PathBuf>) -> Self {
        let state = collect_all_state(cwd.as_deref(), false);
        Self::from_parts(cwd, state)
    }

    fn from_parts(cwd: Option<PathBuf>, collected: CollectedState) -> Self {
        let mut app = Self {
            tab: Tab::Overview,
            snapshot: collected.snapshot,
            sessions: collected.sessions,
            attention_events: collected.attention_events,
            worktrees: collected.worktrees,
            orphans: collected.orphans,
            quotas: collected.quotas,
            cache_waste: collected.cache_waste,
            cwd,
            show_all_ports: false,
            session_table: TableState::default(),
            worktree_table: TableState::default(),
            port_table: TableState::default(),
            guard_table: TableState::default(),
            confirm_kill: None,
            diff_modal: None,
            diff_rx: None,
            banner: "Keys: [1-6/Tab] Switch  [j/k] Select  [r] Refresh  [a] Ports/Ack  [x] Kill  [d] Diff  [q/Esc] Quit".into(),
        };
        app.select_cwd_worktree();
        app.clamp_selections();
        app
    }

    fn select_cwd_worktree(&mut self) {
        let Some(ref cwd) = self.cwd else {
            return;
        };
        let cwd_canon = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.clone());
        let idx = self.worktree_items().iter().position(|(_, wt)| {
            let wt_path = Path::new(&wt.path);
            let wt_canon = std::fs::canonicalize(wt_path).unwrap_or_else(|_| wt_path.to_path_buf());
            cwd_canon == wt_canon || cwd_canon.starts_with(&wt_canon)
        });
        if let Some(i) = idx {
            self.worktree_table.select(Some(i));
        }
    }

    fn poll_diff_rx(&mut self) {
        let Some(ref rx) = self.diff_rx else {
            return;
        };
        if let Ok((path, res)) = rx.try_recv() {
            if let Some(ref mut modal) = self.diff_modal {
                if modal.worktree_path == path {
                    modal.loading = false;
                    match res {
                        Ok(rep) => {
                            modal.report = Some(rep);
                            modal.error = None;
                        }
                        Err(err) => {
                            modal.report = None;
                            modal.error = Some(err);
                        }
                    }
                }
            }
            self.diff_rx = None;
        }
    }

    fn visible_ports(&self) -> Vec<&PortEntry> {
        self.snapshot
            .ports
            .iter()
            .filter(|p| self.show_all_ports || p.is_dev)
            .collect()
    }

    fn worktree_items(&self) -> Vec<(&str, &WorktreeItem)> {
        let mut out = Vec::new();
        for repo in &self.worktrees.repos {
            for wt in &repo.worktrees {
                out.push((repo.repo_name.as_str(), wt));
            }
        }
        out
    }

    fn clamp_selections(&mut self) {
        let sess_len = self.sessions.sessions.len();
        let wt_len = self.worktree_items().len();
        let port_len = self.visible_ports().len();
        let guard_len = self.snapshot.guard_events.len();
        clamp_table_state(&mut self.session_table, sess_len);
        clamp_table_state(&mut self.worktree_table, wt_len);
        clamp_table_state(&mut self.port_table, port_len);
        clamp_table_state(&mut self.guard_table, guard_len);
    }

    fn refresh(&mut self) {
        let collected = collect_all_state(self.cwd.as_deref(), true);
        self.snapshot = collected.snapshot;
        self.sessions = collected.sessions;
        self.attention_events = collected.attention_events;
        self.worktrees = collected.worktrees;
        self.orphans = collected.orphans;
        self.quotas = collected.quotas;
        self.cache_waste = collected.cache_waste;
        self.clamp_selections();
        self.banner = format!(
            "Refreshed at {}",
            self.snapshot.generated_at.format("%H:%M:%S UTC")
        );
    }

    fn move_selection(&mut self, delta: isize) {
        match self.tab {
            Tab::Sessions => {
                let len = self.sessions.sessions.len();
                move_table_state(&mut self.session_table, len, delta);
            }
            Tab::Worktrees => {
                let len = self.worktree_items().len();
                move_table_state(&mut self.worktree_table, len, delta);
            }
            Tab::Ports => {
                let len = self.visible_ports().len();
                move_table_state(&mut self.port_table, len, delta);
            }
            Tab::Guard => {
                let len = self.snapshot.guard_events.len();
                move_table_state(&mut self.guard_table, len, delta);
            }
            Tab::Overview | Tab::Cost => {}
        }
    }
}

fn clamp_table_state(state: &mut TableState, len: usize) {
    if len == 0 {
        state.select(None);
    } else {
        let cur = state.selected().unwrap_or(0).min(len - 1);
        state.select(Some(cur));
    }
}

fn move_table_state(state: &mut TableState, len: usize, delta: isize) {
    if len == 0 {
        state.select(None);
        return;
    }
    let cur = state.selected().unwrap_or(0) as isize;
    let next = (cur + delta).rem_euclid(len as isize) as usize;
    state.select(Some(next));
}

pub fn run_tui(cwd: Option<PathBuf>) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cage tui requires an interactive TTY (stdin and stdout must be terminals)",
        ));
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = AppState::new(cwd);
    let run_result = event_loop(&mut terminal, &mut app);

    // Always restore terminal cleanly
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    run_result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut AppState,
) -> io::Result<()> {
    loop {
        app.poll_diff_rx();
        terminal.draw(|f| draw_ui(f, app))?;

        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if handle_key_event_with_mods(app, key.code, key.modifiers).is_break() {
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn handle_key_event(app: &mut AppState, code: KeyCode) -> ControlFlow<()> {
    handle_key_event_with_mods(app, code, KeyModifiers::NONE)
}

fn handle_key_event_with_mods(
    app: &mut AppState,
    code: KeyCode,
    modifiers: KeyModifiers,
) -> ControlFlow<()> {
    // Modal kill confirmation takes precedence
    if let Some(target) = app.confirm_kill.clone() {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                let pid = match target {
                    KillTarget::Port(ref p) => p.pid,
                    KillTarget::Session { pid, .. } => pid,
                };
                match safe_kill_managed_pid(pid) {
                    Ok(msg) => {
                        app.banner = msg;
                        app.confirm_kill = None;
                        app.refresh();
                    }
                    Err(err) => {
                        app.banner = format!("Kill aborted: {err}");
                        app.confirm_kill = None;
                    }
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                app.confirm_kill = None;
                app.banner = "Termination cancelled.".into();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Diff preview modal intercepts navigation and closes on Esc/q/d
    if let Some(ref mut modal) = app.diff_modal {
        if modifiers.contains(KeyModifiers::ALT) {
            app.diff_modal = None;
            app.diff_rx = None;
            // Fall through so coalesced Esc+<key> (e.g. \x1bq or \x1b6) also dispatches <key>.
        } else {
            match code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('d') => {
                    app.diff_modal = None;
                    app.diff_rx = None;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    modal.scroll = modal.scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    modal.scroll = modal.scroll.saturating_sub(1);
                }
                _ => {}
            }
            return ControlFlow::Continue(());
        }
    }

    match code {
        KeyCode::Char('q') | KeyCode::Esc => return ControlFlow::Break(()),
        KeyCode::Tab => app.tab = Tab::from_index(app.tab as usize + 1),
        KeyCode::BackTab => app.tab = Tab::from_index(app.tab as usize + 5),
        KeyCode::Char('1') => app.tab = Tab::Overview,
        KeyCode::Char('2') => app.tab = Tab::Sessions,
        KeyCode::Char('3') => app.tab = Tab::Worktrees,
        KeyCode::Char('4') => app.tab = Tab::Ports,
        KeyCode::Char('5') => app.tab = Tab::Cost,
        KeyCode::Char('6') => app.tab = Tab::Guard,
        KeyCode::Char('r') => app.refresh(),
        KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
        KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
        KeyCode::Char('a') => match app.tab {
            Tab::Ports => {
                app.show_all_ports = !app.show_all_ports;
                let len = app.visible_ports().len();
                app.port_table.select(if len > 0 { Some(0) } else { None });
                app.banner = if app.show_all_ports {
                    "Showing ALL listening ports.".into()
                } else {
                    "Showing DEV ports only.".into()
                };
            }
            Tab::Sessions => {
                if let Some(ev) = app.attention_events.iter().find(|e| !e.acknowledged).cloned() {
                    match acknowledge_attention_event(&ev.id) {
                        Ok(true) => {
                            app.attention_events = read_attention_events(50);
                            app.banner = format!("Acknowledged attention event {}", ev.id);
                        }
                        Ok(false) => {
                            app.banner = format!("Attention event {} not found.", ev.id);
                        }
                        Err(err) => {
                            app.banner = format!("Ack failed: {err}");
                        }
                    }
                } else {
                    app.banner = "No unacknowledged attention events.".into();
                }
            }
            _ => {}
        },
        KeyCode::Char('x') => match app.tab {
            Tab::Ports => {
                if let Some(idx) = app.port_table.selected() {
                    if let Some(entry) = app.visible_ports().get(idx) {
                        app.confirm_kill = Some(KillTarget::Port((*entry).clone()));
                    }
                }
            }
            Tab::Sessions => {
                if let Some(idx) = app.session_table.selected() {
                    if let Some(sess) = app.sessions.sessions.get(idx) {
                        if let Some(pid) = sess.pid {
                            app.confirm_kill = Some(KillTarget::Session {
                                pid,
                                agent_name: sess.agent_name.clone(),
                                project_name: sess.project_name.clone(),
                                memory_bytes: sess.memory_bytes,
                            });
                        } else {
                            app.banner = "Selected session has no active PID.".into();
                        }
                    }
                }
            }
            _ => {}
        },
        KeyCode::Char('d') if app.tab == Tab::Worktrees => {
            if let Some(idx) = app.worktree_table.selected() {
                let items = app.worktree_items();
                if let Some((_, wt)) = items.get(idx) {
                    let wt_path = wt.path.clone();
                    let (tx, rx) = std::sync::mpsc::channel();
                    let spawn_path = wt_path.clone();
                    std::thread::spawn(move || {
                        let res = inspect_worktree_diff(&spawn_path, None, true)
                            .map_err(|e| e.to_string());
                        let _ = tx.send((spawn_path, res));
                    });
                    app.diff_rx = Some(rx);
                    app.diff_modal = Some(DiffModalState {
                        worktree_path: wt_path,
                        report: None,
                        error: None,
                        loading: true,
                        scroll: 0,
                    });
                } else {
                    app.banner = "No worktree selected.".into();
                }
            } else {
                app.banner = "No worktrees discovered.".into();
            }
        }
        _ => {}
    }
    ControlFlow::Continue(())
}

fn draw_ui(f: &mut Frame, app: &mut AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(f.area());

    let titles = [
        " [1] Overview ",
        " [2] Sessions ",
        " [3] Worktrees ",
        " [4] Ports ",
        " [5] Cost ",
        " [6] Guard ",
    ];
    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" CAGE — Runtime Guardian & Dev Control Plane ")
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .select(app.tab as usize)
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[0]);

    match app.tab {
        Tab::Overview => draw_overview(f, chunks[1], app),
        Tab::Sessions => draw_sessions(f, chunks[1], app),
        Tab::Worktrees => draw_worktrees(f, chunks[1], app),
        Tab::Ports => draw_ports(f, chunks[1], app),
        Tab::Cost => draw_cost(f, chunks[1], app),
        Tab::Guard => draw_guard(f, chunks[1], app),
    }

    let footer = Paragraph::new(app.banner.as_str())
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().borders(Borders::ALL).title(" Status "));
    f.render_widget(footer, chunks[2]);

    if let Some(ref modal) = app.diff_modal {
        draw_diff_modal(f, modal);
    }

    if let Some(ref target) = app.confirm_kill {
        draw_kill_modal(f, target);
    }
}

fn draw_kill_modal(f: &mut Frame, target: &KillTarget) {
    let popup = centered_rect(58, 30, f.area());
    f.render_widget(Clear, popup);
    let (title, header_line, detail_line) = match target {
        KillTarget::Port(p) => (
            " Confirm Port Release ",
            format!("Send SIGTERM to PID {} on port :{}?", p.pid, p.port),
            format!(
                "Process: {} ({})  RAM: {}",
                p.process_name,
                p.framework,
                format_bytes(p.memory_bytes)
            ),
        ),
        KillTarget::Session {
            pid,
            agent_name,
            project_name,
            memory_bytes,
        } => (
            " Confirm Session Termination ",
            format!("Send SIGTERM to PID {} ({})?", pid, agent_name),
            format!(
                "Project: {}  RAM: {}",
                redact_secrets_in_text(project_name),
                format_bytes(*memory_bytes)
            ),
        ),
    };
    let text = vec![
        Line::from(Span::styled(
            header_line,
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(detail_line),
        Line::from(""),
        Line::from(Span::styled(
            "Press [y] to terminate, [n] or [Esc] to cancel.",
            Style::default().fg(Color::White),
        )),
    ];
    let modal = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Red)),
        );
    f.render_widget(modal, popup);
}

fn draw_diff_modal(f: &mut Frame, modal: &DiffModalState) {
    let popup = centered_rect(84, 80, f.area());
    f.render_widget(Clear, popup);

    let mut lines: Vec<Line> = Vec::new();
    let title = if let Some(ref rep) = modal.report {
        lines.push(Line::from(vec![
            Span::styled(
                format!("Branch: {} · Base: {} · ", rep.branch, rep.base_ref),
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "{} files · +{} -{} · Secrets: {}",
                rep.total_files,
                rep.total_additions,
                rep.total_deletions,
                rep.secret_scan.findings.len()
            )),
        ]));
        if !rep.secret_scan.findings.is_empty() {
            for sf in &rep.secret_scan.findings {
                lines.push(Line::from(Span::styled(
                    format!(
                        "[SECRET:{:?}] {}:{} [{}] {}",
                        sf.severity,
                        redact_secrets_in_text(&sf.file),
                        sf.line,
                        sf.rule_id,
                        sf.masked_preview
                    ),
                    Style::default().fg(Color::Red),
                )));
            }
        }
        lines.push(Line::from(""));
        if rep.files.is_empty() {
            lines.push(Line::from("Working tree has no uncommitted changes."));
        } else {
            for file in &rep.files {
                lines.push(Line::from(Span::styled(
                    format!(
                        "[{}] {} (+{} -{}){}{}",
                        file.status,
                        redact_secrets_in_text(&file.path),
                        file.additions,
                        file.deletions,
                        if file.is_binary { " [binary]" } else { "" },
                        if file.truncated { " [truncated]" } else { "" }
                    ),
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                )));
                for raw_line in file.patch.lines().take(80) {
                    let safe = redact_secrets_in_text(raw_line);
                    let style = if safe.starts_with('+') && !safe.starts_with("+++") {
                        Style::default().fg(Color::Green)
                    } else if safe.starts_with('-') && !safe.starts_with("---") {
                        Style::default().fg(Color::Red)
                    } else if safe.starts_with("@@") {
                        Style::default().fg(Color::Cyan)
                    } else {
                        Style::default().fg(Color::Gray)
                    };
                    lines.push(Line::from(Span::styled(safe, style)));
                }
                lines.push(Line::from(""));
            }
        }
        format!(
            " Diff Preview — {} [j/k Scroll · Esc/d Close] ",
            redact_secrets_in_text(&rep.branch)
        )
    } else if modal.loading {
        lines.push(Line::from(Span::styled(
            "Loading worktree diff...",
            Style::default().fg(Color::Yellow),
        )));
        format!(
            " Diff Preview — {} [Esc/d Close] ",
            redact_secrets_in_text(&modal.worktree_path)
        )
    } else {
        let err_msg = modal
            .error
            .as_deref()
            .unwrap_or("Unable to load worktree diff.");
        lines.push(Line::from(Span::styled(
            redact_secrets_in_text(err_msg),
            Style::default().fg(Color::Red),
        )));
        format!(
            " Diff Preview Error — {} [Esc/d Close] ",
            redact_secrets_in_text(&modal.worktree_path)
        )
    };

    let widget = Paragraph::new(lines)
        .scroll((modal.scroll, 0))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    f.render_widget(widget, popup);
}

fn draw_overview(f: &mut Frame, area: Rect, app: &AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(6)])
        .split(area);

    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(33),
            Constraint::Percentage(34),
            Constraint::Percentage(33),
        ])
        .split(rows[0]);

    let snap = &app.snapshot;
    let unacked_attn = app.attention_events.iter().filter(|e| !e.acknowledged).count();

    let runtime_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!(
                "CPU {:.0}% · RAM {:.0}%",
                snap.system.cpu_percent, snap.system.memory_percent
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "{} dev port(s) · {} total",
            snap.dev_port_count,
            snap.ports.len()
        )),
        Line::from(format!("Dev RAM: {}", format_bytes(snap.total_dev_memory_bytes))),
        Line::from(format!("Orphans: {} · Worktrees: {}", app.orphans.len(), app.worktrees.total_worktrees)),
    ])
    .block(Block::default().borders(Borders::ALL).title(" System & Runtime "));
    f.render_widget(runtime_card, cards[0]);

    let block_label = if snap.active_block_5h.active {
        format!(
            "5h Block: {} / {}",
            format_usd(snap.active_block_5h.cost_usd),
            format_usd(snap.active_block_5h.limit_usd)
        )
    } else {
        "5h Block: idle".to_string()
    };
    let cost_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!(
                "Today: {} · 30d: {}",
                format_usd(snap.today_cost_usd),
                format_usd(snap.cost_30d.total.cost_usd)
            ),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(block_label),
        Line::from(format!(
            "Cache Saved: {}",
            format_usd(snap.cost_30d.total.cache_savings_usd)
        )),
        Line::from(format!(
            "Tokens (30d): {}",
            format_tokens(snap.cost_30d.total.total_tokens())
        )),
    ])
    .block(Block::default().borders(Borders::ALL).title(" AI Spend (Offline) "));
    f.render_widget(cost_card, cards[1]);

    let grade_color = match snap.audit.grade.as_str() {
        "A" => Color::Green,
        "B" => Color::Cyan,
        "C" => Color::Yellow,
        _ => Color::Red,
    };
    let sec_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!(
                "Live: {} ({} wait) · Attn: {}",
                app.sessions.total_count, app.sessions.waiting_count, unacked_attn
            ),
            Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!("Audit: Grade {} ({}/100)", snap.audit.grade, snap.audit.score),
            Style::default().fg(grade_color),
        )),
        Line::from(format!(
            "Findings: {} · MCP: {}",
            snap.audit.findings.len(),
            snap.audit.mcp_servers.len()
        )),
        Line::from(format!(
            "Hook Guard: {}",
            if snap.guard_installed { "ARMED" } else { "OFF" }
        )),
    ])
    .block(Block::default().borders(Borders::ALL).title(" Sessions & Security "));
    f.render_widget(sec_card, cards[2]);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows[1]);

    let mut session_lines: Vec<Line> = Vec::new();
    if app.sessions.sessions.is_empty() {
        session_lines.push(Line::from("No active coding-agent sessions detected."));
    } else {
        for s in app.sessions.sessions.iter().take(6) {
            let tool = redact_secrets_in_text(s.last_tool.as_deref().unwrap_or("-"));
            session_lines.push(Line::from(format!(
                "[{}] {} · {} · ctx {}% · {}",
                s.state,
                s.agent_name,
                redact_secrets_in_text(&s.project_name),
                s.context_pct,
                tool
            )));
        }
    }
    if app.worktrees.collision_count > 0 {
        session_lines.push(Line::from(Span::styled(
            format!(
                "Worktree collisions: {} ({} critical)",
                app.worktrees.collision_count, app.worktrees.critical_collisions
            ),
            Style::default().fg(Color::Yellow),
        )));
    }
    let sessions_box = Paragraph::new(session_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Top Live Sessions & Worktrees "));
    f.render_widget(sessions_box, bottom[0]);

    let finding_lines: Vec<Line> = if snap.audit.findings.is_empty() {
        vec![Line::from(Span::styled(
            "✓ No security issues detected.",
            Style::default().fg(Color::Green),
        ))]
    } else {
        snap.audit
            .findings
            .iter()
            .take(8)
            .map(|item| {
                let col = match item.severity {
                    Severity::Critical | Severity::High => Color::Red,
                    Severity::Medium => Color::Yellow,
                    _ => Color::Cyan,
                };
                Line::from(vec![
                    Span::styled(format!("[{:?}] ", item.severity), Style::default().fg(col)),
                    Span::raw(redact_secrets_in_text(&item.title)),
                ])
            })
            .collect()
    };
    let findings_box = Paragraph::new(finding_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Top Security Findings "));
    f.render_widget(findings_box, bottom[1]);
}

fn draw_sessions(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let s_header = Row::new(["STATE", "AGENT", "PROJECT", "BRANCH", "CTX%", "COST", "PID", "LAST TOOL"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));

    let s_rows: Vec<Row> = app
        .sessions
        .sessions
        .iter()
        .map(|s: &LiveAgentSession| {
            let tool = redact_secrets_in_text(s.last_tool.as_deref().unwrap_or("-"));
            let branch = redact_secrets_in_text(s.git_branch.as_deref().unwrap_or("-"));
            let proj = redact_secrets_in_text(&s.project_name);
            let pid_str = s.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
            Row::new(vec![
                Cell::from(s.state.clone()),
                Cell::from(s.agent_name.clone()),
                Cell::from(proj),
                Cell::from(branch),
                Cell::from(format!("{}%", s.context_pct)),
                Cell::from(format_usd(s.session_cost_usd)),
                Cell::from(pid_str),
                Cell::from(tool),
            ])
        })
        .collect();

    let s_table = Table::new(
        s_rows,
        [
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Length(18),
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Min(14),
        ],
    )
    .header(s_header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(
                " Live Sessions ({} total · {} wait · {} work) — [j/k] Select  [x] Kill  [a] Ack Attn ",
                app.sessions.total_count,
                app.sessions.waiting_count,
                app.sessions.working_count
            )),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    f.render_stateful_widget(s_table, rows[0], &mut app.session_table);

    let a_header = Row::new(["STATUS", "TYPE", "AGENT", "PROJECT", "MESSAGE"])
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
    let a_rows: Vec<Row> = app
        .attention_events
        .iter()
        .take(20)
        .map(|ev| {
            let status = if ev.acknowledged { "ack" } else { "NEW" };
            let kind = match ev.event_type {
                AttentionKind::ApprovalWait => "ApprovalWait",
                AttentionKind::TaskCompleted => "TaskCompleted",
            };
            Row::new(vec![
                Cell::from(status),
                Cell::from(kind),
                Cell::from(ev.agent.clone()),
                Cell::from(redact_secrets_in_text(&ev.project)),
                Cell::from(redact_secrets_in_text(&ev.message)),
            ])
        })
        .collect();

    let a_table = Table::new(
        a_rows,
        [
            Constraint::Length(7),
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Length(18),
            Constraint::Min(24),
        ],
    )
    .header(a_header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Attention Events ({}) ", app.attention_events.len())),
    );
    f.render_widget(a_table, rows[1]);
}

fn draw_worktrees(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(6), Constraint::Min(8)])
        .split(area);

    let mut summary_lines = vec![Line::from(format!(
        "Repos: {} · Worktrees: {} · Collisions: {} ({} critical) · Missing .env: {} · Prunable: {}",
        app.worktrees.total_repos,
        app.worktrees.total_worktrees,
        app.worktrees.collision_count,
        app.worktrees.critical_collisions,
        app.worktrees.missing_env_count,
        app.worktrees.prunable_count
    ))];
    if app.worktrees.collisions.is_empty() {
        summary_lines.push(Line::from(Span::styled(
            "No cross-worktree file collisions detected.",
            Style::default().fg(Color::Green),
        )));
    } else {
        for c in app.worktrees.collisions.iter().take(3) {
            summary_lines.push(Line::from(Span::styled(
                format!(
                    "[{}] {} · {} — {}",
                    c.severity.to_ascii_uppercase(),
                    c.repo_name,
                    redact_secrets_in_text(&c.file_path),
                    redact_secrets_in_text(&c.detail)
                ),
                Style::default().fg(Color::Yellow),
            )));
        }
    }
    let radar_box = Paragraph::new(summary_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Worktree Radar & Collisions "));
    f.render_widget(radar_box, rows[0]);

    let wt_header = Row::new(["REPO", "BRANCH", "HEAD", "DIRTY", "AGENTS", "PORTS", "FLAGS"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));

    let items: Vec<(String, WorktreeItem)> = app
        .worktree_items()
        .into_iter()
        .map(|(repo, wt)| (repo.to_string(), wt.clone()))
        .collect();
    let wt_rows: Vec<Row> = items
        .iter()
        .map(|(repo_name, wt)| {
            let mut flags = Vec::new();
            if wt.is_main {
                flags.push("main".to_string());
            }
            if wt.is_locked {
                flags.push("locked".to_string());
            }
            if wt.is_prunable {
                flags.push("prunable".to_string());
            }
            if !wt.missing_env_files.is_empty() {
                flags.push(format!("env_miss={}", wt.missing_env_files.len()));
            }
            Row::new(vec![
                Cell::from(repo_name.clone()),
                Cell::from(redact_secrets_in_text(&wt.branch)),
                Cell::from(wt.head_short.clone()),
                Cell::from(wt.dirty_count.to_string()),
                Cell::from(wt.active_sessions.len().to_string()),
                Cell::from(wt.active_ports.len().to_string()),
                Cell::from(flags.join(", ")),
            ])
        })
        .collect();

    let wt_table = Table::new(
        wt_rows,
        [
            Constraint::Length(18),
            Constraint::Length(22),
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Min(16),
        ],
    )
    .header(wt_header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Worktrees — [j/k] Select  [d] Diff Modal "),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    f.render_stateful_widget(wt_table, rows[1], &mut app.worktree_table);
}

fn draw_ports(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(area);

    let ports: Vec<PortEntry> = app.visible_ports().into_iter().cloned().collect();
    let header = Row::new(["PORT", "PID", "FRAMEWORK", "PROCESS", "RAM", "REPO / DIR"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = ports
        .iter()
        .map(|p| {
            let loc = p
                .git_repo
                .as_deref()
                .map(|r| format!("git:{r}"))
                .or_else(|| p.cwd.clone())
                .unwrap_or_else(|| "-".into());
            Row::new(vec![
                Cell::from(format!(":{}", p.port)),
                Cell::from(p.pid.to_string()),
                Cell::from(p.framework.clone()),
                Cell::from(p.process_name.clone()),
                Cell::from(format_bytes(p.memory_bytes)),
                Cell::from(redact_secrets_in_text(&loc)),
            ])
        })
        .collect();

    let title = if app.show_all_ports {
        " Listening Ports (ALL) — [j/k] Select  [x] Kill  [a] Dev Only "
    } else {
        " Listening Ports (DEV ONLY) — [j/k] Select  [x] Kill  [a] Show All "
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(17),
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(title))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );

    f.render_stateful_widget(table, rows_split[0], &mut app.port_table);

    let o_header = Row::new(["PID", "CATEGORY", "PROCESS", "RAM", "COMMAND"])
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
    let o_rows: Vec<Row> = app
        .orphans
        .iter()
        .map(|o| {
            Row::new(vec![
                Cell::from(o.pid.to_string()),
                Cell::from(o.category.clone()),
                Cell::from(o.name.clone()),
                Cell::from(format_bytes(o.memory_kb * 1024)),
                Cell::from(redact_secrets_in_text(&o.cmd)),
            ])
        })
        .collect();
    let o_table = Table::new(
        o_rows,
        [
            Constraint::Length(8),
            Constraint::Length(16),
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Min(20),
        ],
    )
    .header(o_header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Orphan Processes ({}) ", app.orphans.len())),
    );
    f.render_widget(o_table, rows_split[1]);
}

fn draw_cost(f: &mut Frame, area: Rect, app: &AppState) {
    let rows_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows_layout[0]);

    let header = Row::new(["SOURCE", "MODEL", "TURNS", "TOKENS", "USD"])
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .snapshot
        .cost_30d
        .by_model
        .iter()
        .map(|m| {
            Row::new(vec![
                Cell::from(m.source.clone()),
                Cell::from(m.model.clone()),
                Cell::from(m.usage.turns.to_string()),
                Cell::from(format_tokens(m.usage.total_tokens())),
                Cell::from(format_usd(m.usage.cost_usd)),
            ])
        })
        .collect();

    let model_table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Min(18),
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(9),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(" 30-Day Model Breakdown "));
    f.render_widget(model_table, top_cols[0]);

    let proj_header = Row::new(["PROJECT", "TURNS", "USD"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let proj_rows: Vec<Row> = app
        .snapshot
        .cost_30d
        .by_project
        .iter()
        .take(15)
        .map(|p| {
            Row::new(vec![
                Cell::from(redact_secrets_in_text(&p.project)),
                Cell::from(p.usage.turns.to_string()),
                Cell::from(format_usd(p.usage.cost_usd)),
            ])
        })
        .collect();

    let proj_table = Table::new(
        proj_rows,
        [
            Constraint::Min(18),
            Constraint::Length(7),
            Constraint::Length(9),
        ],
    )
    .header(proj_header)
    .block(Block::default().borders(Borders::ALL).title(" 30-Day Spend by Project "));
    f.render_widget(proj_table, top_cols[1]);

    let bot_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows_layout[1]);

    let q_header = Row::new(["PROVIDER", "PLAN", "WIN", "USED", "RESET", "STATUS"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let q_rows: Vec<Row> = app
        .quotas
        .iter()
        .map(|q| {
            Row::new(vec![
                Cell::from(q.provider.clone()),
                Cell::from(q.plan.clone()),
                Cell::from(q.window_label.clone()),
                Cell::from(format!("{:.0}%", q.used_pct)),
                Cell::from(format_countdown(q.reset_in_secs)),
                Cell::from(q.burn_rate_status.clone()),
            ])
        })
        .collect();
    let q_table = Table::new(
        q_rows,
        [
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Length(8),
            Constraint::Min(10),
        ],
    )
    .header(q_header)
    .block(Block::default().borders(Borders::ALL).title(" Subscription Quotas "));
    f.render_widget(q_table, bot_cols[0]);

    let w = &app.cache_waste;
    let waste_lines = vec![
        Line::from(format!(
            "Total: {} · Wasted: {} · Hit: {}%",
            format_usd(w.total_cost_usd),
            format_usd(w.total_wasted_usd),
            w.overall_cache_hit_pct
        )),
        Line::from(format!(
            "5m TTL: {} ({}) · Thrash: {} ({})",
            format_usd(w.ttl_expiry_waste_usd),
            w.ttl_expiry_events,
            format_usd(w.cache_thrash_waste_usd),
            w.thrash_events
        )),
        Line::from(format!(
            "Uncompacted (>120k): {} ({} turns)",
            format_usd(w.uncompacted_tail_waste_usd),
            w.uncompacted_turns
        )),
    ];
    let waste_box = Paragraph::new(waste_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Cache Waste Forensics (30d) "));
    f.render_widget(waste_box, bot_cols[1]);
}

fn draw_guard(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    let g_header = Row::new(["TIME", "DECISION", "RULE", "TOOL", "EXCERPT / REASON"])
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
    let g_rows: Vec<Row> = app
        .snapshot
        .guard_events
        .iter()
        .map(|ev| {
            let excerpt = redact_secrets_in_text(&ev.excerpt);
            let reason = redact_secrets_in_text(&ev.reason);
            let summary = if excerpt.is_empty() {
                reason
            } else {
                format!("{excerpt} ({reason})")
            };
            Row::new(vec![
                Cell::from(ev.timestamp.format("%H:%M:%S").to_string()),
                Cell::from(format!("{:?}", ev.decision)),
                Cell::from(ev.rule_id.as_deref().unwrap_or("-").to_string()),
                Cell::from(redact_secrets_in_text(&ev.tool_name)),
                Cell::from(summary),
            ])
        })
        .collect();
    let g_table = Table::new(
        g_rows,
        [
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Min(24),
        ],
    )
    .header(g_header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(
                " Recent Guard Events ({}) — [j/k] Select ",
                app.snapshot.guard_events.len()
            )),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    f.render_stateful_widget(g_table, rows[0], &mut app.guard_table);

    let bot_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows[1]);

    let f_header = Row::new(["SEV", "ID", "FINDING", "TARGET"])
        .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD));
    let f_rows: Vec<Row> = app
        .snapshot
        .audit
        .findings
        .iter()
        .map(|item| {
            Row::new(vec![
                Cell::from(format!("{:?}", item.severity)),
                Cell::from(item.id.clone()),
                Cell::from(redact_secrets_in_text(&item.title)),
                Cell::from(redact_secrets_in_text(&item.target)),
            ])
        })
        .collect();
    let f_table = Table::new(
        f_rows,
        [
            Constraint::Length(9),
            Constraint::Length(12),
            Constraint::Percentage(50),
            Constraint::Percentage(30),
        ],
    )
    .header(f_header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(
                " Security Audit Findings (Grade {} · {}/100) ",
                app.snapshot.audit.grade, app.snapshot.audit.score
            )),
    );
    f.render_widget(f_table, bot_cols[0]);

    let m_header = Row::new(["SOURCE", "MCP SERVER", "TYPE", "RISKS"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let m_rows: Vec<Row> = app
        .snapshot
        .audit
        .mcp_servers
        .iter()
        .map(|s| {
            let risk = if s.risk_flags.is_empty() {
                "clean".to_string()
            } else {
                redact_secrets_in_text(&s.risk_flags.join(", "))
            };
            Row::new(vec![
                Cell::from(s.source.clone()),
                Cell::from(s.name.clone()),
                Cell::from(s.transport.clone()),
                Cell::from(risk),
            ])
        })
        .collect();
    let m_table = Table::new(
        m_rows,
        [
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Length(8),
            Constraint::Min(14),
        ],
    )
    .header(m_header)
    .block(Block::default().borders(Borders::ALL).title(" Discovered MCP Servers "));
    f.render_widget(m_table, bot_cols[1]);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use cage_core::agents::DetectedAgent;
    use cage_core::audit::{AuditFinding, AuditReport, DockerSummary};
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
    fn tab_index_and_6_tab_cycling_wrap_around() {
        assert_eq!(Tab::from_index(0), Tab::Overview);
        assert_eq!(Tab::from_index(1), Tab::Sessions);
        assert_eq!(Tab::from_index(2), Tab::Worktrees);
        assert_eq!(Tab::from_index(3), Tab::Ports);
        assert_eq!(Tab::from_index(4), Tab::Cost);
        assert_eq!(Tab::from_index(5), Tab::Guard);
        assert_eq!(Tab::from_index(6), Tab::Overview);

        let mut app = AppState::from_parts(None, empty_collected_state());
        for expected in [
            Tab::Sessions,
            Tab::Worktrees,
            Tab::Ports,
            Tab::Cost,
            Tab::Guard,
            Tab::Overview,
        ] {
            assert!(handle_key_event(&mut app, KeyCode::Tab).is_continue());
            assert_eq!(app.tab, expected);
        }
        assert!(handle_key_event(&mut app, KeyCode::BackTab).is_continue());
        assert_eq!(app.tab, Tab::Guard);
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

        // Coalesced Esc+q (Alt+q) closes diff modal and quits cleanly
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
        ] {
            app.tab = tab;
            terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
            let rendered = buffer_to_string(&terminal);
            for title in ["Overview", "Sessions", "Worktrees", "Ports", "Cost", "Guard"] {
                assert!(rendered.contains(title), "missing tab header {title}");
            }
            assert!(
                !rendered.contains(&secret),
                "raw secret leaked on tab {tab:?}: {rendered}"
            );
        }

        // Also test Worktree diff modal redaction
        app.tab = Tab::Worktrees;
        app.diff_modal = Some(DiffModalState {
            worktree_path: "/tmp/moves".into(),
            report: Some(WorktreeDiffReport {
                worktree_path: "/tmp/moves".into(),
                branch: "feat/test".into(),
                base_ref: "HEAD".into(),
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
}
