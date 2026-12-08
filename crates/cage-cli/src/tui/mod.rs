use cage_core::checkpoint::{list_checkpoints, CheckpointItem};
use cage_core::worktrees::{inspect_worktree_diff, WorktreeItem};
use cage_core::{collect_workbench_for_cwd, Result, WorkbenchSnapshot};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Worktrees,
    Sessions,
    Ports,
}

impl Tab {
    const ALL: [Tab; 3] = [Tab::Worktrees, Tab::Sessions, Tab::Ports];
    fn idx(self) -> usize {
        match self {
            Tab::Worktrees => 0,
            Tab::Sessions => 1,
            Tab::Ports => 2,
        }
    }
    fn next(self) -> Self {
        Self::ALL[(self.idx() + 1) % Self::ALL.len()]
    }
    fn prev(self) -> Self {
        Self::ALL[(self.idx() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
    fn title(self) -> &'static str {
        match self {
            Tab::Worktrees => "1 Worktrees",
            Tab::Sessions => "2 Sessions",
            Tab::Ports => "3 Ports & Snapshots",
        }
    }
}

struct TuiState {
    tab: Tab,
    snap: WorkbenchSnapshot,
    flat_worktrees: Vec<(String, WorktreeItem)>,
    selected_wt: usize,
    selected_sess: usize,
    selected_port: usize,
    checkpoints: Vec<CheckpointItem>,
    diff_modal: Option<(String, String)>,
    diff_scroll: u16,
    status_line: String,
    should_quit: bool,
}

impl TuiState {
    fn from_snapshot(snap: WorkbenchSnapshot) -> Self {
        let flat_worktrees: Vec<(String, WorktreeItem)> = snap
            .worktrees
            .repos
            .iter()
            .flat_map(|r| {
                r.worktrees
                    .iter()
                    .map(|w| (r.repo_name.clone(), w.clone()))
            })
            .collect();
        let checkpoints = flat_worktrees
            .first()
            .and_then(|(_, w)| list_checkpoints(&w.path).ok())
            .map(|mut v| {
                v.truncate(20);
                v
            })
            .unwrap_or_default();
        Self {
            tab: Tab::Worktrees,
            snap,
            flat_worktrees,
            selected_wt: 0,
            selected_sess: 0,
            selected_port: 0,
            checkpoints,
            diff_modal: None,
            diff_scroll: 0,
            status_line: "j/k move · d diff · r refresh · 1-3 tabs · q quit".into(),
            should_quit: false,
        }
    }

    fn refresh(&mut self, force: bool) {
        let cwd = std::env::current_dir().ok();
        let snap = collect_workbench_for_cwd(cwd.as_deref(), force);
        let flat_worktrees: Vec<(String, WorktreeItem)> = snap
            .worktrees
            .repos
            .iter()
            .flat_map(|r| {
                r.worktrees
                    .iter()
                    .map(|w| (r.repo_name.clone(), w.clone()))
            })
            .collect();
        self.snap = snap;
        self.flat_worktrees = flat_worktrees;
        if self.selected_wt >= self.flat_worktrees.len() {
            self.selected_wt = self.flat_worktrees.len().saturating_sub(1);
        }
        if self.selected_sess >= self.snap.live_sessions.sessions.len() {
            self.selected_sess = self.snap.live_sessions.sessions.len().saturating_sub(1);
        }
        if self.selected_port >= self.snap.ports.len() {
            self.selected_port = self.snap.ports.len().saturating_sub(1);
        }
        self.reload_checkpoints();
    }

    fn reload_checkpoints(&mut self) {
        self.checkpoints = self
            .flat_worktrees
            .get(self.selected_wt)
            .and_then(|(_, w)| list_checkpoints(&w.path).ok())
            .map(|mut v| {
                v.truncate(20);
                v
            })
            .unwrap_or_default();
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }
        if self.diff_modal.is_some() {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('d') => {
                    self.diff_modal = None;
                    self.diff_scroll = 0;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.diff_scroll = self.diff_scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.diff_scroll = self.diff_scroll.saturating_sub(1);
                }
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('1') => self.tab = Tab::Worktrees,
            KeyCode::Char('2') => self.tab = Tab::Sessions,
            KeyCode::Char('3') => self.tab = Tab::Ports,
            KeyCode::Tab | KeyCode::Right => self.tab = self.tab.next(),
            KeyCode::BackTab | KeyCode::Left => self.tab = self.tab.prev(),
            KeyCode::Char('r') => {
                self.refresh(true);
                self.status_line = "Refreshed workbench state".into();
            }
            KeyCode::Down | KeyCode::Char('j') => match self.tab {
                Tab::Worktrees if !self.flat_worktrees.is_empty() => {
                    self.selected_wt = (self.selected_wt + 1).min(self.flat_worktrees.len() - 1);
                    self.reload_checkpoints();
                }
                Tab::Sessions if !self.snap.live_sessions.sessions.is_empty() => {
                    self.selected_sess =
                        (self.selected_sess + 1).min(self.snap.live_sessions.sessions.len() - 1);
                }
                Tab::Ports if !self.snap.ports.is_empty() => {
                    self.selected_port = (self.selected_port + 1).min(self.snap.ports.len() - 1);
                }
                _ => {}
            },
            KeyCode::Up | KeyCode::Char('k') => match self.tab {
                Tab::Worktrees => {
                    self.selected_wt = self.selected_wt.saturating_sub(1);
                    self.reload_checkpoints();
                }
                Tab::Sessions => self.selected_sess = self.selected_sess.saturating_sub(1),
                Tab::Ports => self.selected_port = self.selected_port.saturating_sub(1),
            },
            KeyCode::Char('d') | KeyCode::Enter if self.tab == Tab::Worktrees => {
                if let Some((_, wt)) = self.flat_worktrees.get(self.selected_wt) {
                    match inspect_worktree_diff(&wt.path, None, true) {
                        Ok(diff) => {
                            let body = if diff.files.is_empty() {
                                "Working tree clean.".to_string()
                            } else {
                                diff.files
                                    .iter()
                                    .map(|f| {
                                        format!(
                                            "=== {} ({}) +{} -{} ===\n{}",
                                            f.path, f.status, f.additions, f.deletions, f.patch
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join("\n\n")
                            };
                            self.diff_modal = Some((format!("Diff · {}", wt.branch), body));
                            self.diff_scroll = 0;
                        }
                        Err(e) => {
                            self.status_line = format!("Diff failed: {e}");
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn draw_ui(f: &mut Frame, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(f.area());

    let titles: Vec<Line> = Tab::ALL.iter().map(|t| Line::from(t.title())).collect();
    let header_title = format!(
        " Cage Workbench · {} worktrees · {} running · {} collisions ",
        state.snap.worktrees.total_worktrees,
        state.snap.live_sessions.working_count,
        state.snap.worktrees.collision_count
    );
    let tabs = Tabs::new(titles)
        .select(state.tab.idx())
        .block(Block::default().borders(Borders::ALL).title(header_title))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[0]);

    match state.tab {
        Tab::Worktrees => draw_worktrees_tab(f, chunks[1], state),
        Tab::Sessions => draw_sessions_tab(f, chunks[1], state),
        Tab::Ports => draw_ports_tab(f, chunks[1], state),
    }

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(" ", Style::default()),
        Span::styled(&state.status_line, Style::default().fg(Color::DarkGray)),
    ]));
    f.render_widget(footer, chunks[2]);

    if let Some((ref title, ref body)) = state.diff_modal {
        let area = centered_rect(86, 82, f.area());
        f.render_widget(Clear, area);
        let modal = Paragraph::new(body.as_str())
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" {title} (j/k scroll · Esc close) ")),
            )
            .wrap(Wrap { trim: false })
            .scroll((state.diff_scroll, 0));
        f.render_widget(modal, area);
    }
}

fn draw_worktrees_tab(f: &mut Frame, area: Rect, state: &TuiState) {
    let items: Vec<ListItem> = if state.flat_worktrees.is_empty() {
        vec![ListItem::new("No parallel worktrees detected. Run `cage dispatch` to start one.")]
    } else {
        state
            .flat_worktrees
            .iter()
            .map(|(repo, wt)| {
                let agent = wt
                    .active_sessions
                    .first()
                    .map(|s| format!(" · {}", s.agent_name))
                    .unwrap_or_default();
                let col = if wt.colliding_files.is_empty() {
                    String::new()
                } else {
                    format!(" · ⚡{} conflict", wt.colliding_files.len())
                };
                ListItem::new(format!(
                    "{repo} / {}  ↑{}  {} files{agent}{col}",
                    wt.branch, wt.ahead_count, wt.dirty_count
                ))
            })
            .collect()
    };
    let mut ls = ListState::default();
    if !state.flat_worktrees.is_empty() {
        ls.select(Some(state.selected_wt));
    }
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(" Parallel Worktrees "))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(list, area, &mut ls);
}

fn draw_sessions_tab(f: &mut Frame, area: Rect, state: &TuiState) {
    let items: Vec<ListItem> = if state.snap.live_sessions.sessions.is_empty() {
        vec![ListItem::new("No active coding agent sessions.")]
    } else {
        state
            .snap
            .live_sessions
            .sessions
            .iter()
            .map(|s| {
                ListItem::new(format!(
                    "[{}] {} · {} · {}",
                    s.state,
                    s.agent_name,
                    s.project_name,
                    s.git_branch.as_deref().unwrap_or("-")
                ))
            })
            .collect()
    };
    let mut ls = ListState::default();
    if !state.snap.live_sessions.sessions.is_empty() {
        ls.select(Some(state.selected_sess));
    }
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(" Live Agent Sessions "))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(list, area, &mut ls);
}

fn draw_ports_tab(f: &mut Frame, area: Rect, state: &TuiState) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let port_items: Vec<ListItem> = if state.snap.ports.is_empty() {
        vec![ListItem::new("No local dev ports listening.")]
    } else {
        state
            .snap
            .ports
            .iter()
            .map(|p| ListItem::new(format!(":{}  {}  PID {}", p.port, p.framework, p.pid)))
            .collect()
    };
    let ports_list = List::new(port_items)
        .block(Block::default().borders(Borders::ALL).title(" Dev Ports "));
    f.render_widget(ports_list, split[0]);

    let ckpt_items: Vec<ListItem> = if state.checkpoints.is_empty() {
        vec![ListItem::new("No shadow checkpoints for selected worktree.")]
    } else {
        state
            .checkpoints
            .iter()
            .map(|c| ListItem::new(format!("{} · {} ({})", c.id, c.label, c.agent)))
            .collect()
    };
    let ckpt_list = List::new(ckpt_items)
        .block(Block::default().borders(Borders::ALL).title(" Checkpoints "));
    f.render_widget(ckpt_list, split[1]);
}

fn centered_rect(pct_x: u16, pct_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - pct_y) / 2),
            Constraint::Percentage(pct_y),
            Constraint::Percentage((100 - pct_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - pct_x) / 2),
            Constraint::Percentage(pct_x),
            Constraint::Percentage((100 - pct_x) / 2),
        ])
        .split(vert[1])[1]
}

pub fn run_tui() -> Result<()> {
    if !io::stdout().is_terminal() {
        let cwd = std::env::current_dir().ok();
        let snap = collect_workbench_for_cwd(cwd.as_deref(), false);
        crate::format::print_workbench_status(&snap);
        return Ok(());
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(EnterAlternateScreen)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let cwd = std::env::current_dir().ok();
    let mut state = TuiState::from_snapshot(collect_workbench_for_cwd(cwd.as_deref(), false));
    let mut last_tick = Instant::now();

    let res = loop {
        if let Err(e) = terminal.draw(|f| draw_ui(f, &state)) {
            break Err(e.into());
        }
        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(k) = event::read()? {
                state.handle_key(k);
            }
        }
        if state.should_quit {
            break Ok(());
        }
        if last_tick.elapsed() >= Duration::from_secs(5) && state.diff_modal.is_none() {
            state.refresh(false);
            last_tick = Instant::now();
        }
    };

    let _ = disable_raw_mode();
    let _ = terminal.backend_mut().execute(LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ratatui::backend::TestBackend;

    fn empty_snapshot() -> WorkbenchSnapshot {
        WorkbenchSnapshot {
            generated_at: Utc::now(),
            worktrees: cage_core::worktrees::WorktreeRadarReport {
                generated_at: Utc::now(),
                total_repos: 0,
                multi_worktree_repos: 0,
                total_worktrees: 0,
                collision_count: 0,
                critical_collisions: 0,
                missing_env_count: 0,
                prunable_count: 0,
                total_bloat_bytes: 0,
                repos: vec![],
                collisions: vec![],
            },
            live_sessions: cage_core::sessions::LiveSessionsReport {
                generated_at: Utc::now(),
                working_count: 0,
                waiting_count: 0,
                stalled_count: 0,
                total_count: 0,
                sessions: vec![],
            },
            ports: vec![],
            coding_agents: vec![],
            terminals: vec![],
            agent_hooks: vec![],
            attention_events: vec![],
            config: cage_core::config::CageConfig::default(),
            autostart_enabled: false,
        }
    }

    #[test]
    fn renders_all_3_workbench_tabs_without_panic() {
        let mut state = TuiState::from_snapshot(empty_snapshot());
        let backend = TestBackend::new(100, 30);
        let mut term = Terminal::new(backend).unwrap();
        for tab in Tab::ALL {
            state.tab = tab;
            term.draw(|f| draw_ui(f, &state)).unwrap();
        }
    }

    #[test]
    fn key_navigation_switches_tabs_and_quits_cleanly() {
        let mut state = TuiState::from_snapshot(empty_snapshot());
        assert_eq!(state.tab, Tab::Worktrees);
        state.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(state.tab, Tab::Sessions);
        state.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        assert_eq!(state.tab, Tab::Ports);
        state.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(state.should_quit);
    }
}
