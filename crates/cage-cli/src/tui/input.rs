use super::state::{AppState, KillTarget, Tab, DEFAULT_PRUNE_KEEP};
use cage_core::approval::ApprovalDecision;
use cage_core::attention::{acknowledge_attention_event, read_attention_events};
use cage_core::system::safe_kill_managed_pid;
use crossterm::event::{KeyCode, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use ratatui::widgets::TableState;
use std::ops::ControlFlow;

pub(super) fn rect_contains(r: Rect, col: u16, row: u16) -> bool {
    r.width > 0 && r.height > 0 && col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height
}

pub(super) fn handle_mouse_event(app: &mut AppState, mouse: MouseEvent) -> bool {
    let has_blocking_modal = app.confirm_kill.is_some()
        || app.confirm_restore.is_some()
        || app.confirm_prune.is_some()
        || app.approval_inspect_modal.is_some()
        || app.help_modal;
    match mouse.kind {
        MouseEventKind::ScrollDown => {
            if let Some(ref mut modal) = app.diff_modal {
                modal.scroll = modal.scroll.saturating_add(3);
            } else if let Some(ref mut modal) = app.checkpoint_diff_modal {
                modal.scroll = modal.scroll.saturating_add(3);
            } else if !has_blocking_modal {
                app.move_selection(1);
            }
            true
        }
        MouseEventKind::ScrollUp => {
            if let Some(ref mut modal) = app.diff_modal {
                modal.scroll = modal.scroll.saturating_sub(3);
            } else if let Some(ref mut modal) = app.checkpoint_diff_modal {
                modal.scroll = modal.scroll.saturating_sub(3);
            } else if !has_blocking_modal {
                app.move_selection(-1);
            }
            true
        }
        MouseEventKind::Down(MouseButton::Left)
            if app.diff_modal.is_none()
                && app.checkpoint_diff_modal.is_none()
                && app.confirm_kill.is_none()
                && app.confirm_restore.is_none()
                && app.confirm_prune.is_none()
                && app.approval_inspect_modal.is_none()
                && !app.help_modal =>
        {
            // 0. Global Live Approval Strip action hitboxes
            if !app.pending_approvals.is_empty() {
                if rect_contains(app.approval_allow_rect, mouse.column, mouse.row) {
                    app.resolve_top_approval(ApprovalDecision::Allow);
                    return true;
                }
                if rect_contains(app.approval_deny_rect, mouse.column, mouse.row) {
                    app.resolve_top_approval(ApprovalDecision::Deny);
                    return true;
                }
                if rect_contains(app.approval_inspect_rect, mouse.column, mouse.row) {
                    app.approval_inspect_modal = app.pending_approvals.first().cloned();
                    return true;
                }
            }

            // 1. Dynamic tab bar hit-test using exact rendered hitboxes recorded in draw_ui
            let tb = app.tab_bar_rect;
            if mouse.row >= tb.y && mouse.row < tb.y + tb.height {
                for &(tab, start_x, end_x) in &app.tab_hitboxes {
                    if mouse.column >= start_x && mouse.column < end_x {
                        if app.tab != tab {
                            app.tab = tab;
                            return true;
                        }
                        return false;
                    }
                }
                return false;
            }

            // 2. Dynamic table row click selection inside active tab's primary table
            let tr = app.main_table_rect;
            if tr.height > 3
                && mouse.column >= tr.x
                && mouse.column < tr.x + tr.width
                && mouse.row >= tr.y + 2
                && mouse.row < tr.y + tr.height - 1
            {
                let rel_row = (mouse.row - (tr.y + 2)) as usize;
                let pick = |state: &mut TableState, len: usize| -> bool {
                    if len == 0 {
                        return false;
                    }
                    let target = state.offset().saturating_add(rel_row);
                    if target < len {
                        state.select(Some(target));
                        return true;
                    }
                    false
                };
                return match app.tab {
                    Tab::Sessions => {
                        let len = app.filtered_sessions().len();
                        pick(&mut app.session_table, len)
                    }
                    Tab::Worktrees => {
                        let len = app.worktree_items().len();
                        pick(&mut app.worktree_table, len)
                    }
                    Tab::Ports => {
                        let len = app.visible_ports().len();
                        pick(&mut app.port_table, len)
                    }
                    Tab::Guard => {
                        let len = if app.guard_show_trace {
                            app.filtered_trace_events().len()
                        } else {
                            app.filtered_guard_events().len()
                        };
                        pick(&mut app.guard_table, len)
                    }
                    Tab::Checkpoints => {
                        let len = app.filtered_checkpoints().len();
                        pick(&mut app.checkpoint_table, len)
                    }
                    Tab::Overview | Tab::Cost => false,
                };
            }
            false
        }
        _ => false,
    }
}

#[cfg(test)]
pub(super) fn handle_key_event(app: &mut AppState, code: KeyCode) -> ControlFlow<()> {
    handle_key_event_with_mods(app, code, KeyModifiers::NONE)
}

pub(super) fn handle_key_event_with_mods(
    app: &mut AppState,
    code: KeyCode,
    modifiers: KeyModifiers,
) -> ControlFlow<()> {
    // Ctrl+C always exits cleanly
    if modifiers.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c') | KeyCode::Char('C')) {
        return ControlFlow::Break(());
    }

    // Help overlay takes precedence
    if app.help_modal {
        match code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => {
                app.help_modal = false;
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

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
                        app.toast = msg;
                        app.confirm_kill = None;
                        app.trigger_async_refresh(true, false);
                    }
                    Err(err) => {
                        app.toast = format!("Kill aborted: {err}");
                        app.confirm_kill = None;
                    }
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                app.confirm_kill = None;
                app.toast = "Termination cancelled.".into();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Modal checkpoint restore confirmation
    if let Some(ckpt) = app.confirm_restore.clone() {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                app.confirm_restore = None;
                app.spawn_restore_checkpoint(ckpt);
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                app.confirm_restore = None;
                app.toast = "Restore cancelled.".into();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Modal checkpoint prune confirmation
    if let Some(keep) = app.confirm_prune {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                app.confirm_prune = None;
                app.spawn_prune_checkpoints(keep);
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                app.confirm_prune = None;
                app.toast = "Prune cancelled.".into();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Modal live approval detail inspector
    if let Some(modal_req_id) = app
        .approval_inspect_modal
        .as_ref()
        .map(|m| m.request_id.clone())
    {
        match code {
            KeyCode::Char('A') | KeyCode::Char('y') | KeyCode::Char('Y') => {
                app.approval_inspect_modal = None;
                app.resolve_approval_by_id(&modal_req_id, ApprovalDecision::Allow);
            }
            KeyCode::Char('D') | KeyCode::Char('n') | KeyCode::Char('N') => {
                app.approval_inspect_modal = None;
                app.resolve_approval_by_id(&modal_req_id, ApprovalDecision::Deny);
            }
            KeyCode::Esc | KeyCode::Char('v') | KeyCode::Char('q') => {
                app.approval_inspect_modal = None;
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Checkpoint diff modal intercepts navigation and closes on Esc/q/d
    if let Some(ref mut modal) = app.checkpoint_diff_modal {
        if modifiers.contains(KeyModifiers::ALT) {
            app.checkpoint_diff_modal = None;
        } else {
            match code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('d') => {
                    app.checkpoint_diff_modal = None;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    modal.scroll = modal.scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    modal.scroll = modal.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    modal.scroll = modal.scroll.saturating_add(15);
                }
                KeyCode::PageUp => {
                    modal.scroll = modal.scroll.saturating_sub(15);
                }
                KeyCode::Char('g') | KeyCode::Home => {
                    modal.scroll = 0;
                }
                KeyCode::Char('G') | KeyCode::End => {
                    modal.scroll = u16::MAX / 2;
                }
                _ => {}
            }
            return ControlFlow::Continue(());
        }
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
                KeyCode::PageDown => {
                    modal.scroll = modal.scroll.saturating_add(15);
                }
                KeyCode::PageUp => {
                    modal.scroll = modal.scroll.saturating_sub(15);
                }
                KeyCode::Char('g') | KeyCode::Home => {
                    modal.scroll = 0;
                }
                KeyCode::Char('G') | KeyCode::End => {
                    modal.scroll = u16::MAX / 2;
                }
                _ => {}
            }
            return ControlFlow::Continue(());
        }
    }

    // Inline `/` live filter input mode
    if app.filter_mode {
        match code {
            KeyCode::Esc => {
                app.filter_mode = false;
                app.filter_query.clear();
                app.clamp_selections();
                app.toast = "Filter cleared.".into();
            }
            KeyCode::Enter => {
                app.filter_mode = false;
                app.clamp_selections();
                app.toast = if app.filter_query.is_empty() {
                    "Filter cleared.".into()
                } else {
                    format!("Filter active: {}", app.filter_query)
                };
            }
            KeyCode::Backspace => {
                app.filter_query.pop();
                app.clamp_selections();
            }
            KeyCode::Char(ch) if !modifiers.contains(KeyModifiers::CONTROL) => {
                app.filter_query.push(ch);
                app.clamp_selections();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    match code {
        KeyCode::Char('q') => return ControlFlow::Break(()),
        KeyCode::Esc => {
            if !app.filter_query.is_empty() {
                app.filter_query.clear();
                app.clamp_selections();
                app.toast = "Filter cleared.".into();
            } else {
                app.toast = "Press [q] or [Ctrl+C] to quit · [?] for Help".into();
            }
        }
        KeyCode::Char('?') => app.help_modal = true,
        KeyCode::Char('/') => {
            app.filter_mode = true;
        }
        KeyCode::Tab => app.tab = Tab::from_index(app.tab as usize + 1),
        KeyCode::BackTab => app.tab = Tab::from_index(app.tab as usize + 6),
        KeyCode::Char('1') => app.tab = Tab::Overview,
        KeyCode::Char('2') => app.tab = Tab::Sessions,
        KeyCode::Char('3') => app.tab = Tab::Worktrees,
        KeyCode::Char('4') => app.tab = Tab::Ports,
        KeyCode::Char('5') => app.tab = Tab::Cost,
        KeyCode::Char('6') => app.tab = Tab::Guard,
        KeyCode::Char('7') => app.tab = Tab::Checkpoints,
        KeyCode::Char('r') => app.trigger_async_refresh(true, true),
        KeyCode::Char('A') if !app.pending_approvals.is_empty() => {
            app.resolve_top_approval(ApprovalDecision::Allow);
        }
        KeyCode::Char('D') if !app.pending_approvals.is_empty() => {
            app.resolve_top_approval(ApprovalDecision::Deny);
        }
        KeyCode::Char('v') if !app.pending_approvals.is_empty() => {
            app.approval_inspect_modal = app.pending_approvals.first().cloned();
        }
        KeyCode::Char('y')
            if matches!(app.tab, Tab::Overview | Tab::Sessions)
                && !app.pending_approvals.is_empty() =>
        {
            app.resolve_top_approval(ApprovalDecision::Allow);
        }
        KeyCode::Char('n')
            if matches!(app.tab, Tab::Overview | Tab::Sessions)
                && !app.pending_approvals.is_empty() =>
        {
            app.resolve_top_approval(ApprovalDecision::Deny);
        }
        KeyCode::Char('t') if app.tab == Tab::Guard => {
            app.guard_show_trace = !app.guard_show_trace;
            app.clamp_selections();
            app.toast = if app.guard_show_trace {
                "Guard: showing Tool Trace & Loop Alerts.".into()
            } else {
                "Guard: showing Guardrail Events.".into()
            };
        }
        KeyCode::Char('n') if app.tab == Tab::Checkpoints => {
            app.spawn_create_checkpoint();
        }
        KeyCode::Char('d') | KeyCode::Enter if app.tab == Tab::Checkpoints => {
            app.spawn_diff_checkpoint();
        }
        KeyCode::Char('R') if app.tab == Tab::Checkpoints => {
            if let Some(idx) = app.checkpoint_table.selected() {
                if let Some(ckpt) = app.filtered_checkpoints().get(idx) {
                    app.confirm_restore = Some((*ckpt).clone());
                }
            }
        }
        KeyCode::Char('p') if app.tab == Tab::Checkpoints => {
            if app.cwd.is_some() {
                app.confirm_prune = Some(DEFAULT_PRUNE_KEEP);
            } else {
                app.toast = "No Git workspace in current directory.".into();
            }
        }
        KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
        KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
        KeyCode::PageDown => app.move_selection(10),
        KeyCode::PageUp => app.move_selection(-10),
        KeyCode::Char('g') | KeyCode::Home => app.jump_selection(false),
        KeyCode::Char('G') | KeyCode::End => app.jump_selection(true),
        KeyCode::Char('a') => match app.tab {
            Tab::Ports => {
                app.show_all_ports = !app.show_all_ports;
                let len = app.visible_ports().len();
                app.port_table.select(if len > 0 { Some(0) } else { None });
                app.toast = if app.show_all_ports {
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
                            app.toast = format!("Acknowledged attention event {}", ev.id);
                        }
                        Ok(false) => {
                            app.toast = format!("Attention event {} not found.", ev.id);
                        }
                        Err(err) => {
                            app.toast = format!("Ack failed: {err}");
                        }
                    }
                } else {
                    app.toast = "No unacknowledged attention events.".into();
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
                    if let Some(sess) = app.filtered_sessions().get(idx) {
                        if let Some(pid) = sess.pid {
                            app.confirm_kill = Some(KillTarget::Session {
                                pid,
                                agent_name: sess.agent_name.clone(),
                                project_name: sess.project_name.clone(),
                                memory_bytes: sess.memory_bytes,
                            });
                        } else {
                            app.toast = "Selected session has no active PID.".into();
                        }
                    }
                }
            }
            _ => {}
        },
        KeyCode::Char('d') | KeyCode::Enter if app.tab == Tab::Worktrees => {
            app.open_selected_worktree_diff();
        }
        _ => {}
    }
    ControlFlow::Continue(())
}

