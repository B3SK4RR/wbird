//! The interactive ratatui/crossterm front end: terminal setup, the keyboard/mouse event loop,
//! and the status line. All state lives in the reusable `App`; this module only drives it.

use std::io::stdout;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, MouseButton, MouseEventKind};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{execute, ExecutableCommand};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::coa;
use crate::graph;
use crate::session::Session;
use crate::tui::{self, App, Theme, UiState};

/// Runs the interactive TUI over an already-loaded session until the operator quits.
pub fn run_interactive(session: Session, theme_name: &str) -> std::io::Result<()> {
    let Session { graph: g, candidates, from, to, .. } = session;
    let front_count = coa::pareto_front(&candidates).len();

    let mut app = App::new(candidates);
    app.status = match (&from, &to) {
        (Some(f), Some(t)) if t.starts_with("hypothetical:") => {
            format!("{f} -> {t}  ({front_count} on Pareto front) — no access/credential fact yet, proposing a route in")
        }
        (Some(f), Some(t)) => format!("{f} -> {t}  ({front_count} on Pareto front)"),
        _ => "no target recorded yet — nothing to chain toward; try / to query the graph".to_string(),
    };
    let mut ui_state = UiState::default();
    let theme = Theme::by_name(theme_name);

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen, crossterm::event::EnableMouseCapture)?;
    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;

    let result = event_loop(&mut terminal, &mut app, &mut ui_state, &g, &theme);

    disable_raw_mode()?;
    terminal.backend_mut().execute(crossterm::event::DisableMouseCapture)?;
    terminal.backend_mut().execute(LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
    ui_state: &mut UiState,
    g: &graph::FactGraph,
    theme: &Theme,
) -> std::io::Result<()> {
    let mut regions = tui::layout(ratatui::layout::Rect::default());
    loop {
        terminal.draw(|f| {
            regions = tui::layout(f.area());
            tui::draw(f, app, ui_state, theme);
        })?;

        let ev = event::read()?;

        if let Event::Mouse(m) = &ev {
            if m.kind == MouseEventKind::Down(MouseButton::Left) {
                if let Some(i) = tui::ui::candidate_row_at(&regions, m.column, m.row) {
                    app.select_index(i);
                } else if let Some(i) = tui::ui::chain_row_at(&regions, m.column, m.row) {
                    app.focus_step_index(i);
                }
            }
            continue;
        }

        let Event::Key(key) = ev else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        if ui_state.query_mode {
            match key.code {
                KeyCode::Esc => {
                    ui_state.query_mode = false;
                    ui_state.query_buffer.clear();
                }
                KeyCode::Enter => {
                    app.status = match graph::run_query(g, &ui_state.query_buffer) {
                        Ok(graph::QueryResult::Path { cost, nodes }) => format!("cost={cost:.2}: {}", nodes.join(" -> ")),
                        Ok(graph::QueryResult::Nodes(ids)) => {
                            if ids.is_empty() {
                                "no matching nodes".to_string()
                            } else {
                                ids.join(", ")
                            }
                        }
                        Err(e) => format!("error: {e}"),
                    };
                    ui_state.query_mode = false;
                    ui_state.query_buffer.clear();
                }
                KeyCode::Backspace => {
                    ui_state.query_buffer.pop();
                }
                KeyCode::Char(c) => ui_state.query_buffer.push(c),
                _ => {}
            }
            continue;
        }

        if app.editing {
            match key.code {
                KeyCode::Esc => app.cancel_edit(),
                KeyCode::Enter => {
                    if let Err(e) = app.commit_edit() {
                        app.status = format!("error: {e}");
                    }
                }
                KeyCode::Backspace => app.pop_edit_char(),
                KeyCode::Char(c) => app.push_edit_char(c),
                _ => {}
            }
            continue;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
            KeyCode::Down => app.select_next(),
            KeyCode::Up => app.select_prev(),
            KeyCode::Right => app.focus_next_step(),
            KeyCode::Left => app.focus_prev_step(),
            KeyCode::Tab => app.cycle_edit_target(),
            KeyCode::Enter => app.start_edit(),
            KeyCode::Char('d') => app.dispatch_selected(),
            KeyCode::Char('/') | KeyCode::Char(':') => {
                ui_state.query_mode = true;
                ui_state.query_buffer.clear();
            }
            _ => {}
        }
    }
}
