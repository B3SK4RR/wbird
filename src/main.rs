//! wbird: a COA (course-of-action) generator over Amban's fact store.
//! wbird never re-scans anything itself — it only reads Amban's existing SQLite fact store.
mod graph;
mod backends;
mod coa;
mod tui;

use std::collections::HashSet;
use std::io::stdout;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, MouseButton, MouseEventKind};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{execute, ExecutableCommand};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use tui::{App, Theme, UiState};

struct Args {
    db_path: String,
    from: Option<String>,
    to: Option<String>,
    demo: bool,
    theme: String,
}

fn parse_args() -> Args {
    let mut db_path: Option<String> = None;
    let mut from = None;
    let mut to = None;
    let mut demo = false;
    let mut theme = "dark".to_string();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--from" => from = iter.next(),
            "--to" => to = iter.next(),
            "--demo" => demo = true,
            "--theme" => theme = iter.next().unwrap_or(theme),
            other => db_path = Some(other.to_string()),
        }
    }
    Args {
        db_path: db_path.unwrap_or_else(|| "fixtures/sample.db".to_string()),
        from,
        to,
        demo,
        theme,
    }
}

/// Picks a default start/objective when the operator didn't pass `--from`/`--to`: start at the
/// first target, aim at the first recorded access-level fact (an actual "got admin" objective),
/// falling back to the first credential fact if there's no access level yet. Returns None for
/// either end if the fact store has nothing to anchor on — the caller shows candidates as empty
/// rather than guessing a node id that doesn't exist.
fn default_objective(facts: &graph::FactSet) -> (Option<String>, Option<String>) {
    let hosts: std::collections::HashMap<i64, &str> = facts.targets.iter().map(|t| (t.id, t.host.as_str())).collect();
    let from = facts.targets.first().map(|t| format!("target:{}", t.host));
    let to = facts
        .access_levels
        .first()
        .and_then(|a| hosts.get(&a.target_id).map(|h| format!("access:{}:{}:{}", h, a.principal, a.level)))
        .or_else(|| {
            facts
                .credentials
                .first()
                .and_then(|c| hosts.get(&c.target_id).map(|h| format!("cred:{}:{}:{}", h, c.principal, c.secret)))
        });
    (from, to)
}

/// The original scripted smoke test: proves fact-loading -> graph -> COA generation -> Pareto
/// front -> mixed-initiative edit -> dispatch all actually wire together, without needing a tty.
/// Kept behind `--demo` as a non-interactive regression check; the default path (no flag) is the
/// real interactive TUI below.
fn run_demo(db_path: &str) {
    let facts = graph::load_from_sqlite(db_path).unwrap_or_else(|e| {
        eprintln!("could not read fact store at {db_path}: {e}");
        std::process::exit(1);
    });
    println!(
        "loaded {} target(s), {} service(s), {} credential(s), {} access level(s) from {db_path}",
        facts.targets.len(), facts.services.len(), facts.credentials.len(), facts.access_levels.len()
    );

    let g = graph::FactGraph::from_facts(&facts);
    let (from, to) = default_objective(&facts);
    let (Some(from), Some(to)) = (from, to) else {
        println!("no objective fact (credential/access-level) to chain toward yet — nothing to demo");
        return;
    };

    let candidates = coa::generate_candidates(&g, &from, &to, &HashSet::new(), 5, 10);
    println!("{} candidate(s) from {from} to {to}:", candidates.len());
    for (i, c) in candidates.iter().enumerate() {
        println!(
            "  [{i}] cost={:.2} detection={:.2} reversibility={:.2} steps={}",
            c.total_cost, c.total_detection_risk, c.min_reversibility, c.steps.len()
        );
    }
    if candidates.is_empty() {
        println!("end-to-end pass: ok (no path exists between the derived start/objective, which is a valid real answer)");
        return;
    }

    let front = coa::pareto_front(&candidates);
    println!("{} candidate(s) on the Pareto front", front.len());

    let mut app = App::new(candidates);
    app.select_next();
    app.start_edit();
    for ch in "custom_ability".chars() {
        app.push_edit_char(ch);
    }
    app.commit_edit().expect("edit should succeed");
    app.dispatch_selected();

    let dispatched = app.dispatch_log.last().expect("dispatch should have recorded something");
    println!("dispatched: {} -> {}", dispatched.ability, dispatched.outcome);
    assert_eq!(dispatched.ability, "custom_ability", "mock-edited ability should propagate through to dispatch");
    println!("end-to-end pass: ok");
}

fn run_interactive(db_path: &str, from_override: Option<String>, to_override: Option<String>, theme_name: &str) -> std::io::Result<()> {
    let facts = graph::load_from_sqlite(db_path).map_err(std::io::Error::other)?;
    let g = graph::FactGraph::from_facts(&facts);

    let (default_from, default_to) = default_objective(&facts);
    let from = from_override.or(default_from);
    let to = to_override.or(default_to);

    let candidates = match (&from, &to) {
        (Some(f), Some(t)) => coa::generate_candidates(&g, f, t, &HashSet::new(), 5, 10),
        _ => vec![],
    };
    let front_count = coa::pareto_front(&candidates).len();

    let mut app = App::new(candidates);
    app.status = match (&from, &to) {
        (Some(f), Some(t)) => format!("{f} -> {t}  ({front_count} on Pareto front)"),
        _ => "no credential/access-level facts yet — nothing to chain toward; try / to query the graph".to_string(),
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

fn main() {
    let args = parse_args();
    if args.demo {
        run_demo(&args.db_path);
        return;
    }
    if let Err(e) = run_interactive(&args.db_path, args.from, args.to, &args.theme) {
        eprintln!("wbird: {e}");
        std::process::exit(1);
    }
}
