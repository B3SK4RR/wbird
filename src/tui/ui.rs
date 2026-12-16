use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Gauge, List, ListItem, Paragraph};

use crate::tui::app::{App, EditTarget};
use crate::tui::theme::Theme;

/// Transient UI-only state that doesn't belong on `App` (it never affects a candidate or gets
/// dispatched) — just the query bar's own mode/buffer.
#[derive(Debug, Clone, Default)]
pub struct UiState {
    pub query_mode: bool,
    pub query_buffer: String,
}

/// The screen regions laid out by `draw`, computed once and reused for mouse hit-testing in
/// main.rs's event loop — so a click and a render always agree on where things are.
pub struct Regions {
    pub candidates: Rect,
    pub chain: Rect,
    pub metrics: Rect,
    pub log: Rect,
    pub status: Rect,
    pub help: Rect,
}

/// The dashboard-grid split: candidates and the chain view side by side up top (the two things
/// an operator compares against each other), everything else stacked below — rather than one
/// long vertical stack of panels.
pub fn layout(area: Rect) -> Regions {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(45),
            Constraint::Length(3),
            Constraint::Percentage(25),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(area);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(rows[0]);

    Regions { candidates: top[0], chain: top[1], metrics: rows[1], log: rows[2], status: rows[3], help: rows[4] }
}

fn block(title: &str, focused: bool, theme: &Theme) -> Block<'static> {
    let style = if focused { theme.border_focused } else { theme.border_unfocused };
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(style)
        .title(Span::styled(format!(" {title} "), if focused { theme.title } else { theme.text_dim }))
}

pub fn draw(f: &mut Frame, app: &App, ui: &UiState, theme: &Theme) {
    let r = layout(f.area());

    // --- candidates: always the primary nav pane, so it's always the lit-up one ---
    let items: Vec<ListItem> = app
        .candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let marker = if i == app.selected { "➤ " } else { "  " };
            let style = if i == app.selected { theme.accent } else { theme.risk_style(c.total_detection_risk) };
            ListItem::new(Span::styled(
                format!("{marker}cost {:>4.2}  risk {:>4.2}  revert {:>4.2}  {} step(s)", c.total_cost, c.total_detection_risk, c.min_reversibility, c.steps.len()),
                style,
            ))
        })
        .collect();
    let candidates_title = if app.candidates.is_empty() {
        "candidates — none (no path to the chosen objective)".to_string()
    } else {
        format!("candidates  {}/{}", app.selected + 1, app.candidates.len())
    };
    let list = List::new(items).block(block(&candidates_title, true, theme));
    f.render_widget(list, r.candidates);

    // --- chain: the selected candidate's steps as an indented tree, not a flat "A -> B" line ---
    let chain_lines: Vec<Line> = app
        .candidates
        .get(app.selected)
        .map(|op| {
            let n = op.steps.len();
            op.steps
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let connector = if i + 1 == n { "└─ " } else { "├─ " };
                    let marker = if i == app.step_focus { "➤" } else { " " };
                    let params_str = if s.params.0.is_empty() {
                        String::new()
                    } else {
                        format!("  ({})", s.params.0.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" "))
                    };
                    let style = if i == app.step_focus { theme.accent } else { theme.risk_style(s.detection_risk) };
                    Line::from(Span::styled(
                        format!("{marker}{}{} [{}] -> {}{params_str}", "  ".repeat(i.min(3)), connector, s.ability, short_label(&s.to)),
                        style,
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    f.render_widget(Paragraph::new(chain_lines).block(block("chain", app.editing, theme)), r.chain);

    // --- metrics: the selected candidate's risk/reversibility as gauges, not bare floats ---
    let metrics_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(r.metrics);
    let (risk, reversibility) = app.candidates.get(app.selected).map(|c| (c.total_detection_risk, c.min_reversibility)).unwrap_or((0.0, 0.0));
    f.render_widget(
        Gauge::default()
            .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).border_style(theme.border_unfocused).title(" detection risk "))
            .gauge_style(theme.risk_style(risk))
            .ratio(risk.clamp(0.0, 1.0)),
        metrics_cols[0],
    );
    f.render_widget(
        Gauge::default()
            .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).border_style(theme.border_unfocused).title(" reversibility "))
            .gauge_style(theme.risk_style(1.0 - reversibility))
            .ratio(reversibility.clamp(0.0, 1.0)),
        metrics_cols[1],
    );

    // --- dispatch log ---
    let log_text: Vec<Line> = app
        .dispatch_log
        .iter()
        .rev()
        .take(6)
        .map(|d| {
            let style = if d.outcome.starts_with("error:") { theme.error } else { theme.risk_low };
            Line::from(Span::styled(format!("[{}] {}", d.ability, d.outcome), style))
        })
        .collect();
    f.render_widget(Paragraph::new(log_text).block(block("dispatch log", false, theme)), r.log);

    // --- status / query bar ---
    let (bar_text, bar_style) = if ui.query_mode {
        (format!("query❯ {}▌", ui.query_buffer), theme.query)
    } else if app.editing {
        (format!("edit {} (was: {}) ❯ {}▌", app.edit_target_label(), app.editing_previous, app.edit_buffer), theme.editing)
    } else {
        let target = app.edit_target_label();
        let base = format!("field: {target}");
        if app.status.is_empty() {
            (base, theme.text)
        } else {
            (format!("{base}  │  {}", app.status), theme.text)
        }
    };
    f.render_widget(Paragraph::new(bar_text).style(bar_style).block(block("status", ui.query_mode || app.editing, theme)), r.status);

    // --- help footer ---
    let help = if ui.query_mode {
        "type a query · Enter run · Esc cancel  │  PATH FROM <id> TO <id>  │  NODES WHERE kind = <Kind>"
    } else if app.editing {
        "type value · Enter commit · Esc cancel"
    } else {
        "↑↓ candidate · ←→ step · Tab field · Enter edit · d dispatch · / or : query · q quit"
    };
    f.render_widget(Paragraph::new(help).style(theme.text_dim).alignment(Alignment::Left), r.help);
}

/// Node id "access:10.10.11.5:CORP.LOCAL\\jsmith:admin" is correct but wide; shorten the common
/// prefixes so the chain view stays scannable without truncating anything meaningful off-screen.
fn short_label(id: &str) -> String {
    id.replacen("hypothetical:", "~", 1)
}

/// Which step, if any, sits at the clicked row inside `r.chain` — used by main.rs's mouse
/// handler so a click and the render it's clicking on always agree.
pub fn chain_row_at(r: &Regions, col: u16, row: u16) -> Option<usize> {
    if col < r.chain.x || col >= r.chain.x + r.chain.width || row <= r.chain.y || row >= r.chain.y + r.chain.height.saturating_sub(1) {
        return None;
    }
    Some((row - r.chain.y - 1) as usize)
}

/// Which candidate, if any, sits at the clicked row inside `r.candidates`.
pub fn candidate_row_at(r: &Regions, col: u16, row: u16) -> Option<usize> {
    if col < r.candidates.x || col >= r.candidates.x + r.candidates.width || row <= r.candidates.y || row >= r.candidates.y + r.candidates.height.saturating_sub(1) {
        return None;
    }
    Some((row - r.candidates.y - 1) as usize)
}
