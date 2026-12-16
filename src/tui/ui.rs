use ratatui::Frame;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};
use ratatui::layout::{Constraint, Direction, Layout};

use crate::tui::app::{App, EditTarget};

/// Transient UI-only state that doesn't belong on `App` (it never affects a candidate or gets
/// dispatched) — just the query bar's own mode/buffer/last-result text.
#[derive(Debug, Clone, Default)]
pub struct UiState {
    pub query_mode: bool,
    pub query_buffer: String,
}

fn risk_color(detection_risk: f64) -> Color {
    if detection_risk >= 1.0 {
        Color::Red
    } else if detection_risk >= 0.5 {
        Color::Yellow
    } else {
        Color::Green
    }
}

pub fn draw(f: &mut Frame, app: &App, ui: &UiState) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(40),
            Constraint::Percentage(30),
            Constraint::Percentage(15),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(area);

    // --- candidates panel ---
    let items: Vec<ListItem> = app
        .candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let marker = if i == app.selected { "> " } else { "  " };
            let color = risk_color(c.total_detection_risk);
            ListItem::new(Span::styled(
                format!(
                    "{marker}cost={:.2} detection={:.2} reversibility={:.2} steps={}",
                    c.total_cost, c.total_detection_risk, c.min_reversibility, c.steps.len()
                ),
                Style::default().fg(color),
            ))
        })
        .collect();
    let candidates_title = if app.candidates.is_empty() {
        "candidates (none — no path from the chosen start to the chosen objective)".to_string()
    } else {
        format!("candidates ({}/{})", app.selected + 1, app.candidates.len())
    };
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title(candidates_title));
    f.render_widget(list, chunks[0]);

    // --- steps panel: one line per step, the focused one highlighted, with its ability and
    // (if any params have been set) a compact key=value trailer ---
    let step_lines: Vec<Line> = app
        .candidates
        .get(app.selected)
        .map(|op| {
            op.steps
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let marker = if i == app.step_focus { "> " } else { "  " };
                    let params_str = if s.params.0.is_empty() {
                        String::new()
                    } else {
                        let joined = s.params.0.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ");
                        format!("  ({joined})")
                    };
                    let text = format!("{marker}{} -> {} [{}]{params_str}", s.from, s.to, s.ability);
                    let style = if i == app.step_focus {
                        Style::default().add_modifier(Modifier::BOLD).fg(risk_color(s.detection_risk))
                    } else {
                        Style::default().fg(risk_color(s.detection_risk))
                    };
                    Line::from(Span::styled(text, style))
                })
                .collect()
        })
        .unwrap_or_default();
    let steps_block = Paragraph::new(step_lines).block(Block::default().borders(Borders::ALL).title("steps (Left/Right to move focus)"));
    f.render_widget(steps_block, chunks[1]);

    // --- dispatch log ---
    let log_text = app
        .dispatch_log
        .iter()
        .rev()
        .take(5)
        .map(|d| format!("[{}] {}", d.ability, d.outcome))
        .collect::<Vec<_>>()
        .join("\n");
    f.render_widget(Paragraph::new(log_text).block(Block::default().borders(Borders::ALL).title("dispatch log")), chunks[2]);

    // --- edit / query bar ---
    let bar_text = if ui.query_mode {
        format!("query> {}_", ui.query_buffer)
    } else if app.editing {
        format!("editing {} (was: {}): {}_", app.edit_target_label(), app.editing_previous, app.edit_buffer)
    } else {
        let target = match app.edit_target {
            EditTarget::Ability => "ability".to_string(),
            EditTarget::Param(_) => app.edit_target_label(),
        };
        if app.status.is_empty() {
            format!("focused field: {target}")
        } else {
            format!("focused field: {target}  |  last: {}", app.status)
        }
    };
    let bar_style = if ui.query_mode {
        Style::default().fg(Color::Cyan)
    } else if app.editing {
        Style::default().fg(Color::Magenta)
    } else {
        Style::default()
    };
    f.render_widget(
        Paragraph::new(bar_text).style(bar_style).block(Block::default().borders(Borders::ALL).title("status")),
        chunks[3],
    );

    // --- help footer ---
    let help = if ui.query_mode {
        "type a query, Enter to run, Esc to cancel  |  PATH FROM <id> TO <id>  |  NODES WHERE kind = <Target|Service|Credential|Access>"
    } else if app.editing {
        "type value, Enter to commit, Esc to cancel"
    } else {
        "Up/Down: candidate  Left/Right: step  Tab: field  Enter: edit  d: dispatch  /: query  q: quit"
    };
    f.render_widget(Paragraph::new(help).style(Style::default().fg(Color::DarkGray)), chunks[4]);
}
