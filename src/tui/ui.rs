use ratatui::Frame;
use ratatui::style::{Color, Style};
use ratatui::text::Span;
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};
use ratatui::layout::{Constraint, Direction, Layout};

use crate::tui::app::App;

pub fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(30), Constraint::Percentage(20)])
        .split(area);

    let items: Vec<ListItem> = app
        .candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let marker = if i == app.selected { "> " } else { "  " };
            let color = if c.total_detection_risk >= 1.0 {
                Color::Red
            } else if c.total_detection_risk >= 0.5 {
                Color::Yellow
            } else {
                Color::Green
            };
            ListItem::new(Span::styled(
                format!("{marker}cost={:.2} detection={:.2} reversibility={:.2}", c.total_cost, c.total_detection_risk, c.min_reversibility),
                Style::default().fg(color),
            ))
        })
        .collect();
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title("candidates"));
    f.render_widget(list, chunks[0]);

    let steps_text = app
        .candidates
        .get(app.selected)
        .map(|op| {
            op.steps
                .iter()
                .map(|s| format!("{} -> {} [{}]", s.from, s.to, s.ability))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    let steps_block = if app.editing {
        format!("{steps_text}\n\nediting: {}", app.edit_buffer)
    } else {
        steps_text
    };
    f.render_widget(Paragraph::new(steps_block).block(Block::default().borders(Borders::ALL).title("steps")), chunks[1]);

    let log_text = app
        .dispatch_log
        .iter()
        .map(|d| format!("dispatched: {}", d.ability))
        .collect::<Vec<_>>()
        .join("\n");
    f.render_widget(Paragraph::new(log_text).block(Block::default().borders(Borders::ALL).title("dispatch log")), chunks[2]);
}
