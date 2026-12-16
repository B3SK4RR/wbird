use ratatui::style::{Color, Modifier, Style};

/// Every color/style decision in the TUI goes through one of these semantic roles — nothing
/// else in `ui.rs` should construct a `Style`/`Color` literal directly. That's what makes
/// re-skinning wbird (or degrading gracefully on a plain terminal) a one-file change instead of
/// a hunt through every widget.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub border_focused: Style,
    pub border_unfocused: Style,
    pub title: Style,
    pub text: Style,
    pub text_dim: Style,
    pub accent: Style,
    pub risk_low: Style,
    pub risk_med: Style,
    pub risk_high: Style,
    pub editing: Style,
    pub query: Style,
    pub error: Style,
}

impl Theme {
    /// True-color/256-color dark palette — a lazygit/btop-inspired look (bold colored borders
    /// on whatever pane has focus, desaturated everything else). Needs a modern terminal.
    pub fn dark() -> Theme {
        Theme {
            border_focused: Style::default().fg(Color::Rgb(137, 220, 235)).add_modifier(Modifier::BOLD),
            border_unfocused: Style::default().fg(Color::Rgb(90, 95, 110)),
            title: Style::default().fg(Color::Rgb(137, 220, 235)).add_modifier(Modifier::BOLD),
            text: Style::default().fg(Color::Rgb(220, 223, 228)),
            text_dim: Style::default().fg(Color::Rgb(110, 115, 128)),
            accent: Style::default().fg(Color::Rgb(180, 142, 255)).add_modifier(Modifier::BOLD),
            risk_low: Style::default().fg(Color::Rgb(137, 220, 155)),
            risk_med: Style::default().fg(Color::Rgb(230, 200, 110)),
            risk_high: Style::default().fg(Color::Rgb(235, 110, 120)),
            editing: Style::default().fg(Color::Rgb(180, 142, 255)).add_modifier(Modifier::BOLD),
            query: Style::default().fg(Color::Rgb(137, 220, 235)).add_modifier(Modifier::BOLD),
            error: Style::default().fg(Color::Rgb(235, 110, 120)).add_modifier(Modifier::BOLD),
        }
    }

    /// The 16 base ANSI colors only — no RGB. Pick this (`--theme basic`) over an SSH session
    /// into an engagement box, a serial console, or any terminal that doesn't advertise
    /// true-color: the `dark()` palette above will render as garbage or fall back unpredictably
    /// on those, the same reason gitui and tui-kit both ship a plain-ANSI theme alongside their
    /// default one.
    pub fn basic() -> Theme {
        Theme {
            border_focused: Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            border_unfocused: Style::default().fg(Color::DarkGray),
            title: Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            text: Style::default(),
            text_dim: Style::default().fg(Color::DarkGray),
            accent: Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
            risk_low: Style::default().fg(Color::Green),
            risk_med: Style::default().fg(Color::Yellow),
            risk_high: Style::default().fg(Color::Red),
            editing: Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
            query: Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            error: Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        }
    }

    pub fn by_name(name: &str) -> Theme {
        match name {
            "basic" => Theme::basic(),
            _ => Theme::dark(),
        }
    }

    /// Picks the risk_low/med/high role for a 0.0-1.0 detection_risk value — the one place this
    /// 3-way bucketing lives, so every panel that colors a risk number agrees with every other.
    pub fn risk_style(&self, detection_risk: f64) -> Style {
        if detection_risk >= 0.65 {
            self.risk_high
        } else if detection_risk >= 0.35 {
            self.risk_med
        } else {
            self.risk_low
        }
    }
}
