pub mod app;
pub mod runner;
pub mod theme;
pub mod ui;

pub use app::{App, Dispatched, EditTarget};
pub use runner::run_interactive;
pub use theme::Theme;
pub use ui::{draw, layout, Regions, UiState};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::facts::{FactSet, Target, Service, Credential, AccessLevel};
    use crate::graph::model::FactGraph;
    use crate::coa::generate_candidates;
    use std::collections::HashSet;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn fixture_candidates() -> Vec<crate::coa::Operation> {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.5".into(), authorized_at: Some(1) });
        f.services.push(Service { target_id: 1, port: 22, proto: "tcp".into(), canon: "ssh".into(), product: "OpenSSH".into(), version: "8.2".into() });
        f.credentials.push(Credential { target_id: 1, principal: "admin".into(), secret: "hunter2".into(), kind: "password".into(), port: Some(22), proto: Some("tcp".into()), service: Some("ssh".into()) });
        f.access_levels.push(AccessLevel { target_id: 1, principal: "admin".into(), level: "user".into(), port: Some(22), proto: Some("tcp".into()), service: Some("ssh".into()) });
        let g = FactGraph::from_facts(&f);
        generate_candidates(&g, "target:10.10.11.5", "access:10.10.11.5:admin:user", &HashSet::new(), 5, 10)
    }

    /// Headless, scripted walkthrough via ratatui's TestBackend (no real terminal needed —
    /// this is the standard way to test a TUI app without a live tty): pick candidate 2,
    /// edit its first step's ability, dispatch to the mock backend, confirm the edited
    /// value is what landed in the dispatch log, with no panic at any render.
    #[test]
    fn scripted_walkthrough_pick_edit_dispatch() {
        let candidates = fixture_candidates();
        assert_eq!(candidates.len(), 2);
        let mut app = App::new(candidates);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();

        let ui_state = UiState::default();
        let theme = Theme::dark();

        app.select_next();
        assert_eq!(app.selected, 1);
        terminal.draw(|f| draw(f, &app, &ui_state, &theme)).unwrap();

        app.start_edit();
        for c in "custom_ability".chars() {
            app.push_edit_char(c);
        }
        app.commit_edit().unwrap();
        terminal.draw(|f| draw(f, &app, &ui_state, &theme)).unwrap();

        app.dispatch_selected();
        terminal.draw(|f| draw(f, &app, &ui_state, &theme)).unwrap();

        assert_eq!(app.dispatch_log.len(), 1);
        assert_eq!(app.dispatch_log[0].ability, "custom_ability");
    }

    /// Resolving a real registered ability (not a hand-typed custom one) must produce a real
    /// built command line in the dispatch log's outcome, not just the mock echo this used to be.
    #[test]
    fn dispatch_resolves_a_real_backend_and_records_its_built_command() {
        let candidates = fixture_candidates();
        let mut app = App::new(candidates);
        app.start_edit();
        for c in "searchsploit_lookup".chars() {
            app.push_edit_char(c);
        }
        app.commit_edit().unwrap();

        // now that the ability resolves to a real registered backend, cycle to its one
        // declared field ("query") and set it, exercising the Mythic-style per-field editing
        // path, not just the ability-rename path.
        app.cycle_edit_target();
        app.start_edit();
        for c in "OpenSSH 8.2".chars() {
            app.push_edit_char(c);
        }
        app.commit_edit().unwrap();

        app.dispatch_selected();
        let last = app.dispatch_log.last().unwrap();
        assert_eq!(last.ability, "searchsploit_lookup");
        assert_eq!(last.outcome, "searchsploit --disable-colour OpenSSH 8.2");
    }

    /// An empty candidate list must never panic any App method — this is what main.rs relies on
    /// when the operator's chosen objective has no path to it yet.
    #[test]
    fn empty_candidates_never_panics() {
        let mut app = App::new(vec![]);
        app.select_next();
        app.select_prev();
        app.focus_next_step();
        app.focus_prev_step();
        app.cycle_edit_target();
        app.start_edit();
        assert!(!app.editing, "start_edit on an empty app must not enter edit mode");
        app.dispatch_selected();
        assert!(app.dispatch_log.is_empty());
    }
}
