pub mod app;
pub mod ui;

pub use app::{App, Dispatched};
pub use ui::draw;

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
        f.targets.push(Target { id: 1, host: "10.10.11.5".into() });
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

        app.select_next();
        assert_eq!(app.selected, 1);
        terminal.draw(|f| draw(f, &app)).unwrap();

        app.start_edit();
        for c in "custom_ability".chars() {
            app.push_edit_char(c);
        }
        app.commit_edit().unwrap();
        terminal.draw(|f| draw(f, &app)).unwrap();

        app.dispatch_selected();
        terminal.draw(|f| draw(f, &app)).unwrap();

        assert_eq!(app.dispatch_log.len(), 1);
        assert_eq!(app.dispatch_log[0].ability, "custom_ability");
    }
}
