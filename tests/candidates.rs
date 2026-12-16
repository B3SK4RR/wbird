//! Configurable candidate cap: the old hardcoded k=10 truncated real results. These tests seed a
//! store whose correct candidate count is known in advance (135), then check that the cap, not a
//! literal, decides how many come back.

mod support;

use support::*;
use wbird::{candidate_detail, generate_candidates, open_session, step_detail, RiskSource, SessionOptions};

const HOST: &str = "10.10.11.77";

/// One engagement with one bare target and two open services. Its default objective is the
/// hypothetical escalation node, reached in two stages:
/// - 27 pre-access paths from the target to stabilized access: 4 phishing x 3 payload (12), plus
///   5 service-exploit routes x 3 payload (15). The 5 are ssh (metasploit, searchsploit) and http
///   (metasploit, searchsploit, nuclei).
/// - 5 access-to-escalation routes from there: 1 direct pivot (ligolo), plus
///   2 access-to-loot abilities (secretsdump, netexec) x 2 loot-to-escalation abilities
///   (hashcat, bloodhound) = 4.
///
/// 27 x 5 = 135 total simple paths, each at most 5 edges (MAX_DEPTH), so none are cut by depth.
fn bare_two_service_store(db: &ScratchDb) {
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "bare", 10);
    seed_bare_two_service_target(&conn, 1, HOST);
}

#[test]
fn ten_is_no_longer_the_ceiling() {
    let db = ScratchDb::new("cap-ceiling");
    bare_two_service_store(&db);

    let capped = open_session(db.path_str(), &SessionOptions { max_candidates: 10, ..Default::default() }).unwrap();
    assert_eq!(capped.candidates.len(), 10, "a cap of 10 must still truncate to 10");

    let raised = open_session(db.path_str(), &SessionOptions { max_candidates: 200, ..Default::default() }).unwrap();
    assert_eq!(raised.candidates.len(), 135, "raising the cap past the real total must return every candidate that exists (>10)");
    assert!(raised.candidates.len() > 10);
}

#[test]
fn an_uncapped_run_returns_every_candidate() {
    let db = ScratchDb::new("cap-all");
    bare_two_service_store(&db);
    let all = open_session(db.path_str(), &SessionOptions { max_candidates: usize::MAX, ..Default::default() }).unwrap();
    assert_eq!(all.candidates.len(), 135);
}

#[test]
fn the_cap_keeps_the_cheapest_candidates() {
    let db = ScratchDb::new("cap-cheapest");
    bare_two_service_store(&db);
    let all = open_session(db.path_str(), &SessionOptions { max_candidates: usize::MAX, ..Default::default() }).unwrap();
    let capped = open_session(db.path_str(), &SessionOptions { max_candidates: 3, ..Default::default() }).unwrap();
    assert_eq!(capped.candidates.len(), 3);
    for (a, b) in capped.candidates.iter().zip(all.candidates.iter()) {
        assert_eq!(a, b, "truncation must keep the sorted prefix, not an arbitrary subset");
    }
}

#[test]
fn generate_candidates_takes_k_as_its_result_cap() {
    let db = ScratchDb::new("cap-direct");
    bare_two_service_store(&db);
    let s = open_session(db.path_str(), &SessionOptions { max_candidates: usize::MAX, ..Default::default() }).unwrap();
    let from = s.from.clone().unwrap();
    let to = s.to.clone().unwrap();
    let none = std::collections::HashSet::new();
    assert_eq!(generate_candidates(&s.graph, &from, &to, &none, 5, 10).len(), 10);
    assert_eq!(generate_candidates(&s.graph, &from, &to, &none, 5, 200).len(), 135);
}

#[test]
fn candidate_detail_explains_every_step_of_a_real_candidate() {
    let db = ScratchDb::new("detail");
    bare_two_service_store(&db);
    let s = open_session(db.path_str(), &SessionOptions { max_candidates: usize::MAX, ..Default::default() }).unwrap();
    let first = s.candidates.first().unwrap();

    let detail = candidate_detail(&s.graph, first);
    assert_eq!(detail.steps.len(), first.steps.len());
    assert!((detail.total_cost - first.total_cost).abs() < 1e-9);
    assert!((detail.total_detection_risk - first.total_detection_risk).abs() < 1e-9);
    assert!((detail.min_reversibility - first.min_reversibility).abs() < 1e-9);

    // Every step names where it starts and ends, and says where its numbers came from.
    for step in &detail.steps {
        assert!(!step.rationale.is_empty());
        assert!(step.rationale.contains(&step.ability), "rationale must name the ability: {}", step.rationale);
        assert!(step.rationale.contains(&format!("{:.2}", step.detection_risk)));
    }

    // The first step of a candidate starts at the target node, whose fact label is the host.
    assert_eq!(detail.steps[0].from_derivation.as_deref(), Some(HOST));
    assert!(step_detail(&s.graph, first, first.steps.len()).is_none(), "out-of-range step must be None");
}

#[test]
fn candidate_detail_tells_backend_steps_from_observed_fact_steps() {
    let db = ScratchDb::new("detail-source");
    bare_two_service_store(&db);
    let s = open_session(db.path_str(), &SessionOptions { max_candidates: usize::MAX, ..Default::default() }).unwrap();
    let phish = s.candidates.iter().find(|c| c.steps[0].ability == "evilginx2_launch").unwrap();

    let step = step_detail(&s.graph, phish, 0).unwrap();
    assert_eq!(step.risk_source, RiskSource::Backend);
    assert_eq!(step.backend_name, Some("evilginx2"));
    // evilginx2's own declared risk, not a generic bucket value.
    assert!((step.detection_risk - 0.4).abs() < 1e-9);
    assert!(step.rationale.contains("backend's own declared risk"));
}

#[test]
fn derivation_labels_come_from_the_selected_engagement() {
    let db = ScratchDb::new("detail-labels");
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "one", 1);
    let t = add_target(&conn, 1, HOST);
    add_open_service(&conn, t, 22, "tcp", "ssh");
    add_credential(&conn, t, "root", "toor", 22, "ssh");
    drop(conn);

    let s = open_session(db.path_str(), &SessionOptions::default()).unwrap();
    let cred_node = format!("cred:{HOST}:root:toor");
    assert_eq!(wbird::derivation(&s.graph, &cred_node).as_deref(), Some("root (password)"));
}

/// The lib/bin split must not break the TUI: a session loaded from a real scoped store feeds the
/// App and renders through ratatui's TestBackend, showing the candidate count for that engagement.
#[test]
fn a_loaded_session_feeds_the_tui_renderer() {
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use wbird::tui::{draw, App, Theme, UiState};

    let db = ScratchDb::new("tui-render");
    bare_two_service_store(&db);
    let s = open_session(db.path_str(), &SessionOptions::default()).unwrap();
    // The real total is 135, past the default cap of 50, so the default session truncates to 50.
    assert_eq!(s.candidates.len(), 50, "default cap of 50 must truncate the real 135 total to 50");

    let app = App::new(s.candidates);
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal.draw(|f| draw(f, &app, &UiState::default(), &Theme::dark())).unwrap();
    let rendered: String = terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect();
    assert!(rendered.contains("candidates  1/50"), "title must show the engagement's real (capped) count");
}
