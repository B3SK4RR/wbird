//! wbird: a COA (course-of-action) generator over Amban's fact store.
//! wbird never re-scans anything itself — it only reads Amban's existing SQLite fact store.
mod graph;
mod backends;
mod coa;
mod tui;

use std::collections::HashSet;

fn main() {
    let db_path = std::env::args().nth(1).unwrap_or_else(|| "fixtures/sample.db".to_string());

    let facts = graph::load_from_sqlite(&db_path).unwrap_or_else(|e| {
        eprintln!("could not read fact store at {db_path}: {e}");
        std::process::exit(1);
    });
    println!(
        "loaded {} target(s), {} service(s), {} credential(s), {} access level(s) from {db_path}",
        facts.targets.len(),
        facts.services.len(),
        facts.credentials.len(),
        facts.access_levels.len()
    );

    let g = graph::FactGraph::from_facts(&facts);

    let from = "target:10.10.11.5";
    let to = "access:10.10.11.5:admin:user";
    let candidates = coa::generate_candidates(&g, from, to, &HashSet::new(), 5, 10);
    println!("{} candidate(s) from {from} to {to}:", candidates.len());
    for (i, c) in candidates.iter().enumerate() {
        println!(
            "  [{i}] cost={:.2} detection={:.2} reversibility={:.2} steps={}",
            c.total_cost,
            c.total_detection_risk,
            c.min_reversibility,
            c.steps.len()
        );
    }

    let front = coa::pareto_front(&candidates);
    println!("{} candidate(s) on the Pareto front", front.len());

    let mut app = tui::App::new(candidates);
    app.select_next();
    app.start_edit();
    for ch in "custom_ability".chars() {
        app.push_edit_char(ch);
    }
    app.commit_edit().expect("edit should succeed");
    app.dispatch_selected();

    let dispatched = app.dispatch_log.last().expect("dispatch should have recorded something");
    println!("dispatched (mock): {}", dispatched.ability);
    assert_eq!(dispatched.ability, "custom_ability", "mock backend should receive the edited value");
    println!("end-to-end pass: ok");
}
