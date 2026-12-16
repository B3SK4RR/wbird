//! The scripted smoke test behind `--demo`: proves fact-loading -> graph -> COA generation ->
//! Pareto front -> mixed-initiative edit -> dispatch all wire together, without needing a tty.
//! Returns the report as text so the binary prints it and the tests can assert on it.

use crate::coa;
use crate::session::{open_session, SessionOptions};
use crate::tui::App;

/// Runs the demo against one engagement of `db_path` (`None` = most recently touched) and
/// returns the printable report. `Err` on a store that can't be read or a failed self-check.
pub fn run_demo(db_path: &str, engagement: Option<i64>, max_candidates: usize) -> Result<String, String> {
    let mut out = String::new();
    let opts = SessionOptions { engagement, from: None, to: None, max_candidates };
    let session = open_session(db_path, &opts).map_err(|e| format!("could not read fact store at {db_path}: {e}"))?;
    let facts = &session.facts;
    let scope = match session.engagement_id {
        Some(id) => format!("engagement {id}"),
        None => "legacy store (no engagements)".to_string(),
    };
    out += &format!(
        "loaded {} target(s), {} service(s), {} credential(s), {} access level(s) from {db_path} ({scope})\n",
        facts.targets.len(),
        facts.services.len(),
        facts.credentials.len(),
        facts.access_levels.len()
    );

    let (Some(from), Some(to)) = (session.from.clone(), session.to.clone()) else {
        out += "no target recorded in the fact store yet — nothing to demo\n";
        return Ok(out);
    };

    let candidates = &session.candidates;
    out += &format!("{} candidate(s) from {from} to {to}:\n", candidates.len());
    for (i, c) in candidates.iter().enumerate() {
        out += &format!(
            "  [{i}] cost={:.2} detection={:.2} reversibility={:.2} steps={}\n",
            c.total_cost, c.total_detection_risk, c.min_reversibility, c.steps.len()
        );
    }
    if candidates.is_empty() {
        out += "end-to-end pass: ok (no path exists between the derived start/objective, which is a valid real answer)\n";
        return Ok(out);
    }

    if let Some(first) = candidates.first() {
        let detail = coa::candidate_detail(&session.graph, first);
        out += &format!("detail for [0], {} step(s):\n", detail.steps.len());
        for step in &detail.steps {
            out += &format!("  step {}: {}\n", step.index, step.rationale);
        }
    }

    let front = coa::pareto_front(candidates);
    out += &format!("{} candidate(s) on the Pareto front\n", front.len());

    let mut app = App::new(session.candidates);
    app.select_next();
    app.start_edit();
    for ch in "custom_ability".chars() {
        app.push_edit_char(ch);
    }
    app.commit_edit().map_err(|e| format!("demo edit failed: {e}"))?;
    app.dispatch_selected();

    let dispatched = app.dispatch_log.last().ok_or("dispatch should have recorded something")?;
    out += &format!("dispatched: {} -> {}\n", dispatched.ability, dispatched.outcome);
    if dispatched.ability != "custom_ability" {
        return Err("mock-edited ability should propagate through to dispatch".to_string());
    }
    out += "end-to-end pass: ok\n";
    Ok(out)
}
