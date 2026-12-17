//! One loaded view of an engagement: its facts, the attack graph built from them, the chosen
//! start/objective, and the candidate chains toward that objective. Everything the TUI, the
//! `--demo` run, and a future GUI need before they can show anything, with no terminal code.

use std::collections::HashSet;

use crate::coa::{self, Operation};
use crate::graph::{self, FactGraph, FactSet};

/// How many candidate chains to keep when the operator doesn't pass `--max-candidates`.
pub const DEFAULT_MAX_CANDIDATES: usize = 50;

/// Maximum edges in one candidate chain. Not operator-tunable yet.
pub const MAX_DEPTH: usize = 5;

/// What to load and how to build candidates from it.
#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// Engagement to load. `None` selects the most recently touched one.
    pub engagement: Option<i64>,
    /// Overrides the derived start node. `None` uses [`default_objective`].
    pub from: Option<String>,
    /// Overrides the derived objective node. `None` uses [`default_objective`].
    pub to: Option<String>,
    /// Maximum number of candidates returned (`usize::MAX` for no cap).
    pub max_candidates: usize,
}

impl Default for SessionOptions {
    fn default() -> Self {
        SessionOptions { engagement: None, from: None, to: None, max_candidates: DEFAULT_MAX_CANDIDATES }
    }
}

pub struct Session {
    pub db_path: String,
    /// The engagement actually loaded. `None` only for a legacy or empty store.
    pub engagement_id: Option<i64>,
    pub facts: FactSet,
    pub graph: FactGraph,
    pub from: Option<String>,
    pub to: Option<String>,
    pub candidates: Vec<Operation>,
}

/// Loads one engagement from `db_path`, builds its graph, and generates candidates from the
/// start to the objective (overrides in `opts`, otherwise [`default_objective`]).
pub fn open_session(db_path: &str, opts: &SessionOptions) -> Result<Session, String> {
    let facts = graph::load_engagement_from_sqlite(db_path, opts.engagement)?;
    let engagement_id = facts.engagement_id;
    let g = FactGraph::from_facts(&facts);

    let (default_from, default_to) = default_objective(&facts);
    let from = opts.from.clone().or(default_from);
    let to = opts.to.clone().or(default_to);

    let candidates = match (&from, &to) {
        (Some(f), Some(t)) => coa::generate_candidates(&g, f, t, &HashSet::new(), MAX_DEPTH, opts.max_candidates),
        _ => vec![],
    };

    Ok(Session { db_path: db_path.to_string(), engagement_id, facts, graph: g, from, to, candidates })
}

/// Picks a default start/objective when the operator didn't pass `--from`/`--to`: start at the
/// first target, aim at the first recorded access-level fact (an actual "got admin" objective),
/// falling back to the first credential fact if there's no access level yet. Returns None for
/// either end if the fact store has nothing to anchor on — the caller shows candidates as empty
/// rather than guessing a node id that doesn't exist.
pub fn default_objective(facts: &FactSet) -> (Option<String>, Option<String>) {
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
        })
        // No real win recorded yet (no credential, no access-level fact) — common for a
        // recon-only hunt that only found open services, or found nothing at all. Rather than
        // leaving the operator with no objective and therefore no candidates whatsoever,
        // fall back to the graph's own deepest hypothetical node — "escalation / lateral
        // movement" — for the first target. model::add_hypothetical_edges builds that node, and
        // routes into it (through stabilized access, and on into post-access credential loot and
        // lateral movement) unconditionally for every target — even one with zero discovered
        // services — so a path always exists and wbird shows the full proposed kill-chain, not
        // just the first foothold.
        .or_else(|| facts.targets.first().map(|t| format!("hypothetical:escalation:{}", t.host)));
    (from, to)
}

#[cfg(test)]
mod default_objective_tests {
    use super::default_objective;
    use crate::graph::{AccessLevel, Credential, FactSet, Target};

    /// The actual bug this closes: a recon-only hunt (open services found, but no credential
    /// or access-level fact yet — the common case right after a fresh Amban run) used to leave
    /// `to` as `None`, so wbird showed no objective and therefore no candidates at all, even
    /// though the graph (see model::add_hypothetical_edges, exercised by
    /// graph::tests::bare_target_still_yields_real_backend_scored_candidates) can always chain
    /// from a bare target through a hypothetical route. default_objective must now fall back to
    /// the deepest hypothetical node — escalation — so the operator gets the full proposed
    /// kill-chain, not just a foothold.
    #[test]
    fn falls_back_to_hypothetical_escalation_when_no_creds_or_access_facts() {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.99".into(), authorized_at: Some(1) });
        let (from, to) = default_objective(&f);
        assert_eq!(from, Some("target:10.10.11.99".to_string()));
        assert_eq!(to, Some("hypothetical:escalation:10.10.11.99".to_string()));
    }

    /// A real access-level fact still wins outright — the fallback must never shadow an actual
    /// recorded win.
    #[test]
    fn prefers_real_access_level_fact_over_hypothetical_fallback() {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.5".into(), authorized_at: Some(1) });
        f.access_levels.push(AccessLevel {
            target_id: 1,
            principal: "admin".into(),
            level: "user".into(),
            port: Some(22),
            proto: Some("tcp".into()),
            service: Some("ssh".into()),
        });
        let (_, to) = default_objective(&f);
        assert_eq!(to, Some("access:10.10.11.5:admin:user".to_string()));
    }

    /// A real credential fact still wins over the hypothetical fallback (just ranked below an
    /// access-level fact, per the existing precedence).
    #[test]
    fn prefers_real_credential_fact_over_hypothetical_fallback() {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.5".into(), authorized_at: Some(1) });
        f.credentials.push(Credential {
            target_id: 1,
            principal: "admin".into(),
            secret: "hunter2".into(),
            kind: "password".into(),
            port: Some(22),
            proto: Some("tcp".into()),
            service: Some("ssh".into()),
        });
        let (_, to) = default_objective(&f);
        assert_eq!(to, Some("cred:10.10.11.5:admin:hunter2".to_string()));
    }

    /// A genuinely empty fact store (no target recorded at all) must still resolve to
    /// (None, None) — there is really nothing to chain toward, not even a hypothetical.
    #[test]
    fn empty_fact_store_yields_no_objective() {
        let f = FactSet::default();
        assert_eq!(default_objective(&f), (None, None));
    }
}
