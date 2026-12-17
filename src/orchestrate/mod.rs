//! The acting layer: an autonomous orchestration loop over the planner. Each pass loads the fact
//! store, plans candidates, picks the best next action that is *both* auto-resolvable from the
//! facts and inside the safety policy, runs it through an [`Executor`], parses the result back into
//! facts (via [`crate::writeback`]), and re-plans. It stops at a fixpoint (nothing new fireable),
//! at the iteration budget, or when the only remaining actions need an operator — which it reports.
//!
//! This is the difference between a planner (proposes, waits for a human to fire each step) and an
//! orchestrator (decides and acts, human on the loop). The policy is conservative by default: only
//! low-detection, fully-reversible, small-blast actions in the allowed categories are auto-fired,
//! only against hosts the store still marks authorized. Everything else is surfaced as a blocked
//! action for the operator, never run.

use std::collections::HashSet;
use std::time::Duration;

use crate::backends;
use crate::session::{open_session, SessionOptions};
use crate::writeback::{parse_output, record_facts};

mod exec;
pub use exec::ProcessExecutor;

/// Captured result of running one command. A lib-level mirror of the GUI's `RunResult`, so the
/// orchestrator never depends on the GUI crate.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    /// Process exit code, or `None` when it was killed / never started.
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub secs: f64,
}

impl RunOutcome {
    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0)
    }
}

/// Runs one argv and returns what it produced. The real impl ([`ProcessExecutor`]) spawns a
/// process; tests pass a mock, so the loop is exercised with no network or tools.
pub trait Executor {
    fn run(&self, argv: &[String], timeout: Duration) -> RunOutcome;
}

/// The guardrails on what the loop may auto-fire. The defaults are the recon tier: quiet,
/// reversible, low-blast, authorized-only. Anything outside this is an operator decision.
#[derive(Debug, Clone)]
pub struct SafetyPolicy {
    pub max_detection_risk: f64,
    pub min_reversibility: f64,
    pub max_blast_radius: f64,
    /// Only auto-fire abilities whose backend category is in here. Empty means "any category".
    pub allow_categories: Vec<String>,
    /// Refuse to fire against a host the store does not currently mark authorized.
    pub require_authorized: bool,
    /// Hard cap on loop passes, so the orchestrator always terminates.
    pub max_iterations: usize,
    pub timeout: Duration,
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        SafetyPolicy {
            // searchsploit (0.0) and nuclei (0.4) clear this; metasploit (0.7) and other intrusive
            // tools do not, so they queue for the operator.
            max_detection_risk: 0.45,
            min_reversibility: 1.0,
            max_blast_radius: 0.3,
            allow_categories: vec!["vuln-scan".to_string()],
            require_authorized: true,
            max_iterations: 40,
            timeout: Duration::from_secs(120),
        }
    }
}

/// One action the loop actually ran.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionRecord {
    pub ability: String,
    pub host: String,
    pub command: String,
    pub exit_code: Option<i32>,
    pub facts_recorded: usize,
    pub note: String,
}

/// An action the loop declined to auto-fire, with the reason — the operator's queue.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockedAction {
    pub ability: String,
    pub host: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StopReason {
    /// No new auto-fireable action remained; the safe frontier is drained.
    Fixpoint,
    /// Hit the iteration budget.
    MaxIterations,
    /// There was never anything to auto-fire (nothing in policy, or an empty store).
    NothingFireable,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub actions: Vec<ActionRecord>,
    /// The operator's queue at the point the loop stopped (deduplicated).
    pub blocked: Vec<BlockedAction>,
    pub stop: StopReason,
    pub iterations: usize,
}

/// A candidate next-action considered in one pass.
struct Frontier {
    ability: String,
    host: String,
    from: String,
    detection: f64,
}

/// Runs the orchestration loop against the store at `db_path`. Pure coordination: all process
/// execution goes through `exec`, all fact writing through `crate::writeback`.
pub fn orchestrate(db_path: &str, engagement: Option<i64>, policy: &SafetyPolicy, exec: &dyn Executor) -> Result<Report, String> {
    let mut actions: Vec<ActionRecord> = vec![];
    let mut blocked: Vec<BlockedAction> = vec![];
    // (ability, host, command) already fired — stops the loop re-running an identical action.
    let mut fired: HashSet<(String, String, String)> = HashSet::new();

    for iter in 0..policy.max_iterations {
        let sess = open_session(
            db_path,
            &SessionOptions { engagement, from: None, to: None, max_candidates: 200 },
        )?;
        let Some(eng) = sess.engagement_id else {
            return Ok(Report { actions, blocked, stop: StopReason::NothingFireable, iterations: iter });
        };

        // Gather every immediately-actionable frontier action: the first step of each candidate
        // whose ability is a real backend and whose `from` is an observed node (not hypothetical),
        // so its preconditions already hold.
        let mut seen: HashSet<(String, String)> = HashSet::new();
        let mut pending: Vec<Frontier> = vec![];
        blocked.clear();
        for cand in &sess.candidates {
            let Some(step) = cand.steps.iter().find(|s| backends::find(&s.ability).is_some() && !s.from.starts_with("hypothetical:")) else {
                continue;
            };
            let Some(host) = node_host(&step.from) else { continue };
            if !seen.insert((step.ability.clone(), step.from.clone())) {
                continue;
            }
            let backend = backends::find(&step.ability).expect("filtered to Some above");
            // Category gate.
            if !policy.allow_categories.is_empty() && !policy.allow_categories.iter().any(|c| c == backend.category()) {
                push_blocked(&mut blocked, &step.ability, &host, &format!("category '{}' is not auto-fired — operator approval", backend.category()));
                continue;
            }
            // Risk gate.
            let r = backend.risk();
            if r.detection_risk > policy.max_detection_risk || r.reversibility < policy.min_reversibility || r.blast_radius > policy.max_blast_radius {
                push_blocked(&mut blocked, &step.ability, &host, "risk above policy — operator approval");
                continue;
            }
            // Authorization gate.
            if policy.require_authorized && !matches!(host_authorized(db_path, eng, &host), Ok(true)) {
                push_blocked(&mut blocked, &step.ability, &host, "host not authorized in the store");
                continue;
            }
            // Precondition resolution: can the command be built from facts alone?
            let params = crate::coa::default_params_for(&sess.graph, &step.ability, &step.from);
            let command = match backend.build_command(&params) {
                Ok(c) => c,
                Err(e) => {
                    // e is "missing required param: X" — a precondition the facts don't satisfy.
                    push_blocked(&mut blocked, &step.ability, &host, &e);
                    continue;
                }
            };
            if fired.contains(&(step.ability.clone(), host.clone(), command.clone())) {
                continue; // already run this exact action in an earlier pass
            }
            pending.push(Frontier { ability: step.ability.clone(), host, from: step.from.clone(), detection: r.detection_risk });
        }

        // Pick the quietest action (lowest detection), stable by ability for determinism.
        pending.sort_by(|a, b| a.detection.partial_cmp(&b.detection).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.ability.cmp(&b.ability)));
        let Some(next) = pending.into_iter().next() else {
            let stop = if actions.is_empty() { StopReason::NothingFireable } else { StopReason::Fixpoint };
            return Ok(Report { actions, blocked, stop, iterations: iter });
        };

        // Build and run it.
        let params = crate::coa::default_params_for(&sess.graph, &next.ability, &next.from);
        let command = backends::find(&next.ability).expect("ability resolved").build_command(&params).expect("command built above");
        let argv = match safe_argv(&command) {
            Ok(a) => a,
            Err(why) => {
                push_blocked(&mut blocked, &next.ability, &next.host, &why);
                fired.insert((next.ability.clone(), next.host.clone(), command.clone()));
                continue;
            }
        };
        let outcome = exec.run(&argv, policy.timeout);
        fired.insert((next.ability.clone(), next.host.clone(), command.clone()));

        let (facts_recorded, note) = ingest(db_path, eng, &next, &argv, &command, &outcome);
        actions.push(ActionRecord {
            ability: next.ability,
            host: next.host,
            command,
            exit_code: outcome.exit_code,
            facts_recorded,
            note,
        });
    }

    Ok(Report { actions, blocked, stop: StopReason::MaxIterations, iterations: policy.max_iterations })
}

/// Parses a finished action's output and writes any recognized facts. Returns `(count, note)`.
fn ingest(db_path: &str, eng: i64, next: &Frontier, argv: &[String], _command: &str, outcome: &RunOutcome) -> (usize, String) {
    if !outcome.succeeded() {
        return (0, format!("exited {} — nothing recorded", outcome.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "killed".into())));
    }
    let Some(parsed) = parse_output(&next.ability, argv, &outcome.stdout) else {
        return (0, "fired; this backend has no output parser, so the loop assumes it worked".to_string());
    };
    if parsed.facts.is_empty() {
        return (0, format!("fired; no new fact recognized ({})", parsed.note));
    }
    // searchsploit names no host; attach to the step's host.
    let host = if parsed.host.is_empty() { next.host.clone() } else { parsed.host.clone() };
    let evidence = format!("wbird orchestrate: {} on {host}", next.ability);
    match record_facts(db_path, eng, &host, &next.ability, &parsed.facts, &evidence, now_secs()) {
        Ok(rows) => (rows.len(), format!("recorded {} new fact(s)", rows.len())),
        Err(e) => (0, format!("fired, but the store write failed: {e}")),
    }
}

fn push_blocked(blocked: &mut Vec<BlockedAction>, ability: &str, host: &str, reason: &str) {
    let b = BlockedAction { ability: ability.to_string(), host: host.to_string(), reason: reason.to_string() };
    if !blocked.contains(&b) {
        blocked.push(b);
    }
}

/// Thin wrapper so tests can stub authorization without a store.
fn host_authorized(db_path: &str, eng: i64, host: &str) -> Result<bool, String> {
    crate::graph::facts::host_authorized_now(db_path, eng, host)
}

/// The host a planner node refers to (`target:`, `service:`, `hypothetical:<tier>:`). A `service:`
/// id is split from the right so an IPv6 host stays intact.
fn node_host(id: &str) -> Option<String> {
    if let Some(h) = id.strip_prefix("target:") {
        return (!h.is_empty()).then(|| h.to_string());
    }
    if let Some(rest) = id.strip_prefix("service:") {
        let mut p = rest.rsplitn(3, ':');
        let _proto = p.next()?;
        let _port = p.next()?;
        let host = p.next()?;
        return (!host.is_empty()).then(|| host.to_string());
    }
    if let Some(rest) = id.strip_prefix("hypothetical:") {
        let (_tier, host) = rest.split_once(':')?;
        return (!host.is_empty()).then(|| host.to_string());
    }
    None
}

/// Splits a built command into argv for direct (no-shell) execution, refusing anything that would
/// need a shell. The orchestrator never runs a command through a shell, so a metacharacter means
/// the command isn't safe to run as plain argv and the action is reported, not run.
fn safe_argv(command: &str) -> Result<Vec<String>, String> {
    const META: &[char] = &['|', '&', ';', '<', '>', '$', '`', '(', ')', '{', '}', '*', '?', '\\', '"', '\''];
    if command.contains(META) {
        return Err("command contains shell metacharacters; not auto-run".to_string());
    }
    let argv: Vec<String> = command.split_whitespace().map(str::to_string).collect();
    if argv.is_empty() {
        return Err("empty command".to_string());
    }
    Ok(argv)
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests;
