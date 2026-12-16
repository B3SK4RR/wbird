use std::collections::{HashSet};
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;

use crate::graph::model::FactGraph;
use crate::coa::candidate::{Operation, OperationStep};
use crate::coa::risk_table::edge_risk;

/// Enumerates simple (loopless) paths from `from` to `to`, up to `max_depth` edges, skipping any
/// node id in `out_of_scope` entirely — even when it would be the cheapest route. Returns up to
/// `k` candidates as Operations, sorted by total_cost ascending.
pub fn generate_candidates(
    g: &FactGraph,
    from: &str,
    to: &str,
    out_of_scope: &HashSet<String>,
    max_depth: usize,
    k: usize,
) -> Vec<Operation> {
    let Some(start) = g.node_index(from) else { return vec![] };
    let Some(goal) = g.node_index(to) else { return vec![] };
    let mut results: Vec<Operation> = vec![];
    let mut visited: HashSet<NodeIndex> = HashSet::new();
    let mut path: Vec<OperationStep> = vec![];
    let search = Search { g, goal, out_of_scope };
    dfs(&search, start, max_depth, &mut visited, &mut path, &mut results);
    results.sort_by(|a, b| a.total_cost.partial_cmp(&b.total_cost).unwrap());
    results.truncate(k);
    results
}

/// The read-only inputs of one enumeration, shared by every recursive call of `dfs`.
struct Search<'a> {
    g: &'a FactGraph,
    goal: NodeIndex,
    out_of_scope: &'a HashSet<String>,
}

fn dfs(
    search: &Search,
    current: NodeIndex,
    depth_left: usize,
    visited: &mut HashSet<NodeIndex>,
    path: &mut Vec<OperationStep>,
    results: &mut Vec<Operation>,
) {
    let g = search.g;
    if current == search.goal && !path.is_empty() {
        results.push(Operation::from_steps(path.clone()));
        return;
    }
    if depth_left == 0 {
        return;
    }
    visited.insert(current);
    for edge in g.graph.edges(current) {
        let next = edge.target();
        let next_data = &g.graph[next];
        if search.out_of_scope.contains(&next_data.id) || visited.contains(&next) {
            continue;
        }
        let from_data = &g.graph[current];
        let (detection_risk, reversibility, blast_radius) = edge_risk(&edge.weight().ability);
        path.push(OperationStep {
            from: from_data.id.clone(),
            to: next_data.id.clone(),
            ability: edge.weight().ability.clone(),
            cost: edge.weight().cost,
            detection_risk,
            reversibility,
            blast_radius,
            params: crate::backends::AbilityParams::new(),
        });
        dfs(search, next, depth_left - 1, visited, path, results);
        path.pop();
    }
    visited.remove(&current);
}

/// Keeps only non-dominated candidates: drops any Operation where another has total_cost <=,
/// total_detection_risk <=, min_reversibility >=, with at least one strict inequality.
pub fn pareto_front(candidates: &[Operation]) -> Vec<Operation> {
    candidates
        .iter()
        .filter(|a| {
            !candidates.iter().any(|b| {
                b.total_cost <= a.total_cost
                    && b.total_detection_risk <= a.total_detection_risk
                    && b.min_reversibility >= a.min_reversibility
                    && (b.total_cost < a.total_cost
                        || b.total_detection_risk < a.total_detection_risk
                        || b.min_reversibility > a.min_reversibility)
            })
        })
        .cloned()
        .collect()
}

/// The (from,to,ability) edges every candidate has to cross — empty if fewer than 2 candidates.
pub fn choke_points(candidates: &[Operation]) -> Vec<(String, String, String)> {
    if candidates.len() < 2 {
        return vec![];
    }
    let first = &candidates[0];
    first
        .steps
        .iter()
        .filter(|s| {
            candidates[1..].iter().all(|c| {
                c.steps.iter().any(|t| t.from == s.from && t.to == s.to && t.ability == s.ability)
            })
        })
        .map(|s| (s.from.clone(), s.to.clone(), s.ability.clone()))
        .collect()
}

/// v1 "derivation": the human-readable label the fact graph already carries for a node (built
/// from the literal Amban row that produced it) — not a full Datalog derivation engine, just
/// enough for an operator to see why a node exists.
pub fn derivation(g: &FactGraph, node_id: &str) -> Option<String> {
    g.node_index(node_id).map(|i| g.graph[i].label.clone())
}

/// Where a step's detection-risk and reversibility numbers came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskSource {
    /// The ability resolves to a registered backend, which declared these numbers itself.
    Backend,
    /// A synthetic edge that only restates an already-observed fact (`has_service`,
    /// `has_credential`, ...), scored from the generic bucket in `risk_table::edge_risk`.
    GenericBucket,
}

/// Everything a detail view needs to explain one step of a candidate, not just its numbers.
#[derive(Debug, Clone, PartialEq)]
pub struct StepDetail {
    pub index: usize,
    pub from: String,
    pub to: String,
    pub ability: String,
    /// The registered backend's display name, when `ability` resolves to one.
    pub backend_name: Option<&'static str>,
    pub risk_source: RiskSource,
    /// Operator-editable fields the backend declares, empty for a generic-bucket edge.
    pub editable_fields: Vec<&'static str>,
    pub cost: f64,
    pub detection_risk: f64,
    pub reversibility: f64,
    pub blast_radius: f64,
    /// Fact label of the `from` node (`derivation`), when the node exists in the graph.
    pub from_derivation: Option<String>,
    /// Fact label of the `to` node (`derivation`), when the node exists in the graph.
    pub to_derivation: Option<String>,
    /// The step's current parameters (after any operator edits).
    pub params: crate::backends::AbilityParams,
    /// One readable sentence: where the step starts, what it does, and why its numbers are what
    /// they are. Built from the same fields above, so the text never disagrees with them.
    pub rationale: String,
}

/// The full explanation for one candidate: its totals, plus a [`StepDetail`] per step.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateDetail {
    pub total_cost: f64,
    pub total_detection_risk: f64,
    pub min_reversibility: f64,
    pub total_blast_radius: f64,
    pub steps: Vec<StepDetail>,
}

/// Full rationale for one candidate, built from the graph's own node labels and the backend
/// registry. Pure: it reads `g` and `candidate` and changes neither.
pub fn candidate_detail(g: &FactGraph, candidate: &Operation) -> CandidateDetail {
    CandidateDetail {
        total_cost: candidate.total_cost,
        total_detection_risk: candidate.total_detection_risk,
        min_reversibility: candidate.min_reversibility,
        total_blast_radius: candidate.total_blast_radius,
        steps: (0..candidate.steps.len()).filter_map(|i| step_detail(g, candidate, i)).collect(),
    }
}

/// Full rationale for one step of a candidate. `None` if `index` is past the last step.
pub fn step_detail(g: &FactGraph, candidate: &Operation, index: usize) -> Option<StepDetail> {
    let step = candidate.steps.get(index)?;
    let backend = crate::backends::find(&step.ability);
    let (risk_source, backend_name, editable_fields) = match &backend {
        Some(b) => (RiskSource::Backend, Some(b.name()), b.editable_fields().to_vec()),
        None => (RiskSource::GenericBucket, None, vec![]),
    };
    let from_derivation = derivation(g, &step.from);
    let to_derivation = derivation(g, &step.to);
    let from_text = from_derivation.clone().unwrap_or_else(|| step.from.clone());
    let to_text = to_derivation.clone().unwrap_or_else(|| step.to.clone());
    let via = match backend_name {
        Some(name) => format!("{} ({name})", step.ability),
        None => format!("{} (an observed-fact edge, not a backend)", step.ability),
    };
    let basis = match risk_source {
        RiskSource::Backend => "the backend's own declared risk score",
        RiskSource::GenericBucket => "the generic bucket for an observed-fact edge",
    };
    let rationale = format!(
        "from {from_text} to {to_text} via {via}; detection risk {:.2}, reversibility {:.2} and blast radius {:.2} come from {basis}; step cost {:.2}",
        step.detection_risk, step.reversibility, step.blast_radius, step.cost
    );
    Some(StepDetail {
        index,
        from: step.from.clone(),
        to: step.to.clone(),
        ability: step.ability.clone(),
        backend_name,
        risk_source,
        editable_fields,
        cost: step.cost,
        detection_risk: step.detection_risk,
        reversibility: step.reversibility,
        blast_radius: step.blast_radius,
        from_derivation,
        to_derivation,
        params: step.params.clone(),
        rationale,
    })
}
