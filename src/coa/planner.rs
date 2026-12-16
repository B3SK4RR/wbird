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
    dfs(g, start, goal, out_of_scope, max_depth, &mut visited, &mut path, &mut results);
    results.sort_by(|a, b| a.total_cost.partial_cmp(&b.total_cost).unwrap());
    results.truncate(k);
    results
}

fn dfs(
    g: &FactGraph,
    current: NodeIndex,
    goal: NodeIndex,
    out_of_scope: &HashSet<String>,
    depth_left: usize,
    visited: &mut HashSet<NodeIndex>,
    path: &mut Vec<OperationStep>,
    results: &mut Vec<Operation>,
) {
    if current == goal && !path.is_empty() {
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
        if out_of_scope.contains(&next_data.id) || visited.contains(&next) {
            continue;
        }
        let from_data = &g.graph[current];
        let (detection_risk, reversibility) = edge_risk(&edge.weight().ability);
        path.push(OperationStep {
            from: from_data.id.clone(),
            to: next_data.id.clone(),
            ability: edge.weight().ability.clone(),
            cost: edge.weight().cost,
            detection_risk,
            reversibility,
            params: crate::backends::AbilityParams::new(),
        });
        dfs(g, next, goal, out_of_scope, depth_left - 1, visited, path, results);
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
