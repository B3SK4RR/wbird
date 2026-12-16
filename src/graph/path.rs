/// Cheapest path by summed edge cost, using petgraph::algo::astar with a zero heuristic
/// (so it behaves as plain Dijkstra). Returns None if either id is missing or unreachable.
pub fn shortest_path(g: &crate::graph::model::FactGraph, from_id: &str, to_id: &str) -> Option<(f64, Vec<String>)> {
    let from = g.node_index(from_id)?;
    let to = g.node_index(to_id)?;
    let (cost, path) = petgraph::algo::astar(&g.graph, from, |n| n == to, |e| e.weight().cost, |_| 0.0)?;
    Some((cost, path.into_iter().map(|i| g.graph[i].id.clone()).collect()))
}
