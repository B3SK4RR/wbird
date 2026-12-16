use crate::graph::model::{FactGraph, NodeKind};
use crate::graph::path::shortest_path;

pub enum QueryResult {
    Path { cost: f64, nodes: Vec<String> },
    Nodes(Vec<String>),
}

/// A deliberately minimal v1 query language. This is NOT Cypher and does not aim to be.
/// Supports exactly two forms (case-sensitive keywords), nothing else:
///   "PATH FROM <id> TO <id>"       -> QueryResult::Path via shortest_path; Err if no path
///   "NODES WHERE kind = <Kind>"    -> QueryResult::Nodes of every node id of that NodeKind
///                                      (<Kind> is one of: Target, Service, Credential, Access,
///                                      Hypothetical)
/// Any other input -> Err(UNSUPPORTED_QUERY_HELP) — the error spells out the two accepted
/// forms verbatim rather than just "unsupported query", since the footer's syntax hint is easy
/// to miss once the status bar has scrolled it out of view.
const UNSUPPORTED_QUERY_HELP: &str =
    "unsupported query — try: PATH FROM <id> TO <id>  or  NODES WHERE kind = <Kind> (Target, Service, Credential, Access, Hypothetical)";

pub fn run_query(g: &FactGraph, query: &str) -> Result<QueryResult, String> {
    let parts: Vec<&str> = query.split_whitespace().collect();
    match parts.as_slice() {
        ["PATH", "FROM", from, "TO", to] => match shortest_path(g, from, to) {
            Some((cost, nodes)) => Ok(QueryResult::Path { cost, nodes }),
            None => Err(format!("no path from {} to {}", from, to)),
        },
        ["NODES", "WHERE", "kind", "=", kind] => {
            let want = match *kind {
                "Target" => NodeKind::Target,
                "Service" => NodeKind::Service,
                "Credential" => NodeKind::Credential,
                "Access" => NodeKind::Access,
                "Hypothetical" => NodeKind::Hypothetical,
                _ => return Err(UNSUPPORTED_QUERY_HELP.to_string()),
            };
            let ids = g
                .graph
                .node_weights()
                .filter(|n| n.kind == want)
                .map(|n| n.id.clone())
                .collect();
            Ok(QueryResult::Nodes(ids))
        }
        _ => Err(UNSUPPORTED_QUERY_HELP.to_string()),
    }
}
