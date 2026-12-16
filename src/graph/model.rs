use std::collections::HashMap;

use petgraph::graph::{DiGraph, NodeIndex};

use crate::graph::facts::FactSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    Target,
    Service,
    Credential,
    Access,
}

#[derive(Debug, Clone)]
pub struct NodeData {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct EdgeData {
    pub ability: String,
    pub cost: f64,
}

pub struct FactGraph {
    pub graph: DiGraph<NodeData, EdgeData>,
    pub index: HashMap<String, NodeIndex>,
}

impl FactGraph {
    pub fn from_facts(facts: &FactSet) -> FactGraph {
        let mut graph: DiGraph<NodeData, EdgeData> = DiGraph::new();
        let mut index: HashMap<String, NodeIndex> = HashMap::new();

        // target_id -> host
        let hosts: HashMap<i64, &str> = facts
            .targets
            .iter()
            .map(|t| (t.id, t.host.as_str()))
            .collect();

        let add_node = |graph: &mut DiGraph<NodeData, EdgeData>,
                        index: &mut HashMap<String, NodeIndex>,
                        id: String,
                        kind: NodeKind,
                        label: String|
         -> NodeIndex {
            if let Some(&ix) = index.get(&id) {
                return ix;
            }
            let ix = graph.add_node(NodeData {
                id: id.clone(),
                kind,
                label,
            });
            index.insert(id, ix);
            ix
        };

        // Target nodes
        for t in &facts.targets {
            let id = format!("target:{}", t.host);
            add_node(&mut graph, &mut index, id, NodeKind::Target, t.host.clone());
        }

        // Service nodes + rule 1
        for s in &facts.services {
            let Some(host) = hosts.get(&s.target_id) else { continue };
            let t_ix = index[&format!("target:{}", host)];
            let id = format!("service:{}:{}:{}", host, s.port, s.proto);
            let label = format!("{} {}/{}", s.canon, s.port, s.proto);
            let s_ix = add_node(&mut graph, &mut index, id, NodeKind::Service, label);
            graph.add_edge(
                t_ix,
                s_ix,
                EdgeData {
                    ability: "has_service".to_string(),
                    cost: 0.0,
                },
            );
        }

        // Credential nodes + rules 2 and 4
        for c in &facts.credentials {
            let Some(host) = hosts.get(&c.target_id) else { continue };
            let t_ix = index[&format!("target:{}", host)];
            let id = format!("cred:{}:{}:{}", host, c.principal, c.secret);
            let label = format!("{} ({})", c.principal, c.kind);
            let c_ix = add_node(&mut graph, &mut index, id, NodeKind::Credential, label);
            graph.add_edge(
                t_ix,
                c_ix,
                EdgeData {
                    ability: "has_credential".to_string(),
                    cost: 1.0,
                },
            );
            if let (Some(port), Some(proto)) = (c.port, c.proto.as_deref()) {
                if let Some(svc_ix) = service_index(&facts, &index, host, c.target_id, port, proto) {
                    graph.add_edge(
                        svc_ix,
                        c_ix,
                        EdgeData {
                            ability: "service_credential".to_string(),
                            cost: 0.5,
                        },
                    );
                }
            }
        }

        // Access nodes + rules 3 and 5
        for a in &facts.access_levels {
            let Some(host) = hosts.get(&a.target_id) else { continue };
            let t_ix = index[&format!("target:{}", host)];
            let id = format!("access:{}:{}:{}", host, a.principal, a.level);
            let label = format!("{} ({})", a.principal, a.level);
            let a_ix = add_node(&mut graph, &mut index, id, NodeKind::Access, label);
            graph.add_edge(
                t_ix,
                a_ix,
                EdgeData {
                    ability: "has_access".to_string(),
                    cost: 1.0,
                },
            );
            if let (Some(port), Some(proto)) = (a.port, a.proto.as_deref()) {
                if let Some(svc_ix) = service_index(&facts, &index, host, a.target_id, port, proto) {
                    graph.add_edge(
                        svc_ix,
                        a_ix,
                        EdgeData {
                            ability: "service_access".to_string(),
                            cost: 0.5,
                        },
                    );
                }
            }
        }

        FactGraph { graph, index }
    }

    pub fn node_index(&self, id: &str) -> Option<NodeIndex> {
        self.index.get(id).copied()
    }
}

/// Returns the node index of the Service node matching target/port/proto, if a matching
/// open Service row exists for that target.
fn service_index(
    facts: &FactSet,
    index: &HashMap<String, NodeIndex>,
    host: &str,
    target_id: i64,
    port: i64,
    proto: &str,
) -> Option<NodeIndex> {
    let exists = facts
        .services
        .iter()
        .any(|s| s.target_id == target_id && s.port == port && s.proto == proto);
    if !exists {
        return None;
    }
    index.get(&format!("service:{}:{}:{}", host, port, proto)).copied()
}
