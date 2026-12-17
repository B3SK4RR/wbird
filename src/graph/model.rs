use std::collections::HashMap;

use petgraph::graph::{DiGraph, NodeIndex};

use crate::graph::facts::FactSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    Target,
    Service,
    Credential,
    Access,
    /// A real result Amban (or wbird's write-back) recorded: an exploit candidate from
    /// searchsploit, a nuclei scan hit, etc. Distinct from `Hypothetical` — this is something a
    /// run actually turned up, so the planner can chain off it instead of off a guess.
    Finding,
    /// Not an observed Amban fact — a node the graph is proposing: "a backend could get you
    /// here, nothing proves it yet." Lets COA generation chain through things Amban hasn't
    /// discovered, not just facts it already has.
    Hypothetical,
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

/// The fingerprint Amban recorded for one open service, keyed in `FactGraph` by the service node id.
/// Kept beside the graph (not in the node label) so a step can be given real parameters without
/// changing any label the operator already sees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceFingerprint {
    pub canon: String,
    pub product: String,
    pub version: String,
}

pub struct FactGraph {
    pub graph: DiGraph<NodeData, EdgeData>,
    pub index: HashMap<String, NodeIndex>,
    /// Service node id (`service:<host>:<port>:<proto>`) -> its fingerprint.
    pub service_fingerprints: HashMap<String, ServiceFingerprint>,
}

impl FactGraph {
    pub fn from_facts(facts: &FactSet) -> FactGraph {
        let mut graph: DiGraph<NodeData, EdgeData> = DiGraph::new();
        let mut index: HashMap<String, NodeIndex> = HashMap::new();
        let mut service_fingerprints: HashMap<String, ServiceFingerprint> = HashMap::new();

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
            service_fingerprints.entry(id.clone()).or_insert_with(|| ServiceFingerprint {
                canon: s.canon.clone(),
                product: s.product.clone(),
                version: s.version.clone(),
            });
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
                if let Some(svc_ix) = service_index(facts, &index, host, c.target_id, port, proto) {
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
                if let Some(svc_ix) = service_index(facts, &index, host, a.target_id, port, proto) {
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

        // Finding nodes — real scan hits / exploit candidates a run turned up, attached to the
        // service they were seen on (or the target when no service matches). Distinct from the
        // hypothetical edges below: these restate what a fired tool actually recognized.
        for f in &facts.findings {
            let Some(host) = hosts.get(&f.target_id) else { continue };
            let t_ix = index[&format!("target:{}", host)];
            let id = format!("finding:{}:{}:{}", host, f.source, f.r#ref);
            let label = match &f.cve {
                Some(cve) if !cve.is_empty() => format!("{} [{}]", f.name, cve),
                _ => f.name.clone(),
            };
            let f_ix = add_node(&mut graph, &mut index, id, NodeKind::Finding, label);
            let mut attached = false;
            if let (Some(port), Some(proto)) = (f.port, f.proto.as_deref()) {
                if let Some(svc_ix) = service_index(facts, &index, host, f.target_id, port, proto) {
                    graph.add_edge(svc_ix, f_ix, EdgeData { ability: "has_finding".to_string(), cost: 0.0 });
                    attached = true;
                }
            }
            if !attached {
                graph.add_edge(t_ix, f_ix, EdgeData { ability: "has_finding".to_string(), cost: 0.0 });
            }
        }

        add_hypothetical_edges(&mut graph, &mut index, facts, &hosts);

        FactGraph { graph, index, service_fingerprints }
    }

    pub fn node_index(&self, id: &str) -> Option<NodeIndex> {
        self.index.get(id).copied()
    }
}

/// Edge cost for a step nothing proves yet — higher than any already-observed fact edge
/// (those run 0.0-1.0) to reflect that it's an attempt, not a confirmed result. Not learned,
/// just a human-picked v1 number, same spirit as `risk_table`.
const HYPOTHETICAL_PHISH_COST: f64 = 2.0;
const HYPOTHETICAL_EXPLOIT_COST: f64 = 1.5;
const HYPOTHETICAL_PAYLOAD_COST: f64 = 1.0;
/// A passive, offline exploit-db lookup: it never touches the target, so it is the cheapest
/// proposed step.
const HYPOTHETICAL_LOOKUP_COST: f64 = 0.3;
/// An active but non-exploiting scan: more than a local lookup, less than a live exploit attempt.
const HYPOTHETICAL_SCAN_COST: f64 = 0.8;
/// Dumping secrets off a reachable host with stabilized access — used by `impacket_secretsdump`.
const HYPOTHETICAL_LOOT_COST: f64 = 1.0;
/// An authenticated SMB check against known/likely creds — cheaper than a full dump, used by
/// `netexec_smb_auth_check`.
const HYPOTHETICAL_VALIDATE_COST: f64 = 0.8;
/// Offline, quiet, and cheap: cracking hashes already in hand never touches the target, used by
/// `hashcat_crack`.
const HYPOTHETICAL_CRACK_COST: f64 = 0.5;
/// A directory-enumeration collection pass from a foothold — used by `bloodhound_rusthound_collect`.
const HYPOTHETICAL_ENUM_COST: f64 = 0.8;
/// Standing up a pivot tunnel from stabilized access — used by `ligolo_agent_connect`.
const HYPOTHETICAL_PIVOT_COST: f64 = 1.2;

fn hyp_edge(graph: &mut DiGraph<NodeData, EdgeData>, from: NodeIndex, to: NodeIndex, ability: &str, cost: f64) {
    // detection_risk/reversibility aren't stored on the edge — planner::dfs looks them up live
    // from `ability` via risk_table::edge_risk, which now checks the real backend registry.
    graph.add_edge(from, to, EdgeData { ability: ability.to_string(), cost });
}

/// Proposes next-action edges a backend *could* take, that Amban hasn't recorded as a fact:
/// phishing-based initial access from every target, an exploit attempt from every open
/// service, a payload-delivery step into stabilized access, and — new here — post-access
/// credential loot and lateral-movement/escalation steps from that stabilized access. Each
/// lands on its own `Hypothetical` node so a COA candidate can chain through (or past)
/// something nobody has proven yet — distinct from the fact-derived edges above, which only
/// ever restate what Amban already observed.
fn add_hypothetical_edges(
    graph: &mut DiGraph<NodeData, EdgeData>,
    index: &mut HashMap<String, NodeIndex>,
    facts: &FactSet,
    hosts: &HashMap<i64, &str>,
) {
    let get_or_add = |graph: &mut DiGraph<NodeData, EdgeData>, index: &mut HashMap<String, NodeIndex>, id: String, label: String| -> NodeIndex {
        if let Some(&ix) = index.get(&id) {
            return ix;
        }
        let ix = graph.add_node(NodeData { id: id.clone(), kind: NodeKind::Hypothetical, label });
        index.insert(id, ix);
        ix
    };

    // Tier 1: initial access via social engineering — available from any target, whether or
    // not Amban has found a single open service on it yet. Several backends compete to get to
    // the same foothold, each with its own real risk/reversibility — genuine alternative routes.
    for t in &facts.targets {
        let t_ix = index[&format!("target:{}", t.host)];
        let foothold_id = format!("hypothetical:foothold:{}", t.host);
        // Shared by phishing AND service exploitation (tier 2 below), so no technique family is named here.
        let foothold_ix = get_or_add(graph, index, foothold_id, format!("possible foothold on {}", t.host));
        for ability in ["set_spearphish", "gophish_launch_campaign", "evilginx2_launch", "phishery_inject"] {
            hyp_edge(graph, t_ix, foothold_ix, ability, HYPOTHETICAL_PHISH_COST);
        }

        // Tier 3: once there's a foothold (phished or exploited — the node is shared), a
        // payload-delivery backend can turn it into a stabilized access node.
        let access_id = format!("hypothetical:access:{}", t.host);
        let access_ix = get_or_add(graph, index, access_id, format!("possible stabilized access on {}", t.host));
        for ability in ["shellforge_mutate", "scarecrow_loader", "evilclippy_stomp"] {
            hyp_edge(graph, foothold_ix, access_ix, ability, HYPOTHETICAL_PAYLOAD_COST);
        }

        // Tier 4: post-access. From stabilized access, a backend can dump credentials (loot) or
        // pivot straight into lateral movement (escalation) without stopping for loot first.
        let loot_id = format!("hypothetical:loot:{}", t.host);
        let loot_ix = get_or_add(graph, index, loot_id, format!("possible credential loot from {}", t.host));
        let escalation_id = format!("hypothetical:escalation:{}", t.host);
        let escalation_ix =
            get_or_add(graph, index, escalation_id, format!("possible escalation / lateral movement from {}", t.host));

        hyp_edge(graph, access_ix, loot_ix, "impacket_secretsdump", HYPOTHETICAL_LOOT_COST);
        hyp_edge(graph, access_ix, loot_ix, "netexec_smb_auth_check", HYPOTHETICAL_VALIDATE_COST);
        hyp_edge(graph, loot_ix, escalation_ix, "hashcat_crack", HYPOTHETICAL_CRACK_COST);
        hyp_edge(graph, loot_ix, escalation_ix, "bloodhound_rusthound_collect", HYPOTHETICAL_ENUM_COST);
        // Direct pivot: ligolo doesn't need loot first, just a connect-back from stabilized access.
        hyp_edge(graph, access_ix, escalation_ix, "ligolo_agent_connect", HYPOTHETICAL_PIVOT_COST);
    }

    // Tier 2: an exploit attempt against any open service, landing on the same shared foothold
    // node for that host (an exploited service is just another route to the same foothold).
    for s in &facts.services {
        let Some(host) = hosts.get(&s.target_id) else { continue };
        let Some(&s_ix) = index.get(&format!("service:{}:{}:{}", host, s.port, s.proto)) else { continue };
        let Some(&foothold_ix) = index.get(&format!("hypothetical:foothold:{host}")) else { continue };
        hyp_edge(graph, s_ix, foothold_ix, "metasploit_exploit", HYPOTHETICAL_EXPLOIT_COST);
        // searchsploit is an offline exploit-db lookup - always a legitimate, cheap, quiet thing to
        // try against any open service, product/version known or not.
        hyp_edge(graph, s_ix, foothold_ix, "searchsploit_lookup", HYPOTHETICAL_LOOKUP_COST);

        // nuclei is a CVE-template web scanner - only meaningful against a web-facing service.
        if s.canon.to_lowercase().contains("http") {
            hyp_edge(graph, s_ix, foothold_ix, "nuclei_scan", HYPOTHETICAL_SCAN_COST);
        }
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
