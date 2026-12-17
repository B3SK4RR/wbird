//! BloodHound OpenGraph export: serializes a [`FactGraph`] as a "generic graph" ingest file so an
//! operator can upload wbird's attack paths into BloodHound and use its search, pathfinding and
//! visuals on them. Read-only: nothing here touches the graph, the store, or any target.
//!
//! ## Schema targeted
//!
//! Checked on 2026-12-17 against SpecterOps/BloodHound `main` (raw.githubusercontent.com; the
//! bloodhound.specterops.io docs host was not reachable from the build sandbox):
//!
//! * ingest payload: `packages/go/chow/payload/jsonschema/{metadata,node,edge}.json` and the
//!   `schemas/open_graph/dog_park.json` example. Shape is `{"metadata":{"source_kind"},
//!   "graph":{"nodes":[{id,kinds,properties}],"edges":[{start,end,kind,properties}]}}`, with edge
//!   endpoints `{"match_by":"id","value":<node id>}`.
//! * node rules honoured here: `id` is a string, `kinds` has 1..=3 entries (first = primary kind,
//!   drives the icon), no kind starts with `tag_`, property values are strings/numbers/bools (no
//!   objects, no `objectid` key).
//! * custom node icons: `POST /api/v2/custom-nodes` with `{"custom_types":{<Kind>:{"icon":
//!   {"type":"font-awesome","name":<fa name>,"color":"#rrggbb"}}}}` (`cmd/api/src/model/customnode.go`,
//!   `openapi/src/paths/custom-nodes.custom-nodes.yaml`). Only Font Awesome is accepted, so icon
//!   names below MUST be valid Font Awesome names (without the `fa-` prefix) that BloodHound
//!   bundles; a bad name is not rejected by the API but renders no icon.
//!
//! The custom-node block is written as a sibling file (`<out>.custom-nodes.json`) rather than a
//! second top-level key, because the ingest `metadata` object forbids extra keys and the sibling is
//! exactly the body the endpoint wants.
//!
//! Secrets: wbird credential node ids embed the secret (`cred:<host>:<principal>:<secret>`). The
//! export keeps the host and principal but replaces the secret with a short stable hash, so the file
//! is safe to hand around and ids stay unique.

use std::collections::BTreeMap;
use std::io::Write;

use petgraph::visit::EdgeRef;
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::{json, Map, Value};

use crate::graph::model::{NodeData, NodeKind};
use crate::graph::FactGraph;

pub const SOURCE_KIND: &str = "Wbird";
/// Shared base kind (last in every `kinds` list, after the specific kind) so one search/filter
/// finds every wbird node. Has no icon of its own.
pub const BASE_KIND: &str = "WbirdEntity";

/// (kind, font-awesome icon name, hex color) for every wbird node kind.
pub const NODE_KIND_STYLES: &[(&str, &str, &str)] = &[
    ("WbirdHost", "server", "#87afd7"),
    ("WbirdService", "network-wired", "#a8a8a8"),
    ("WbirdCredential", "key", "#ffaf00"),
    ("WbirdAccess", "user-secret", "#87d7af"),
    ("WbirdFoothold", "door-open", "#af875f"),
    ("WbirdStabilizedAccess", "lock-open", "#87afaf"),
    ("WbirdLoot", "gem", "#d7af5f"),
    ("WbirdEscalation", "angles-up", "#d7af5f"),
    ("WbirdFinding", "bug", "#d78787"),
];

/// Primary OpenGraph kind for one wbird node.
pub fn node_kind_name(n: &NodeData) -> &'static str {
    match n.kind {
        NodeKind::Target => "WbirdHost",
        NodeKind::Service => "WbirdService",
        NodeKind::Credential => "WbirdCredential",
        NodeKind::Access => "WbirdAccess",
        NodeKind::Finding => "WbirdFinding",
        NodeKind::Hypothetical => {
            let rest = n.id.strip_prefix("hypothetical:").unwrap_or("");
            match rest.split(':').next().unwrap_or("") {
                "foothold" => "WbirdFoothold",
                "access" => "WbirdStabilizedAccess",
                "loot" => "WbirdLoot",
                "escalation" => "WbirdEscalation",
                _ => "WbirdFoothold",
            }
        }
    }
}

/// Ability -> edge kind: `searchsploit_lookup` -> `SEARCHSPLOIT_LOOKUP`.
pub fn edge_kind_name(ability: &str) -> String {
    ability.trim().to_ascii_uppercase().replace(['-', ' '], "_")
}

fn fnv_hex(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:08x}", (h ^ (h >> 32)) as u32)
}

/// The exported id: the graph id, except a credential's secret segment becomes `#<hash>`.
fn export_id(n: &NodeData) -> String {
    if n.kind == NodeKind::Credential {
        if let Some(rest) = n.id.strip_prefix("cred:") {
            // cred:<host>:<principal>:<secret> -- the label never carries the secret, so rebuild
            // from the label's principal where possible; otherwise hash the whole tail.
            let principal = n.label.split(" (").next().unwrap_or("");
            if let Some(i) = rest.find(&format!(":{principal}:")) {
                let host = &rest[..i];
                let secret = &rest[i + principal.len() + 2..];
                return format!("cred:{host}:{principal}:#{}", fnv_hex(secret));
            }
            return format!("cred:#{}", fnv_hex(rest));
        }
    }
    n.id.clone()
}

fn node_properties(g: &FactGraph, n: &NodeData) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("name".into(), json!(n.label));
    p.insert("wbird_id".into(), json!(export_id(n)));
    p.insert("hypothetical".into(), json!(n.kind == NodeKind::Hypothetical));
    match n.kind {
        NodeKind::Target => {
            p.insert("host".into(), json!(n.label));
        }
        NodeKind::Service => {
            if let Some(rest) = n.id.strip_prefix("service:") {
                let mut it = rest.rsplitn(3, ':');
                let proto = it.next().unwrap_or("");
                let port = it.next().unwrap_or("");
                let host = it.next().unwrap_or("");
                p.insert("host".into(), json!(host));
                if let Ok(port) = port.parse::<i64>() {
                    p.insert("port".into(), json!(port));
                }
                p.insert("proto".into(), json!(proto));
            }
            if let Some(fp) = g.service_fingerprints.get(&n.id) {
                p.insert("service".into(), json!(fp.canon));
                if !fp.product.is_empty() {
                    p.insert("product".into(), json!(fp.product));
                }
                if !fp.version.is_empty() {
                    p.insert("version".into(), json!(fp.version));
                }
            }
        }
        NodeKind::Credential | NodeKind::Access => {
            let prefix = if n.kind == NodeKind::Credential { "cred:" } else { "access:" };
            let principal = n.label.split(" (").next().unwrap_or("");
            if let Some(rest) = n.id.strip_prefix(prefix) {
                if let Some(i) = rest.find(&format!(":{principal}:")) {
                    p.insert("host".into(), json!(&rest[..i]));
                }
            }
            p.insert("principal".into(), json!(principal));
        }
        NodeKind::Finding => {
            if let Some(rest) = n.id.strip_prefix("finding:") {
                let mut it = rest.splitn(3, ':');
                if let Some(host) = it.next() {
                    p.insert("host".into(), json!(host));
                }
                if let Some(source) = it.next() {
                    p.insert("source".into(), json!(source));
                }
                if let Some(reference) = it.next() {
                    p.insert("ref".into(), json!(reference));
                }
            }
        }
        NodeKind::Hypothetical => {
            if let Some(rest) = n.id.strip_prefix("hypothetical:") {
                if let Some((_, host)) = rest.split_once(':') {
                    p.insert("host".into(), json!(host));
                }
            }
        }
    }
    p
}

struct Nodes<'a>(&'a FactGraph);
struct Edges<'a>(&'a FactGraph);
struct Graph<'a>(&'a FactGraph);
struct Doc<'a>(&'a FactGraph);

impl Serialize for Nodes<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let g = self.0;
        s.collect_seq(g.graph.node_weights().map(|n| {
            json!({
                "id": export_id(n),
                "kinds": [node_kind_name(n), BASE_KIND],
                "properties": node_properties(g, n),
            })
        }))
    }
}

impl Serialize for Edges<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let g = self.0;
        s.collect_seq(g.graph.edge_references().map(|e| {
            let a = &g.graph[e.source()];
            let b = &g.graph[e.target()];
            json!({
                "start": { "value": export_id(a), "match_by": "id" },
                "end": { "value": export_id(b), "match_by": "id" },
                "kind": edge_kind_name(&e.weight().ability),
                "properties": { "cost": e.weight().cost },
            })
        }))
    }
}

impl Serialize for Graph<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(2))?;
        m.serialize_entry("nodes", &Nodes(self.0))?;
        m.serialize_entry("edges", &Edges(self.0))?;
        m.end()
    }
}

impl Serialize for Doc<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(2))?;
        m.serialize_entry("metadata", &json!({ "source_kind": SOURCE_KIND }))?;
        m.serialize_entry("graph", &Graph(self.0))?;
        m.end()
    }
}

/// Streams the OpenGraph ingest JSON for `g` into `w` (single pass, no intermediate document).
pub fn write_opengraph<W: Write>(g: &FactGraph, w: W) -> Result<(), String> {
    serde_json::to_writer(w, &Doc(g)).map_err(|e| e.to_string())
}

/// The `POST /api/v2/custom-nodes` body giving every Wbird* kind an icon and color.
pub fn custom_nodes_json() -> Value {
    let mut types = Map::new();
    for (kind, icon, color) in NODE_KIND_STYLES {
        types.insert((*kind).into(), json!({ "icon": { "type": "font-awesome", "name": icon, "color": color } }));
    }
    json!({ "custom_types": types })
}

/// Node/edge counts by kind, for the one-line summary.
pub struct Summary {
    pub nodes: usize,
    pub edges: usize,
    pub node_kinds: BTreeMap<&'static str, usize>,
    pub edge_kinds: BTreeMap<String, usize>,
}

pub fn summarize(g: &FactGraph) -> Summary {
    let mut node_kinds = BTreeMap::new();
    for n in g.graph.node_weights() {
        *node_kinds.entry(node_kind_name(n)).or_insert(0) += 1;
    }
    let mut edge_kinds = BTreeMap::new();
    for e in g.graph.edge_weights() {
        *edge_kinds.entry(edge_kind_name(&e.ability)).or_insert(0) += 1;
    }
    Summary { nodes: g.graph.node_count(), edges: g.graph.edge_count(), node_kinds, edge_kinds }
}

/// Path of the custom-node sibling for an ingest file: `bh.json` -> `bh.custom-nodes.json`.
pub fn custom_nodes_path(out: &str) -> String {
    match out.strip_suffix(".json") {
        Some(stem) => format!("{stem}.custom-nodes.json"),
        None => format!("{out}.custom-nodes.json"),
    }
}

/// Writes both files and returns the one-line (plus second line) summary for the operator.
pub fn export_to_files(g: &FactGraph, out: &str) -> Result<String, String> {
    let f = std::fs::File::create(out).map_err(|e| format!("could not write {out}: {e}"))?;
    let mut w = std::io::BufWriter::new(f);
    write_opengraph(g, &mut w)?;
    w.flush().map_err(|e| format!("could not write {out}: {e}"))?;

    let cn = custom_nodes_path(out);
    let body = serde_json::to_string_pretty(&custom_nodes_json()).map_err(|e| e.to_string())?;
    std::fs::write(&cn, body).map_err(|e| format!("could not write {cn}: {e}"))?;

    let s = summarize(g);
    let nk: Vec<String> = s.node_kinds.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let ek: Vec<String> = s.edge_kinds.iter().map(|(k, v)| format!("{k}={v}")).collect();
    Ok(format!(
        "dropped {} nodes, {} edges into {out} ({}; edges {}); icons for POST /api/v2/custom-nodes in {cn}\n",
        s.nodes,
        s.edges,
        nk.join(" "),
        ek.join(" ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{AccessLevel, Credential, FactSet, Service, Target};
    use std::collections::HashSet;

    fn graph() -> FactGraph {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.5".into(), authorized_at: Some(1) });
        f.services.push(Service { target_id: 1, port: 22, proto: "tcp".into(), canon: "ssh".into(), product: "OpenSSH".into(), version: "8.2".into() });
        f.credentials.push(Credential { target_id: 1, principal: "admin".into(), secret: "hunter2".into(), kind: "password".into(), port: Some(22), proto: Some("tcp".into()), service: Some("ssh".into()) });
        f.access_levels.push(AccessLevel { target_id: 1, principal: "admin".into(), level: "user".into(), port: Some(22), proto: Some("tcp".into()), service: Some("ssh".into()) });
        FactGraph::from_facts(&f)
    }

    fn export(g: &FactGraph) -> Value {
        let mut buf = Vec::new();
        write_opengraph(g, &mut buf).unwrap();
        serde_json::from_slice(&buf).expect("well-formed json")
    }

    #[test]
    fn opengraph_export_is_well_formed_and_consistent() {
        let v = export(&graph());
        assert_eq!(v["metadata"]["source_kind"], "Wbird");
        let nodes = v["graph"]["nodes"].as_array().unwrap();
        let edges = v["graph"]["edges"].as_array().unwrap();
        assert!(!nodes.is_empty() && !edges.is_empty());

        let mut ids = HashSet::new();
        let mut kinds = HashSet::new();
        for n in nodes {
            let id = n["id"].as_str().unwrap();
            assert!(!id.is_empty());
            assert!(ids.insert(id.to_string()), "duplicate id {id}");
            let k = n["kinds"].as_array().unwrap();
            assert!((1..=3).contains(&k.len()), "BloodHound allows 1..=3 kinds");
            kinds.insert(k[0].as_str().unwrap().to_string());
            assert!(!n["properties"]["name"].as_str().unwrap().is_empty());
            for (key, val) in n["properties"].as_object().unwrap() {
                assert!(key != "objectid" && !val.is_object() && !val.is_null(), "bad property {key}");
            }
        }
        for e in edges {
            for end in ["start", "end"] {
                assert_eq!(e[end]["match_by"], "id");
                let id = e[end]["value"].as_str().unwrap();
                assert!(ids.contains(id), "edge references unknown node {id}");
            }
            assert!(e["properties"]["cost"].is_number());
        }
        for want in ["WbirdHost", "WbirdService", "WbirdCredential", "WbirdAccess", "WbirdFoothold", "WbirdStabilizedAccess", "WbirdLoot", "WbirdEscalation"] {
            assert!(kinds.contains(want), "missing node kind {want}: {kinds:?}");
        }
        let ek: HashSet<&str> = edges.iter().map(|e| e["kind"].as_str().unwrap()).collect();
        for want in ["HAS_SERVICE", "SEARCHSPLOIT_LOOKUP", "METASPLOIT_EXPLOIT", "SERVICE_CREDENTIAL", "IMPACKET_SECRETSDUMP"] {
            assert!(ek.contains(want), "missing edge kind {want}: {ek:?}");
        }
    }

    #[test]
    fn service_props_and_secret_redaction() {
        let v = export(&graph());
        let nodes = v["graph"]["nodes"].as_array().unwrap();
        let svc = nodes.iter().find(|n| n["id"] == "service:10.10.11.5:22:tcp").unwrap();
        assert_eq!(svc["properties"]["port"], 22);
        assert_eq!(svc["properties"]["product"], "OpenSSH");
        assert_eq!(svc["properties"]["version"], "8.2");
        let raw = serde_json::to_string(&v).unwrap();
        assert!(!raw.contains("hunter2"), "secret leaked into export");
        assert!(nodes.iter().any(|n| n["id"].as_str().unwrap().starts_with("cred:10.10.11.5:admin:#")));
    }

    #[test]
    fn custom_nodes_cover_every_kind_with_valid_colors() {
        let v = custom_nodes_json();
        let t = v["custom_types"].as_object().unwrap();
        assert_eq!(t.len(), NODE_KIND_STYLES.len());
        for (k, cfg) in t {
            assert!(k.starts_with("Wbird"));
            assert_eq!(cfg["icon"]["type"], "font-awesome");
            let c = cfg["icon"]["color"].as_str().unwrap();
            assert!(c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|x| x.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn custom_nodes_path_rules() {
        assert_eq!(custom_nodes_path("/tmp/bh.json"), "/tmp/bh.custom-nodes.json");
        assert_eq!(custom_nodes_path("/tmp/bh"), "/tmp/bh.custom-nodes.json");
    }
}
