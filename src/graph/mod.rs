pub mod facts;
pub mod model;
pub mod path;
pub mod query;

pub use facts::{
    host_authorized_now, load_engagement_from_sqlite, list_engagements, load_from_sqlite, AccessLevel, Credential,
    EngagementInfo, FactSet, Service, Target,
};
pub use model::{FactGraph, NodeKind};
pub use path::shortest_path;
pub use query::{run_query, QueryResult};

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> FactSet {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.5".into(), authorized_at: Some(1) });
        f.services.push(Service { target_id: 1, port: 22, proto: "tcp".into(), canon: "ssh".into(), product: "OpenSSH".into(), version: "8.2".into() });
        f.credentials.push(Credential { target_id: 1, principal: "admin".into(), secret: "hunter2".into(), kind: "password".into(), port: Some(22), proto: Some("tcp".into()), service: Some("ssh".into()) });
        f.access_levels.push(AccessLevel { target_id: 1, principal: "admin".into(), level: "user".into(), port: Some(22), proto: Some("tcp".into()), service: Some("ssh".into()) });
        f
    }

    #[test]
    fn shortest_path_basic() {
        let g = FactGraph::from_facts(&fixture());
        let (cost, path) = shortest_path(&g, "target:10.10.11.5", "access:10.10.11.5:admin:user").expect("path should exist");
        assert_eq!(path, vec![
            "target:10.10.11.5".to_string(),
            "service:10.10.11.5:22:tcp".to_string(),
            "access:10.10.11.5:admin:user".to_string(),
        ]);
        assert!((cost - 0.5).abs() < 1e-9, "expected cost 0.5 (has_service=0.0 + service_access=0.5), got {cost}");
    }

    /// The actual gap being closed here: a target with zero recorded services/credentials/
    /// access facts must still produce real, distinct candidate chains — one per backend that
    /// could plausibly get an operator a foothold — each scored with that backend's own real
    /// risk(), not a flat generic number. This is what lets wbird propose things Amban hasn't
    /// discovered yet, instead of only re-chaining facts it already has.
    #[test]
    fn bare_target_still_yields_real_backend_scored_candidates() {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.99".into(), authorized_at: Some(1) });
        let g = FactGraph::from_facts(&f);

        let candidates = crate::coa::generate_candidates(
            &g,
            "target:10.10.11.99",
            "hypothetical:foothold:10.10.11.99",
            &std::collections::HashSet::new(),
            5,
            10,
        );
        // one candidate per phishing backend wired in model.rs (set, gophish, evilginx2, phishery)
        assert_eq!(candidates.len(), 4);
        let abilities: Vec<&str> = candidates.iter().map(|c| c.steps[0].ability.as_str()).collect();
        for expected in ["set_spearphish", "gophish_launch_campaign", "evilginx2_launch", "phishery_inject"] {
            assert!(abilities.contains(&expected), "missing candidate via {expected}: {abilities:?}");
        }
        // evilginx2's own declared risk() is (0.4, 1.0) — confirm the real per-backend number
        // actually made it onto the candidate, not a flat generic bucket value.
        let evilginx2 = candidates.iter().find(|c| c.steps[0].ability == "evilginx2_launch").unwrap();
        assert!((evilginx2.total_detection_risk - 0.4).abs() < 1e-9);
        assert!((evilginx2.min_reversibility - 1.0).abs() < 1e-9);
    }

    fn has_edge(g: &FactGraph, from: &str, to: &str, ability: &str) -> bool {
        use petgraph::visit::EdgeRef;
        let f = g.node_index(from).expect("from node exists");
        let t = g.node_index(to).expect("to node exists");
        g.graph.edges(f).any(|e| e.target() == t && e.weight().ability == ability)
    }

    #[test]
    fn foothold_label_no_longer_claims_phishing() {
        let g = FactGraph::from_facts(&fixture());
        let ix = g.node_index("hypothetical:foothold:10.10.11.5").expect("foothold node exists");
        let label = &g.graph[ix].label;
        assert!(!label.contains("via phishing"), "shared foothold label still says phishing: {label}");
        assert_eq!(label, "possible foothold on 10.10.11.5");
    }

    /// searchsploit is offline and always cheap, so every open service gets one, product/version
    /// known or not. nuclei is a web scanner, so only a service whose canon mentions http gets one.
    #[test]
    fn new_cve_and_scan_edges_follow_the_service_facts() {
        let mut f = fixture();
        // A second open service with no product/version and an http canon.
        f.services.push(Service { target_id: 1, port: 80, proto: "tcp".into(), canon: "http".into(), product: String::new(), version: String::new() });
        f.services.push(Service { target_id: 1, port: 443, proto: "tcp".into(), canon: "https".into(), product: String::new(), version: String::new() });
        let g = FactGraph::from_facts(&f);
        let foothold = "hypothetical:foothold:10.10.11.5";

        // ssh has a product and version recorded: it gets searchsploit, and no nuclei (not web).
        assert!(has_edge(&g, "service:10.10.11.5:22:tcp", foothold, "searchsploit_lookup"));
        assert!(!has_edge(&g, "service:10.10.11.5:22:tcp", foothold, "nuclei_scan"));

        // http with no product/version still gets searchsploit (fallback query is the service name) and nuclei.
        assert!(has_edge(&g, "service:10.10.11.5:80:tcp", foothold, "searchsploit_lookup"));
        assert!(has_edge(&g, "service:10.10.11.5:80:tcp", foothold, "nuclei_scan"));

        // https contains "http" too, so it is also a nuclei target.
        assert!(has_edge(&g, "service:10.10.11.5:443:tcp", foothold, "nuclei_scan"));

        // The existing exploit edge is still there beside the new ones.
        assert!(has_edge(&g, "service:10.10.11.5:22:tcp", foothold, "metasploit_exploit"));
    }

    /// The 5 post-access backends wired in model.rs: secretsdump/netexec land on loot,
    /// hashcat/bloodhound take loot into escalation, and ligolo pivots straight from access to
    /// escalation without stopping at loot.
    #[test]
    fn post_access_edges_reach_loot_and_escalation() {
        let g = FactGraph::from_facts(&fixture());
        let access = "hypothetical:access:10.10.11.5";
        let loot = "hypothetical:loot:10.10.11.5";
        let escalation = "hypothetical:escalation:10.10.11.5";

        assert!(g.node_index(loot).is_some(), "loot node must exist");
        assert!(g.node_index(escalation).is_some(), "escalation node must exist");

        assert!(has_edge(&g, access, loot, "impacket_secretsdump"));
        assert!(has_edge(&g, access, loot, "netexec_smb_auth_check"));
        assert!(has_edge(&g, loot, escalation, "hashcat_crack"));
        assert!(has_edge(&g, loot, escalation, "bloodhound_rusthound_collect"));
        assert!(has_edge(&g, access, escalation, "ligolo_agent_connect"));
    }

    #[test]
    fn query_dsl_basic() {
        let g = FactGraph::from_facts(&fixture());
        match run_query(&g, "PATH FROM target:10.10.11.5 TO access:10.10.11.5:admin:user").unwrap() {
            QueryResult::Path { nodes, .. } => assert_eq!(nodes.len(), 3),
            _ => panic!("expected a Path result"),
        }
        match run_query(&g, "NODES WHERE kind = Credential").unwrap() {
            QueryResult::Nodes(ids) => assert_eq!(ids, vec!["cred:10.10.11.5:admin:hunter2".to_string()]),
            _ => panic!("expected a Nodes result"),
        }
    }
}
