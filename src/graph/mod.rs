pub mod facts;
pub mod model;
pub mod path;
pub mod query;

pub use facts::{FactSet, Target, Service, Credential, AccessLevel, load_from_sqlite};
pub use model::{FactGraph, NodeKind};
pub use path::shortest_path;
pub use query::{run_query, QueryResult};

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> FactSet {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.5".into() });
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
