pub mod risk_table;
pub mod candidate;
pub mod planner;

pub use candidate::{Operation, OperationStep};
pub use planner::{
    candidate_detail, choke_points, derivation, generate_candidates, pareto_front, step_detail, CandidateDetail,
    RiskSource, StepDetail,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::facts::{FactSet, Target, Service, Credential, AccessLevel};
    use crate::graph::model::FactGraph;
    use std::collections::HashSet;

    fn fixture() -> FactGraph {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: "10.10.11.5".into(), authorized_at: Some(1) });
        f.services.push(Service { target_id: 1, port: 22, proto: "tcp".into(), canon: "ssh".into(), product: "OpenSSH".into(), version: "8.2".into() });
        f.credentials.push(Credential { target_id: 1, principal: "admin".into(), secret: "hunter2".into(), kind: "password".into(), port: Some(22), proto: Some("tcp".into()), service: Some("ssh".into()) });
        f.access_levels.push(AccessLevel { target_id: 1, principal: "admin".into(), level: "user".into(), port: Some(22), proto: Some("tcp".into()), service: Some("ssh".into()) });
        FactGraph::from_facts(&f)
    }

    #[test]
    fn generates_both_paths_sorted_by_cost() {
        let g = fixture();
        let candidates = generate_candidates(&g, "target:10.10.11.5", "access:10.10.11.5:admin:user", &HashSet::new(), 5, 10);
        assert_eq!(candidates.len(), 2);
        assert!((candidates[0].total_cost - 0.5).abs() < 1e-9);
        assert!((candidates[1].total_cost - 1.0).abs() < 1e-9);
    }

    #[test]
    fn scope_gate_blocks_the_cheaper_path() {
        let g = fixture();
        let mut out_of_scope = HashSet::new();
        out_of_scope.insert("service:10.10.11.5:22:tcp".to_string());
        let candidates = generate_candidates(&g, "target:10.10.11.5", "access:10.10.11.5:admin:user", &out_of_scope, 5, 10);
        assert_eq!(candidates.len(), 1);
        assert!((candidates[0].total_cost - 1.0).abs() < 1e-9, "must take the direct (more expensive) path, not the blocked cheaper one");
    }

    #[test]
    fn pareto_front_drops_the_dominated_candidate() {
        let g = fixture();
        let all = generate_candidates(&g, "target:10.10.11.5", "access:10.10.11.5:admin:user", &HashSet::new(), 5, 10);
        let front = pareto_front(&all);
        assert_eq!(front.len(), 1);
        assert!((front[0].total_cost - 0.5).abs() < 1e-9);
    }

    #[test]
    fn choke_points_empty_below_two_candidates() {
        let g = fixture();
        let all = generate_candidates(&g, "target:10.10.11.5", "access:10.10.11.5:admin:user", &HashSet::new(), 5, 10);
        assert_eq!(choke_points(&all[..1]), Vec::<(String, String, String)>::new());
    }

    #[test]
    fn choke_points_finds_a_shared_edge_across_hand_built_candidates() {
        let params = crate::backends::AbilityParams::new();
        let shared = OperationStep { from: "a".into(), to: "b".into(), ability: "x".into(), cost: 1.0, detection_risk: 0.1, reversibility: 0.9, params: params.clone() };
        let only_in_one = OperationStep { from: "b".into(), to: "c".into(), ability: "y".into(), cost: 1.0, detection_risk: 0.1, reversibility: 0.9, params: params.clone() };
        let only_in_two = OperationStep { from: "b".into(), to: "d".into(), ability: "z".into(), cost: 1.0, detection_risk: 0.1, reversibility: 0.9, params };
        let op1 = Operation::from_steps(vec![shared.clone(), only_in_one]);
        let op2 = Operation::from_steps(vec![shared.clone(), only_in_two]);
        let points = choke_points(&[op1, op2]);
        assert_eq!(points, vec![("a".to_string(), "b".to_string(), "x".to_string())]);
    }

    #[test]
    fn editing_one_candidate_never_mutates_another() {
        let g = fixture();
        let all = generate_candidates(&g, "target:10.10.11.5", "access:10.10.11.5:admin:user", &HashSet::new(), 5, 10);
        let mut candidate_2 = all[1].clone();
        candidate_2.edit_step(0, "custom_ability".to_string()).unwrap();
        assert_eq!(candidate_2.steps[0].ability, "custom_ability");
        assert_ne!(all[1].steps[0].ability, "custom_ability", "editing the clone must not mutate the original candidate");
    }

    #[test]
    fn derivation_returns_the_fact_label() {
        let g = fixture();
        assert_eq!(derivation(&g, "cred:10.10.11.5:admin:hunter2"), Some("admin (password)".to_string()));
        assert_eq!(derivation(&g, "nonexistent"), None);
    }
}
