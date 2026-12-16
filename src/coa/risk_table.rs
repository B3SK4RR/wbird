/// Per-edge-ability (detection_risk, reversibility). Checks the real backend registry first —
/// so an edge labeled e.g. `metasploit_exploit` gets that backend's own declared risk(), not a
/// guess — and only falls back to a generic bucket for the handful of synthetic edge kinds that
/// just restate an already-observed Amban fact (`has_service`, `has_credential`, ...) and don't
/// correspond to any one tool.
pub fn edge_risk(ability: &str) -> (f64, f64) {
    if let Some(backend) = crate::backends::find(ability) {
        let r = backend.risk();
        return (r.detection_risk, r.reversibility);
    }
    match ability {
        "has_service" => (0.0, 1.0),
        "has_credential" | "service_credential" => (0.5, 0.8),
        "has_access" | "service_access" => (0.6, 0.5),
        _ => (0.5, 0.5),
    }
}
