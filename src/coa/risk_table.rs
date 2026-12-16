/// Per-edge-ability (detection_risk, reversibility). Checks the real backend registry first —
/// so an edge labeled e.g. `metasploit_exploit` gets that backend's own declared risk(), not a
/// guess — and only falls back to a generic bucket for the handful of synthetic edge kinds that
/// just restate an already-observed Amban fact (`has_service`, `has_credential`, ...) and don't
/// correspond to any one tool.
pub fn edge_risk(ability: &str) -> (f64, f64, f64) {
    if let Some(backend) = crate::backends::find(ability) {
        let r = backend.risk();
        return (r.detection_risk, r.reversibility, r.blast_radius);
    }
    // Observed-fact edges only restate a fact Amban already holds, so acting on them reaches nothing.
    match ability {
        "has_service" => (0.0, 1.0, 0.0),
        "has_credential" | "service_credential" => (0.5, 0.8, 0.0),
        "has_access" | "service_access" => (0.6, 0.5, 0.0),
        _ => (0.5, 0.5, 0.5),
    }
}

/// The word a blast-radius figure is shown with. Thresholds are a v1 choice, same spirit as the
/// table above: under 1/3 is "quiet", under 2/3 is "noticeable", and anything above is "loud".
pub fn blast_label(blast_radius: f64) -> &'static str {
    if blast_radius < 1.0 / 3.0 {
        "quiet"
    } else if blast_radius < 2.0 / 3.0 {
        "noticeable"
    } else {
        "loud"
    }
}
