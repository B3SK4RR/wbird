/// Static v1 lookup table: per-edge-ability (detection_risk, reversibility). Not learned, not
/// derived from a backend — just two numbers per ability kind.
pub fn edge_risk(ability: &str) -> (f64, f64) {
    match ability {
        "has_service" => (0.0, 1.0),
        "has_credential" | "service_credential" => (0.5, 0.8),
        "has_access" | "service_access" => (0.6, 0.5),
        _ => (0.5, 0.5),
    }
}
