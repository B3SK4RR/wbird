use crate::backends::{Ability, AbilityParams, RiskScore};

/// evilginx2's own console (phishlets/lures) is interactive; this only builds the startup
/// invocation pointed at a prepared phishlets/config dir — lure setup happens inside its console.
pub struct Evilginx2;

impl Ability for Evilginx2 {
    fn id(&self) -> &'static str { "evilginx2_launch" }
    fn name(&self) -> &'static str { "evilginx2" }
    fn category(&self) -> &'static str { "phishing" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let phishlets_dir = params.get("phishlets_dir").ok_or("missing required param: phishlets_dir")?;
        let config_dir = params.get("config_dir").ok_or("missing required param: config_dir")?;
        Ok(format!("evilginx -p {phishlets_dir} -c {config_dir}"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["phishlets_dir", "config_dir"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.4, reversibility: 1.0, blast_radius: 1.0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command() {
        let p = AbilityParams::new().with("phishlets_dir", "./phishlets").with("config_dir", "./config");
        assert_eq!(Evilginx2.build_command(&p).unwrap(), "evilginx -p ./phishlets -c ./config");
    }

    #[test]
    fn requires_config_dir() {
        let p = AbilityParams::new().with("phishlets_dir", "./phishlets");
        assert_eq!(Evilginx2.build_command(&p).unwrap_err(), "missing required param: config_dir");
    }
}
