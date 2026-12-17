use crate::backends::{Ability, AbilityParams, RiskScore};

pub struct Nuclei;

impl Ability for Nuclei {
    fn id(&self) -> &'static str { "nuclei_scan" }
    fn name(&self) -> &'static str { "nuclei" }
    fn category(&self) -> &'static str { "vuln-scan" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let target = params.get("target").ok_or("missing required param: target")?;
        let severity = params.get("severity").unwrap_or("medium,high,critical");
        Ok(format!("nuclei -u {target} -as -severity {severity} -silent"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["target", "severity"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.4, reversibility: 1.0, blast_radius: 0.2 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command_with_default_severity() {
        let p = AbilityParams::new().with("target", "https://10.10.11.5:443");
        let cmd = Nuclei.build_command(&p).unwrap();
        assert_eq!(cmd, "nuclei -u https://10.10.11.5:443 -as -severity medium,high,critical -silent");
    }

    #[test]
    fn requires_target() {
        let p = AbilityParams::new();
        assert_eq!(Nuclei.build_command(&p).unwrap_err(), "missing required param: target");
    }
}
