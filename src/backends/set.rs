use crate::backends::{Ability, AbilityParams, RiskScore};

/// SET's menu is interactive with no single documented non-interactive flag set; this drives it
/// via piped stdin menu selections (1=social-engineering, 1=spearphish, 2=mass email, then
/// lhost/lport) — a real, commonly used automation pattern for SET, not an official CLI.
pub struct Set;

impl Ability for Set {
    fn id(&self) -> &'static str { "set_spearphish" }
    fn name(&self) -> &'static str { "SET (Social-Engineer Toolkit)" }
    fn category(&self) -> &'static str { "phishing" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let lhost = params.get("lhost").ok_or("missing required param: lhost")?;
        let lport = params.get("lport").ok_or("missing required param: lport")?;
        Ok(format!("echo -e \"1\\n1\\n2\\n{lhost}\\n{lport}\\n\" | setoolkit"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["lhost", "lport"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.6, reversibility: 0.5, blast_radius: 1.0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command() {
        let p = AbilityParams::new().with("lhost", "10.10.14.5").with("lport", "4444");
        assert_eq!(Set.build_command(&p).unwrap(), "echo -e \"1\\n1\\n2\\n10.10.14.5\\n4444\\n\" | setoolkit");
    }

    #[test]
    fn requires_lport() {
        let p = AbilityParams::new().with("lhost", "10.10.14.5");
        assert_eq!(Set.build_command(&p).unwrap_err(), "missing required param: lport");
    }
}
