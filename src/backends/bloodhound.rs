use crate::backends::{Ability, AbilityParams, RiskScore};

pub struct BloodHoundCollect;

impl Ability for BloodHoundCollect {
    fn id(&self) -> &'static str { "bloodhound_rusthound_collect" }
    fn name(&self) -> &'static str { "BloodHound (rusthound)" }
    fn category(&self) -> &'static str { "lateral-movement" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let domain = params.get("domain").ok_or("missing required param: domain")?;
        let dc = params.get("dc").ok_or("missing required param: dc")?;
        let outdir = params.get("outdir").ok_or("missing required param: outdir")?;
        let username = params.get("username").unwrap_or("");
        let password = params.get("password").unwrap_or("");
        Ok(format!("rusthound -d {domain} -u '{username}' -p '{password}' -n {dc} -z -o {outdir}"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["domain", "dc", "outdir", "username", "password"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.6, reversibility: 1.0, blast_radius: 0.4 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_anonymous_by_default() {
        let p = AbilityParams::new().with("domain", "corp.local").with("dc", "10.10.11.5").with("outdir", "/tmp/bh");
        assert_eq!(
            BloodHoundCollect.build_command(&p).unwrap(),
            "rusthound -d corp.local -u '' -p '' -n 10.10.11.5 -z -o /tmp/bh"
        );
    }

    #[test]
    fn requires_outdir() {
        let p = AbilityParams::new().with("domain", "corp.local").with("dc", "10.10.11.5");
        assert_eq!(BloodHoundCollect.build_command(&p).unwrap_err(), "missing required param: outdir");
    }
}
