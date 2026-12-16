use crate::backends::{Ability, AbilityParams, RiskScore};

pub struct NetExec;

impl Ability for NetExec {
    fn id(&self) -> &'static str { "netexec_smb_auth_check" }
    fn name(&self) -> &'static str { "NetExec" }
    fn category(&self) -> &'static str { "credential-access" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let target = params.get("target").ok_or("missing required param: target")?;
        let username = params.get("username").ok_or("missing required param: username")?;
        let password = params.get("password").ok_or("missing required param: password")?;
        Ok(format!("nxc smb {target} -u {username} -p {password}"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["target", "username", "password"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.5, reversibility: 1.0, blast_radius: 0.7 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command() {
        let p = AbilityParams::new().with("target", "10.10.11.5").with("username", "admin").with("password", "hunter2");
        assert_eq!(NetExec.build_command(&p).unwrap(), "nxc smb 10.10.11.5 -u admin -p hunter2");
    }

    #[test]
    fn requires_password() {
        let p = AbilityParams::new().with("target", "10.10.11.5").with("username", "admin");
        assert_eq!(NetExec.build_command(&p).unwrap_err(), "missing required param: password");
    }
}
