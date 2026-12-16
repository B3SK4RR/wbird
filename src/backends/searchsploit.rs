use crate::backends::{Ability, AbilityParams, RiskScore};

pub struct Searchsploit;

impl Ability for Searchsploit {
    fn id(&self) -> &'static str { "searchsploit_lookup" }
    fn name(&self) -> &'static str { "searchsploit" }
    fn category(&self) -> &'static str { "vuln-scan" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let query = params.get("query").ok_or("missing required param: query")?;
        Ok(format!("searchsploit --disable-colour {query}"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["query"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.0, reversibility: 1.0, blast_radius: 0.1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command() {
        let p = AbilityParams::new().with("query", "Apache 2.4.49");
        let cmd = Searchsploit.build_command(&p).unwrap();
        assert_eq!(cmd, "searchsploit --disable-colour Apache 2.4.49");
    }

    #[test]
    fn requires_query() {
        let p = AbilityParams::new();
        assert_eq!(Searchsploit.build_command(&p).unwrap_err(), "missing required param: query");
    }
}
