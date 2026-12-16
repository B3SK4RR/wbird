use crate::backends::{Ability, AbilityParams, RiskScore};

/// Gophish is driven by its REST API (POST /api/campaigns/), not a CLI — this builds that call.
pub struct Gophish;

impl Ability for Gophish {
    fn id(&self) -> &'static str { "gophish_launch_campaign" }
    fn name(&self) -> &'static str { "Gophish" }
    fn category(&self) -> &'static str { "phishing" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let host = params.get("gophish_host").ok_or("missing required param: gophish_host")?;
        let api_key = params.get("api_key").ok_or("missing required param: api_key")?;
        let campaign_name = params.get("campaign_name").ok_or("missing required param: campaign_name")?;
        let template_name = params.get("template_name").ok_or("missing required param: template_name")?;
        let group_name = params.get("group_name").ok_or("missing required param: group_name")?;
        Ok(format!(
            "curl -s -X POST https://{host}/api/campaigns/ -H \"Authorization: Bearer {api_key}\" -H \"Content-Type: application/json\" -d '{{\"name\":\"{campaign_name}\",\"template\":{{\"name\":\"{template_name}\"}},\"groups\":[{{\"name\":\"{group_name}\"}}]}}'"
        ))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["gophish_host", "api_key", "campaign_name", "template_name", "group_name"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.5, reversibility: 1.0, blast_radius: 1.0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command() {
        let p = AbilityParams::new()
            .with("gophish_host", "10.10.14.5:3333")
            .with("api_key", "abc123")
            .with("campaign_name", "Q4 Review")
            .with("template_name", "IT Password Reset")
            .with("group_name", "Finance");
        let cmd = Gophish.build_command(&p).unwrap();
        assert_eq!(cmd, "curl -s -X POST https://10.10.14.5:3333/api/campaigns/ -H \"Authorization: Bearer abc123\" -H \"Content-Type: application/json\" -d '{\"name\":\"Q4 Review\",\"template\":{\"name\":\"IT Password Reset\"},\"groups\":[{\"name\":\"Finance\"}]}'");
    }

    #[test]
    fn requires_api_key() {
        let p = AbilityParams::new().with("gophish_host", "10.10.14.5:3333");
        assert_eq!(Gophish.build_command(&p).unwrap_err(), "missing required param: api_key");
    }
}
