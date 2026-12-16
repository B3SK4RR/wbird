use crate::backends::{Ability, AbilityParams, RiskScore};

/// Report-export step, Ghostwriter or SysReptor depending on `platform`.
pub struct ReportExport;

impl Ability for ReportExport {
    fn id(&self) -> &'static str { "report_export" }
    fn name(&self) -> &'static str { "Ghostwriter/SysReptor export" }
    fn category(&self) -> &'static str { "reporting" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let platform = params.get("platform").ok_or("missing required param: platform")?;
        let host = params.get("host").ok_or("missing required param: host")?;
        let api_key = params.get("api_key").ok_or("missing required param: api_key")?;
        let project_id = params.get("project_id").ok_or("missing required param: project_id")?;
        match platform {
            "ghostwriter" => Ok(format!(
                "curl -s -X POST https://{host}/graphql -H \"Authorization: Bearer {api_key}\" -H \"Content-Type: application/json\" -d '{{\"query\":\"mutation {{ generateReport(projectId: {project_id}) }}\"}}'"
            )),
            "sysreptor" => Ok(format!(
                "curl -s -X GET https://{host}/api/v1/pentestprojects/{project_id}/export/pdf/ -H \"Authorization: Bearer {api_key}\""
            )),
            other => Err(format!("unsupported platform: {other} (expected ghostwriter or sysreptor)")),
        }
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["platform", "host", "api_key", "project_id"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.0, reversibility: 1.0, blast_radius: 0.0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_ghostwriter_command() {
        let p = AbilityParams::new()
            .with("platform", "ghostwriter")
            .with("host", "gw.corp.local")
            .with("api_key", "abc123")
            .with("project_id", "42");
        assert_eq!(ReportExport.build_command(&p).unwrap(), "curl -s -X POST https://gw.corp.local/graphql -H \"Authorization: Bearer abc123\" -H \"Content-Type: application/json\" -d '{\"query\":\"mutation { generateReport(projectId: 42) }\"}'");
    }

    #[test]
    fn builds_sysreptor_command() {
        let p = AbilityParams::new()
            .with("platform", "sysreptor")
            .with("host", "sr.corp.local")
            .with("api_key", "abc123")
            .with("project_id", "42");
        assert_eq!(ReportExport.build_command(&p).unwrap(), "curl -s -X GET https://sr.corp.local/api/v1/pentestprojects/42/export/pdf/ -H \"Authorization: Bearer abc123\"");
    }

    #[test]
    fn rejects_unknown_platform() {
        let p = AbilityParams::new().with("platform", "notion").with("host", "x").with("api_key", "y").with("project_id", "1");
        assert_eq!(ReportExport.build_command(&p).unwrap_err(), "unsupported platform: notion (expected ghostwriter or sysreptor)");
    }
}
