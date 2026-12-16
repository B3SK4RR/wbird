use crate::backends::{Ability, AbilityParams, RiskScore};

/// Best-effort reconstruction of EvilClippy's documented flag set (-s stomp, -t template,
/// -o output) — verify against the installed version before relying on exact flag order.
pub struct EvilClippy;

impl Ability for EvilClippy {
    fn id(&self) -> &'static str { "evilclippy_stomp" }
    fn name(&self) -> &'static str { "EvilClippy" }
    fn category(&self) -> &'static str { "payload-delivery" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let input = params.get("input_vba").ok_or("missing required param: input_vba")?;
        let template = params.get("template_doc").ok_or("missing required param: template_doc")?;
        let output = params.get("output_doc").ok_or("missing required param: output_doc")?;
        Ok(format!("EvilClippy.exe -s -t {template} -o {output} {input}"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["input_vba", "template_doc", "output_doc"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.5, reversibility: 1.0, blast_radius: 0.2 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command() {
        let p = AbilityParams::new()
            .with("input_vba", "macro.vba")
            .with("template_doc", "template.doc")
            .with("output_doc", "output.doc");
        assert_eq!(EvilClippy.build_command(&p).unwrap(), "EvilClippy.exe -s -t template.doc -o output.doc macro.vba");
    }

    #[test]
    fn requires_output_doc() {
        let p = AbilityParams::new().with("input_vba", "macro.vba").with("template_doc", "template.doc");
        assert_eq!(EvilClippy.build_command(&p).unwrap_err(), "missing required param: output_doc");
    }
}
