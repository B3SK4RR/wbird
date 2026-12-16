use crate::backends::{Ability, AbilityParams, RiskScore};

/// Generic shellcode-mutation step ("ShellForge-style" per spec, not one specific canonical
/// tool) — a stand-in CLI shape for whatever mutation/encoder engine is actually wired in later.
pub struct ShellForge;

impl Ability for ShellForge {
    fn id(&self) -> &'static str { "shellforge_mutate" }
    fn name(&self) -> &'static str { "ShellForge-style mutation" }
    fn category(&self) -> &'static str { "payload-delivery" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let input = params.get("input_bin").ok_or("missing required param: input_bin")?;
        let output = params.get("output_bin").ok_or("missing required param: output_bin")?;
        let iterations = params.get("iterations").unwrap_or("1");
        Ok(format!("shellforge -i {input} -o {output} -iterations {iterations}"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["input_bin", "output_bin", "iterations"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.3, reversibility: 1.0, blast_radius: 0.1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command_with_default_iterations() {
        let p = AbilityParams::new().with("input_bin", "payload.bin").with("output_bin", "mutated.bin");
        assert_eq!(ShellForge.build_command(&p).unwrap(), "shellforge -i payload.bin -o mutated.bin -iterations 1");
    }

    #[test]
    fn requires_output_bin() {
        let p = AbilityParams::new().with("input_bin", "payload.bin");
        assert_eq!(ShellForge.build_command(&p).unwrap_err(), "missing required param: output_bin");
    }
}
