use crate::backends::{Ability, AbilityParams, RiskScore};

pub struct ScareCrow;

impl Ability for ScareCrow {
    fn id(&self) -> &'static str { "scarecrow_loader" }
    fn name(&self) -> &'static str { "ScareCrow" }
    fn category(&self) -> &'static str { "payload-delivery" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let input = params.get("input_shellcode").ok_or("missing required param: input_shellcode")?;
        let loader = params.get("loader").unwrap_or("dll");
        let output_type = params.get("output_type").unwrap_or("dll");
        Ok(format!("ScareCrow -I {input} -Loader {loader} -O {output_type}"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["input_shellcode", "loader", "output_type"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.3, reversibility: 1.0, blast_radius: 0.1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command_with_defaults() {
        let p = AbilityParams::new().with("input_shellcode", "beacon.bin");
        assert_eq!(ScareCrow.build_command(&p).unwrap(), "ScareCrow -I beacon.bin -Loader dll -O dll");
    }

    #[test]
    fn requires_input_shellcode() {
        let p = AbilityParams::new();
        assert_eq!(ScareCrow.build_command(&p).unwrap_err(), "missing required param: input_shellcode");
    }
}
