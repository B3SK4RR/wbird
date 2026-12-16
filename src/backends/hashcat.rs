use crate::backends::{Ability, AbilityParams, RiskScore};

pub struct Hashcat;

impl Ability for Hashcat {
    fn id(&self) -> &'static str { "hashcat_crack" }
    fn name(&self) -> &'static str { "hashcat" }
    fn category(&self) -> &'static str { "credential-access" }

    fn build_command(&self, params: &AbilityParams) -> Result<String, String> {
        let hashfile = params.get("hashfile").ok_or("missing required param: hashfile")?;
        let wordlist = params.get("wordlist").ok_or("missing required param: wordlist")?;
        let mode = params.get("mode").unwrap_or("1000");
        Ok(format!("hashcat -m {mode} {hashfile} {wordlist}"))
    }

    fn editable_fields(&self) -> &'static [&'static str] {
        &["hashfile", "wordlist", "mode"]
    }

    fn risk(&self) -> RiskScore {
        RiskScore { detection_risk: 0.0, reversibility: 1.0, blast_radius: 0.1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_command_with_default_mode() {
        let p = AbilityParams::new().with("hashfile", "hashes.txt").with("wordlist", "rockyou.txt");
        assert_eq!(Hashcat.build_command(&p).unwrap(), "hashcat -m 1000 hashes.txt rockyou.txt");
    }

    #[test]
    fn requires_wordlist() {
        let p = AbilityParams::new().with("hashfile", "hashes.txt");
        assert_eq!(Hashcat.build_command(&p).unwrap_err(), "missing required param: wordlist");
    }
}
