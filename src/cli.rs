//! Command-line parsing for the `wbird` binary. Lives in the library so the flag handling is
//! unit-testable without spawning a process.

use crate::session::DEFAULT_MAX_CANDIDATES;

#[derive(Debug, Clone, PartialEq)]
pub struct Args {
    pub db_path: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub demo: bool,
    pub theme: String,
    /// `--engagement <id>`. `None` means "the most recently touched engagement".
    pub engagement: Option<i64>,
    /// `--max-candidates <n|all>`. `usize::MAX` for `all`.
    pub max_candidates: usize,
    /// `--export-bloodhound <out.json>`: write the attack graph as a BloodHound OpenGraph file and exit.
    pub export_bloodhound: Option<String>,
    /// `--orchestrate`: run the autonomous safe-recon loop instead of the interactive planner.
    pub orchestrate: bool,
}

/// Parses everything after the program name. The fact-store path may appear anywhere among the
/// flags. Errors name the offending flag, so the binary can print them and exit non-zero.
pub fn parse_args<I: IntoIterator<Item = String>>(argv: I) -> Result<Args, String> {
    let mut db_path: Option<String> = None;
    let mut from = None;
    let mut to = None;
    let mut demo = false;
    let mut theme = "dark".to_string();
    let mut engagement = None;
    let mut max_candidates = DEFAULT_MAX_CANDIDATES;
    let mut export_bloodhound = None;
    let mut orchestrate = false;

    let mut iter = argv.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--from" => from = iter.next(),
            "--to" => to = iter.next(),
            "--demo" => demo = true,
            "--orchestrate" => orchestrate = true,
            "--export-bloodhound" => {
                export_bloodhound = Some(iter.next().ok_or("--export-bloodhound needs an output file path")?);
            }
            "--db" => db_path = Some(iter.next().ok_or("--db needs a fact-store path")?),
            "--theme" => theme = iter.next().unwrap_or(theme),
            "--engagement" => {
                let v = iter.next().ok_or("--engagement needs an integer engagement id")?;
                engagement = Some(v.parse::<i64>().map_err(|_| format!("--engagement must be an integer, got '{v}'"))?);
            }
            "--max-candidates" => {
                let v = iter.next().ok_or("--max-candidates needs a positive integer or 'all'")?;
                max_candidates = parse_max_candidates(&v)?;
            }
            flag if flag.starts_with("--") => return Err(format!("unknown flag '{flag}'")),
            other => db_path = Some(other.to_string()),
        }
    }

    Ok(Args {
        db_path: db_path.unwrap_or_else(|| "fixtures/sample.db".to_string()),
        from,
        to,
        demo,
        theme,
        engagement,
        max_candidates,
        export_bloodhound,
        orchestrate,
    })
}

fn parse_max_candidates(v: &str) -> Result<usize, String> {
    if v == "all" {
        return Ok(usize::MAX);
    }
    match v.parse::<usize>() {
        Ok(n) if n >= 1 => Ok(n),
        _ => Err(format!("--max-candidates must be a positive integer or 'all', got '{v}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, String> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn defaults_when_no_flags() {
        let a = parse(&[]).unwrap();
        assert_eq!(a.db_path, "fixtures/sample.db");
        assert_eq!(a.engagement, None);
        assert_eq!(a.max_candidates, DEFAULT_MAX_CANDIDATES);
        assert!(!a.demo);
        assert_eq!(a.theme, "dark");
    }

    #[test]
    fn engagement_flag_accepted_after_the_path() {
        let a = parse(&["/tmp/beskar.db", "--engagement", "7"]).unwrap();
        assert_eq!(a.db_path, "/tmp/beskar.db");
        assert_eq!(a.engagement, Some(7));
    }

    #[test]
    fn engagement_flag_accepted_before_the_path() {
        let a = parse(&["--engagement", "7", "/tmp/beskar.db", "--demo"]).unwrap();
        assert_eq!(a.db_path, "/tmp/beskar.db");
        assert_eq!(a.engagement, Some(7));
        assert!(a.demo);
    }

    #[test]
    fn engagement_must_be_an_integer() {
        let err = parse(&["/tmp/beskar.db", "--engagement", "abc"]).unwrap_err();
        assert!(err.contains("integer") && err.contains("abc"), "{err}");
    }

    #[test]
    fn engagement_without_a_value_is_an_error() {
        assert!(parse(&["/tmp/beskar.db", "--engagement"]).is_err());
    }

    #[test]
    fn max_candidates_number_and_all() {
        assert_eq!(parse(&["--max-candidates", "25"]).unwrap().max_candidates, 25);
        assert_eq!(parse(&["--max-candidates", "all"]).unwrap().max_candidates, usize::MAX);
    }

    #[test]
    fn max_candidates_rejects_zero_and_junk() {
        assert!(parse(&["--max-candidates", "0"]).is_err());
        assert!(parse(&["--max-candidates", "-3"]).is_err());
        assert!(parse(&["--max-candidates", "many"]).is_err());
    }

    #[test]
    fn unknown_flag_is_an_error_not_a_path() {
        let err = parse(&["--engagment", "7", "/tmp/beskar.db"]).unwrap_err();
        assert!(err.contains("--engagment"), "{err}");
    }

    #[test]
    fn export_bloodhound_and_db_flags() {
        let a = parse(&["--export-bloodhound", "/tmp/bh.json", "--db", "/tmp/s.db", "--engagement", "3"]).unwrap();
        assert_eq!(a.export_bloodhound.as_deref(), Some("/tmp/bh.json"));
        assert_eq!(a.db_path, "/tmp/s.db");
        assert_eq!(a.engagement, Some(3));
        assert!(parse(&["--export-bloodhound"]).is_err());
        assert_eq!(parse(&[]).unwrap().export_bloodhound, None);
    }

    #[test]
    fn from_to_theme_still_parse() {
        let a = parse(&["p.db", "--from", "target:1.2.3.4", "--to", "access:1.2.3.4:a:b", "--theme", "basic"]).unwrap();
        assert_eq!(a.from.as_deref(), Some("target:1.2.3.4"));
        assert_eq!(a.to.as_deref(), Some("access:1.2.3.4:a:b"));
        assert_eq!(a.theme, "basic");
    }
}
