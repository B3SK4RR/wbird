//! `wbird` binary: parses the command line and hands off to the library. All the logic lives in
//! the `wbird` library crate (see `src/lib.rs`).

use std::process::exit;

use wbird::{open_session, parse_args, run_demo, run_interactive, SessionOptions};

fn main() {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("wbird: {e}");
            exit(2);
        }
    };

    if let Some(out) = &args.export_bloodhound {
        let res = wbird::load_engagement_from_sqlite(&args.db_path, args.engagement)
            .map(|facts| wbird::FactGraph::from_facts(&facts))
            .and_then(|g| wbird::bloodhound::export_to_files(&g, out));
        match res {
            Ok(line) => print!("{line}"),
            Err(e) => {
                eprintln!("wbird: {e}");
                exit(1);
            }
        }
        return;
    }

    if args.demo {
        match run_demo(&args.db_path, args.engagement, args.max_candidates) {
            Ok(report) => print!("{report}"),
            Err(e) => {
                eprintln!("wbird: {e}");
                exit(1);
            }
        }
        return;
    }

    if args.orchestrate {
        use wbird::orchestrate::{orchestrate, ProcessExecutor, SafetyPolicy, StopReason};
        match orchestrate(&args.db_path, args.engagement, &SafetyPolicy::default(), &ProcessExecutor) {
            Ok(report) => {
                println!("wbird orchestrate — autonomous safe-recon loop ({} pass(es))\n", report.iterations);
                if report.actions.is_empty() {
                    println!("  no action was auto-fired.");
                } else {
                    println!("  ran {} action(s):", report.actions.len());
                    for a in &report.actions {
                        let code = a.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "killed".into());
                        println!("    [exit {code}] {} on {} — {}", a.ability, a.host, a.note);
                        println!("        $ {}", a.command);
                    }
                }
                if !report.blocked.is_empty() {
                    println!("\n  operator queue ({} action(s) need you):", report.blocked.len());
                    for b in &report.blocked {
                        println!("    {} on {} — {}", b.ability, b.host, b.reason);
                    }
                }
                let why = match report.stop {
                    StopReason::Fixpoint => "safe frontier drained",
                    StopReason::MaxIterations => "hit the iteration budget",
                    StopReason::NothingFireable => "nothing was auto-fireable",
                };
                println!("\n  stopped: {why}.");
            }
            Err(e) => {
                eprintln!("wbird: {e}");
                exit(1);
            }
        }
        return;
    }

    let opts = SessionOptions {
        engagement: args.engagement,
        from: args.from,
        to: args.to,
        max_candidates: args.max_candidates,
    };
    let session = match open_session(&args.db_path, &opts) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("wbird: {e}");
            exit(1);
        }
    };
    if let Err(e) = run_interactive(session, &args.theme) {
        eprintln!("wbird: {e}");
        exit(1);
    }
}
