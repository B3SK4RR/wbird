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
