//! The real `wbird` binary, run as a child process: `--demo` end-to-end, the `--engagement` and
//! `--max-candidates` flags, and error exits. Each test writes its own scratch store.

mod support;

use std::process::{Command, Output};

use support::*;

fn wbird(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wbird")).args(args).output().expect("run wbird binary")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Engagement 1 is a bare target with two services (135 candidates to the default hypothetical
/// escalation objective). Engagement 2 shares the same host string and has one open service only
/// (fewer candidates, 90). Engagement 2 is more recent.
fn two_engagement_store(db: &ScratchDb) {
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "older-bare", 10);
    add_engagement(&conn, 2, "newer-single", 20);
    seed_bare_two_service_target(&conn, 1, "10.10.11.77");
    let t2 = add_target(&conn, 2, "10.10.11.77");
    add_open_service(&conn, t2, 22, "tcp", "ssh");
}

#[test]
fn demo_passes_end_to_end_on_the_bundled_fixture() {
    let fixture = legacy_fixture_path();
    let o = wbird(&["--demo", fixture.to_str().unwrap()]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("2 candidate(s) from target:10.10.11.5"), "{out}");
    assert!(out.contains("end-to-end pass: ok"), "{out}");
    assert!(out.contains("detail for [0], 2 step(s)"), "{out}");
}

#[test]
fn demo_on_a_scoped_store_reports_the_engagement_it_loaded() {
    let db = ScratchDb::new("cli-demo-default");
    two_engagement_store(&db);
    // --max-candidates all so the count itself (not the default 50 cap) distinguishes the two
    // engagements' real candidate totals.
    let o = wbird(&["--demo", db.path_str(), "--max-candidates", "all"]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let out = stdout(&o);
    // Default = most recently touched = engagement 2, which has one open service (ssh): 12 direct
    // phishing-then-payload routes plus 6 routes through that service (metasploit, searchsploit)
    // = 18 pre-access paths, each continuing into one of the 5 access-to-escalation routes
    // (ligolo direct, plus secretsdump/netexec x hashcat/bloodhound) = 18 x 5 = 90. Engagement 1
    // gives 135, so 135 here would mean the wrong engagement's facts leaked in.
    assert!(out.contains("(engagement 2)"), "{out}");
    assert!(out.contains("90 candidate(s) from"), "{out}");
    assert!(!out.contains("135 candidate(s)"), "default must not pull in engagement 1's facts: {out}");
    assert!(out.contains("end-to-end pass: ok"), "{out}");
}

#[test]
fn engagement_flag_selects_the_older_engagement_explicitly() {
    let db = ScratchDb::new("cli-demo-explicit");
    two_engagement_store(&db);
    let o = wbird(&["--demo", db.path_str(), "--engagement", "1", "--max-candidates", "all"]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("(engagement 1)"), "{out}");
    // 27 pre-access paths (see candidates.rs) x 5 access-to-escalation routes = 135.
    assert!(out.contains("135 candidate(s) from"), "engagement 1 has 135 candidates: {out}");
    assert!(out.contains("end-to-end pass: ok"), "{out}");
}

#[test]
fn max_candidates_flag_caps_the_demo_output() {
    let db = ScratchDb::new("cli-cap");
    two_engagement_store(&db);
    let o = wbird(&["--demo", db.path_str(), "--engagement", "1", "--max-candidates", "10"]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    assert!(stdout(&o).contains("10 candidate(s) from"), "{}", stdout(&o));

    let all = wbird(&["--demo", db.path_str(), "--engagement", "1", "--max-candidates", "all"]);
    assert!(all.status.success(), "stderr: {}", stderr(&all));
    assert!(stdout(&all).contains("135 candidate(s) from"), "{}", stdout(&all));
}

#[test]
fn non_integer_engagement_exits_with_usage_error() {
    let db = ScratchDb::new("cli-badid");
    two_engagement_store(&db);
    let o = wbird(&["--demo", db.path_str(), "--engagement", "two"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("must be an integer"), "{}", stderr(&o));
}

#[test]
fn unknown_engagement_id_exits_nonzero_and_names_known_ids() {
    let db = ScratchDb::new("cli-missing");
    two_engagement_store(&db);
    let o = wbird(&["--demo", db.path_str(), "--engagement", "42"]);
    assert_eq!(o.status.code(), Some(1));
    let err = stderr(&o);
    assert!(err.contains("42") && err.contains("1, 2"), "{err}");
}

#[test]
fn engagement_flag_is_rejected_on_a_legacy_store() {
    let fixture = legacy_fixture_path();
    let o = wbird(&["--demo", fixture.to_str().unwrap(), "--engagement", "1"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("pre-engagement"), "{}", stderr(&o));
}

#[test]
fn export_bloodhound_writes_opengraph_and_custom_nodes_files() {
    let db = ScratchDb::new("bh-export");
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "bh", 10);
    seed_bare_two_service_target(&conn, 1, "10.10.11.77");
    drop(conn);
    let out = std::env::temp_dir().join(format!("wbird-bh-{}.json", std::process::id()));
    let o = wbird(&["--export-bloodhound", out.to_str().unwrap(), "--db", db.path_str()]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    assert!(stdout(&o).contains("nodes"), "{}", stdout(&o));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(v["metadata"]["source_kind"], "Wbird");
    assert!(v["graph"]["nodes"].as_array().unwrap().len() > 2);
    let cn = out.with_extension("custom-nodes.json");
    let c: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&cn).unwrap()).unwrap();
    assert!(c["custom_types"]["WbirdHost"].is_object());
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&cn);
}
