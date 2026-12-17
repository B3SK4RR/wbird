use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusqlite::Connection;

use super::*;

const SCHEMA: &str = "
CREATE TABLE engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER, last_touched INTEGER);
CREATE TABLE targets(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagements(id), host TEXT NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER, UNIQUE(engagement_id, host));
CREATE TABLE services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER, PRIMARY KEY(target_id, port, proto));
CREATE TABLE credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id, principal, secret));
CREATE TABLE access_levels(target_id INTEGER, principal TEXT, level TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id, principal, level));
CREATE TABLE findings(target_id INTEGER NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, name TEXT, cve TEXT, severity TEXT, port INTEGER, proto TEXT, service TEXT, source_rule TEXT, evidence TEXT, last_seen INTEGER NOT NULL, PRIMARY KEY(target_id,source,ref));
";

static N: AtomicU64 = AtomicU64::new(0);

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new(name: &str) -> Scratch {
        let n = N.fetch_add(1, Ordering::SeqCst);
        Scratch(std::env::temp_dir().join(format!("wbird-orch-{}-{n}-{name}.db", std::process::id())))
    }
    fn path(&self) -> String {
        self.0.to_str().unwrap().to_string()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm", "-journal"] {
            let mut p = self.0.clone().into_os_string();
            p.push(s);
            let _ = std::fs::remove_file(std::path::PathBuf::from(p));
        }
    }
}

/// One authorized target with an open nginx https service — enough for searchsploit/nuclei to be
/// frontier actions. `authorized` toggles the authorization timestamp.
fn seed(path: &str, authorized: bool) {
    let c = Connection::open(path).unwrap();
    c.execute_batch(SCHEMA).unwrap();
    c.execute("INSERT INTO engagements(id,label,created,last_touched) VALUES (1,'lab',0,1)", []).unwrap();
    let auth = if authorized { "1700000000" } else { "NULL" };
    c.execute(&format!("INSERT INTO targets(id,engagement_id,host,authorized_at) VALUES (1,1,'10.10.11.5',{auth})"), []).unwrap();
    c.execute("INSERT INTO services(target_id,port,proto,state,canon,product,version) VALUES (1,443,'tcp','open','https','nginx','1.20')", []).unwrap();
}

const SEARCHSPLOIT_JSON: &str = r#"{"SEARCH":"nginx 1.20","RESULTS_EXPLOIT":[
    {"Title":"Nginx 1.20.0 - Denial of Service","EDB-ID":"50973","Path":"/x/50973.py","Codes":""},
    {"Title":"Nginx resolver off-by-one","EDB-ID":"49999","Path":"/x/49999.txt","Codes":"CVE-2021-23017"}
],"RESULTS_SHELLCODE":[]}"#;

/// Returns canned output per tool, so the loop runs with no real tools: searchsploit JSON with two
/// exploit rows, one nuclei finding, nothing for anything else. Records every argv it was asked.
#[derive(Default)]
struct MockExecutor {
    calls: std::sync::Mutex<Vec<Vec<String>>>,
}
impl Executor for MockExecutor {
    fn run(&self, argv: &[String], _timeout: Duration) -> RunOutcome {
        self.calls.lock().unwrap().push(argv.to_vec());
        let tool = argv.first().map(String::as_str).unwrap_or("");
        let stdout = match tool {
            "searchsploit" => SEARCHSPLOIT_JSON.to_string(),
            "nuclei" => "[CVE-2021-23017] [dns] [high] https://10.10.11.5:443\n".to_string(),
            _ => String::new(),
        };
        RunOutcome { exit_code: Some(0), stdout, stderr: String::new(), secs: 0.1 }
    }
}

fn findings_count(path: &str) -> i64 {
    Connection::open(path).unwrap().query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0)).unwrap()
}

#[test]
fn it_auto_fires_safe_recon_records_facts_and_queues_intrusive_for_the_operator() {
    let s = Scratch::new("loop");
    seed(&s.path(), true);
    let exec = MockExecutor::default();
    let report = orchestrate(&s.path(), Some(1), &SafetyPolicy::default(), &exec).unwrap();

    // It fired the two safe recon tools, by themselves, without a human.
    let fired: Vec<&str> = report.actions.iter().map(|a| a.ability.as_str()).collect();
    assert!(fired.contains(&"searchsploit_lookup"), "fired: {fired:?}");
    assert!(fired.contains(&"nuclei_scan"), "fired: {fired:?}");

    // searchsploit's output became real facts in the store (the closed loop).
    let ss = report.actions.iter().find(|a| a.ability == "searchsploit_lookup").unwrap();
    assert_eq!(ss.facts_recorded, 2, "{}", ss.note);
    assert!(findings_count(&s.path()) >= 3, "searchsploit's 2 + nuclei's 1 finding landed");

    // Metasploit (intrusive, high detection/blast) was NOT run — it's on the operator's queue.
    let blocked: Vec<&str> = report.blocked.iter().map(|b| b.ability.as_str()).collect();
    assert!(blocked.contains(&"metasploit_exploit"), "blocked queue: {:?}", report.blocked);
    assert!(exec.calls.lock().unwrap().iter().all(|argv| argv.first().map(String::as_str) != Some("msfconsole")), "no exploit was ever executed");

    // The safe frontier drained, so the loop stopped on its own.
    assert_eq!(report.stop, StopReason::Fixpoint);
}

#[test]
fn an_unauthorized_host_is_never_fired_against() {
    let s = Scratch::new("unauth");
    seed(&s.path(), false); // authorized_at = NULL
    let exec = MockExecutor::default();
    let report = orchestrate(&s.path(), Some(1), &SafetyPolicy::default(), &exec).unwrap();

    assert!(report.actions.is_empty(), "nothing is run against an unauthorized host");
    assert!(exec.calls.lock().unwrap().is_empty(), "the executor was never called");
    assert!(report.blocked.iter().any(|b| b.reason.contains("not authorized")));
    assert_eq!(report.stop, StopReason::NothingFireable);
}

#[test]
fn an_empty_store_fires_nothing() {
    let s = Scratch::new("empty");
    let c = Connection::open(s.path()).unwrap();
    c.execute_batch(SCHEMA).unwrap();
    c.execute("INSERT INTO engagements(id,label,created,last_touched) VALUES (1,'lab',0,1)", []).unwrap();
    let exec = MockExecutor::default();
    let report = orchestrate(&s.path(), Some(1), &SafetyPolicy::default(), &exec).unwrap();
    assert!(report.actions.is_empty());
    assert_eq!(report.stop, StopReason::NothingFireable);
}
