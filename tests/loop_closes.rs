//! End-to-end proof that a fired recon tool's real output closes the loop: parse captured output
//! into facts, write them into the store, reload the store, and see the findings as graph nodes the
//! planner can chain off. This exercises the real code paths (no stubs): `writeback::parse_output`,
//! `writeback::record_facts`, `graph::facts::load_from_sqlite`, and `graph::model::FactGraph`.

mod support;

use support::{add_authorized_target, add_engagement, add_open_service, create_contract_store, ScratchDb};

use wbird::graph::facts::load_from_sqlite;
use wbird::graph::model::{FactGraph, NodeKind};
use wbird::writeback::{parse_output, record_facts};

/// Real searchsploit `-j` JSON for an nginx lookup (abridged, exact field shape).
const SEARCHSPLOIT_JSON: &str = r#"{"SEARCH":"nginx 1.4.0","RESULTS_EXPLOIT":[
    {"Title":"Nginx (Debian Based Distros + Gentoo) - 'logrotate' Local Privilege Escalation","EDB-ID":"40768","Path":"/x/40768.sh","Codes":"CVE-2016-1247"},
    {"Title":"Nginx 1.4.0 (Generic Linux x64) - Remote Overflow","EDB-ID":"32277","Path":"/x/32277.txt","Codes":""}
],"RESULTS_SHELLCODE":[]}"#;

/// Real nuclei `-silent` output: one CVE finding on the https service, one non-finding banner line.
const NUCLEI_OUT: &str = "[INF] Templates loaded\n[CVE-2021-23017] [dns] [high] https://10.10.11.5:443\n";

#[test]
fn a_real_recon_fire_writes_findings_that_reload_as_graph_nodes() {
    let db = ScratchDb::new("loop");
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "lab", 10);
    let tid = add_authorized_target(&conn, 1, "10.10.11.5");
    add_open_service(&conn, tid, 443, "tcp", "http");
    drop(conn); // release the writer so the read-only reload can open the file

    let now = 1_800_000_000;

    // 1. searchsploit: its command names no host, so the fire path supplies the step's host.
    let ss = parse_output("searchsploit_lookup", &[], SEARCHSPLOIT_JSON).expect("searchsploit has a parser");
    assert_eq!(ss.facts.len(), 2, "two exploit candidates recognized from real JSON");
    let wrote = record_facts(db.path_str(), 1, "10.10.11.5", "searchsploit_lookup", &ss.facts, "ss evidence", now).unwrap();
    assert_eq!(wrote.len(), 2, "both candidates written to the store");

    // 2. nuclei: host + port come from the -u url in its argv.
    let nargv: Vec<String> = "nuclei -u https://10.10.11.5:443 -silent".split_whitespace().map(str::to_string).collect();
    let nu = parse_output("nuclei_scan", &nargv, NUCLEI_OUT).expect("nuclei has a parser");
    assert_eq!(nu.facts.len(), 1, "one nuclei finding recognized");
    assert_eq!(nu.host, "10.10.11.5");
    record_facts(db.path_str(), 1, &nu.host, "nuclei_scan", &nu.facts, "nu evidence", now).unwrap();

    // 3. Reload the store the way the GUI does on its next refresh — findings are now real facts.
    let facts = load_from_sqlite(db.path_str()).expect("reload store");
    assert_eq!(facts.findings.len(), 3, "2 searchsploit + 1 nuclei finding survive a round trip");
    assert!(facts.findings.iter().any(|f| f.source == "searchsploit" && f.r#ref == "EDB-40768" && f.cve.as_deref() == Some("CVE-2016-1247")));
    let nuclei = facts.findings.iter().find(|f| f.source == "nuclei").expect("nuclei finding reloaded");
    assert_eq!(nuclei.cve.as_deref(), Some("CVE-2021-23017"));
    assert_eq!(nuclei.port, Some(443));

    // 4. The planner's graph now carries those findings as nodes it can chain off, not guesses.
    let fg = FactGraph::from_facts(&facts);
    let finding_nodes = fg.graph.node_weights().filter(|n| n.kind == NodeKind::Finding).count();
    assert_eq!(finding_nodes, 3, "every recorded finding is a graph node");

    // The nuclei finding (port 443/tcp) attaches to the http service node, so a route can reach it.
    let svc = fg.node_index("service:10.10.11.5:443:tcp").expect("http service node");
    let reaches_a_finding = fg
        .graph
        .neighbors(svc)
        .any(|n| fg.graph[n].kind == NodeKind::Finding);
    assert!(reaches_a_finding, "the service-scoped nuclei finding hangs off its service node");
}
