//! Per-host authorization as Amban records it: `targets.authorized_at`. A host is authorized only
//! when that column holds a timestamp. Every test uses its own scratch file.

mod support;

use rusqlite::{params, Connection};
use support::*;
use wbird::{host_authorized_now, load_engagement_from_sqlite};

const AUTHORIZED: &str = "10.10.11.5";
const DISCOVERED: &str = "dev.example-scope.test";

/// One engagement with one operator-authorized host and one host Amban only discovered.
fn authorized_and_discovered(db: &ScratchDb) -> (i64, i64) {
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "acme", 100);
    let a = add_target(&conn, 1, AUTHORIZED);
    conn.execute("UPDATE targets SET authorized_at = 1700000000 WHERE id = ?1", params![a]).unwrap();
    let d = add_target(&conn, 1, DISCOVERED); // authorized_at stays NULL, like record_discovered_hosts
    (a, d)
}

#[test]
fn loaded_targets_report_authorized_and_discovered_hosts_differently() {
    let db = ScratchDb::new("auth-load");
    authorized_and_discovered(&db);
    let facts = load_engagement_from_sqlite(db.path_str(), Some(1)).unwrap();

    let a = facts.targets.iter().find(|t| t.host == AUTHORIZED).expect("authorized host loaded");
    let d = facts.targets.iter().find(|t| t.host == DISCOVERED).expect("discovered host loaded");
    assert_eq!(a.authorized_at, Some(1_700_000_000));
    assert!(a.is_authorized());
    assert_eq!(d.authorized_at, None);
    assert!(!d.is_authorized(), "a discovered-only host must not read as authorized");
}

#[test]
fn fresh_check_agrees_with_the_store_for_each_host() {
    let db = ScratchDb::new("auth-fresh");
    authorized_and_discovered(&db);
    assert_eq!(host_authorized_now(db.path_str(), 1, AUTHORIZED), Ok(true));
    assert_eq!(host_authorized_now(db.path_str(), 1, DISCOVERED), Ok(false));
}

#[test]
fn a_host_the_engagement_does_not_record_is_an_error_not_a_yes() {
    let db = ScratchDb::new("auth-unknown");
    authorized_and_discovered(&db);
    assert!(host_authorized_now(db.path_str(), 1, "192.0.2.200").is_err());
    assert!(host_authorized_now(db.path_str(), 99, AUTHORIZED).is_err(), "unknown engagement must not authorize");
}

#[test]
fn revoking_authorization_after_load_is_seen_by_the_fresh_check() {
    // The loaded snapshot is a copy: if the store changes after load, the fresh read is what counts.
    let db = ScratchDb::new("auth-revoke");
    let (a, _) = authorized_and_discovered(&db);
    let loaded = load_engagement_from_sqlite(db.path_str(), Some(1)).unwrap();
    assert!(loaded.targets.iter().any(|t| t.id == a && t.is_authorized()));

    let conn = Connection::open(&db.path).unwrap();
    conn.execute("UPDATE targets SET authorized_at = NULL WHERE id = ?1", params![a]).unwrap();
    drop(conn);

    assert_eq!(host_authorized_now(db.path_str(), 1, AUTHORIZED), Ok(false));
    let reloaded = load_engagement_from_sqlite(db.path_str(), Some(1)).unwrap();
    assert!(!reloaded.targets.iter().find(|t| t.id == a).unwrap().is_authorized());
}

#[test]
fn authorization_in_one_engagement_does_not_leak_to_the_same_host_in_another() {
    let db = ScratchDb::new("auth-two");
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "acme", 100);
    add_engagement(&conn, 2, "globex", 200);
    let a = add_target(&conn, 1, AUTHORIZED);
    conn.execute("UPDATE targets SET authorized_at = 5 WHERE id = ?1", params![a]).unwrap();
    add_target(&conn, 2, AUTHORIZED); // same host string, never authorized in engagement 2
    drop(conn);

    assert_eq!(host_authorized_now(db.path_str(), 1, AUTHORIZED), Ok(true));
    assert_eq!(host_authorized_now(db.path_str(), 2, AUTHORIZED), Ok(false));
    let two = load_engagement_from_sqlite(db.path_str(), Some(2)).unwrap();
    assert!(!two.targets[0].is_authorized());
}

#[test]
fn a_store_without_the_authorized_at_column_treats_every_host_as_not_authorized() {
    // Legacy shape: targets has no authorized_at at all. Must load, and must never authorize.
    let db = ScratchDb::new("auth-legacy-col");
    let conn = Connection::open(&db.path).unwrap();
    conn.execute_batch(
        "CREATE TABLE engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER, last_touched INTEGER);
         CREATE TABLE targets(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL, host TEXT NOT NULL);
         CREATE TABLE services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT);
         CREATE TABLE credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, port INTEGER, proto TEXT, service TEXT);
         CREATE TABLE access_levels(target_id INTEGER, principal TEXT, level TEXT, port INTEGER, proto TEXT, service TEXT);
         INSERT INTO engagements(id, label, created, last_touched) VALUES (1, 'old', 0, 0);
         INSERT INTO targets(id, engagement_id, host) VALUES (1, 1, '10.10.11.5');",
    )
    .unwrap();
    drop(conn);

    let facts = load_engagement_from_sqlite(db.path_str(), Some(1)).unwrap();
    assert_eq!(facts.targets.len(), 1);
    assert!(!facts.targets[0].is_authorized());
    assert!(host_authorized_now(db.path_str(), 1, "10.10.11.5").is_ok_and(|v| !v), "no column must read as not authorized");
}
