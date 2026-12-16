//! Engagement scoping: facts from two engagements must never be loaded into one graph, even when
//! they share an identical host string. Every test uses its own scratch file.

mod support;

use support::*;
use wbird::{
    graph::{FactGraph, NodeKind},
    list_engagements, load_engagement_from_sqlite, load_from_sqlite, open_session, run_query, QueryResult,
    SessionOptions,
};

const HOST: &str = "10.10.11.5";

/// Two engagements that both contain `HOST`, each with a different admin credential and its own
/// service. Returns (engagement A id, engagement B id) — A is the older one.
fn two_colliding_engagements(db: &ScratchDb) -> (i64, i64) {
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "acme-internal", 100);
    add_engagement(&conn, 2, "globex-external", 500);

    let a = add_target(&conn, 1, HOST);
    add_open_service(&conn, a, 22, "tcp", "ssh");
    add_credential(&conn, a, "admin", "aaa-secret-of-A", 22, "ssh");

    let b = add_target(&conn, 2, HOST);
    add_open_service(&conn, b, 445, "tcp", "smb");
    add_credential(&conn, b, "admin", "bbb-secret-of-B", 445, "smb");
    add_access(&conn, b, "admin", "system", 445, "smb");
    (1, 2)
}

#[test]
fn same_host_in_two_engagements_is_allowed_by_the_contract_but_not_twice_in_one() {
    let db = ScratchDb::new("unique");
    let conn = create_contract_store(&db.path);
    add_engagement(&conn, 1, "a", 1);
    add_engagement(&conn, 2, "b", 1);
    add_target(&conn, 1, HOST);
    add_target(&conn, 2, HOST); // different engagement: fine
    let dup = conn.execute("INSERT INTO targets(engagement_id, host) VALUES (1, ?1)", [HOST]);
    assert!(dup.is_err(), "UNIQUE(engagement_id, host) must reject a second copy of the host in one engagement");
}

#[test]
fn colliding_hosts_never_merge_into_one_graph() {
    let db = ScratchDb::new("merge");
    two_colliding_engagements(&db);

    let a = load_engagement_from_sqlite(db.path_str(), Some(1)).unwrap();
    let ga = FactGraph::from_facts(&a);
    assert_eq!(a.targets.len(), 1);
    assert_eq!(a.credentials.len(), 1, "engagement A must not see B's credential");
    assert_eq!(a.access_levels.len(), 0, "engagement A must not see B's access level");
    assert!(ga.node_index(&format!("cred:{HOST}:admin:aaa-secret-of-A")).is_some());
    assert!(ga.node_index(&format!("cred:{HOST}:admin:bbb-secret-of-B")).is_none());
    assert!(ga.node_index(&format!("service:{HOST}:445:tcp")).is_none());
    let target_nodes = ga.graph.node_weights().filter(|n| n.kind == NodeKind::Target).count();
    assert_eq!(target_nodes, 1, "one host string must give exactly one target node");

    let b = load_engagement_from_sqlite(db.path_str(), Some(2)).unwrap();
    let gb = FactGraph::from_facts(&b);
    assert_eq!(b.credentials.len(), 1);
    assert_eq!(b.access_levels.len(), 1);
    assert!(gb.node_index(&format!("cred:{HOST}:admin:bbb-secret-of-B")).is_some());
    assert!(gb.node_index(&format!("cred:{HOST}:admin:aaa-secret-of-A")).is_none());
}

#[test]
fn the_same_query_answers_differently_per_engagement() {
    let db = ScratchDb::new("query");
    two_colliding_engagements(&db);
    let query = format!("PATH FROM target:{HOST} TO access:{HOST}:admin:system");

    // Engagement A has no access fact for admin:system, so the path must not exist there.
    let ga = FactGraph::from_facts(&load_engagement_from_sqlite(db.path_str(), Some(1)).unwrap());
    assert!(run_query(&ga, &query).is_err(), "A must not reach B's access level via the shared host");

    // Engagement B does, and the path is real.
    let gb = FactGraph::from_facts(&load_engagement_from_sqlite(db.path_str(), Some(2)).unwrap());
    match run_query(&gb, &query).unwrap() {
        QueryResult::Path { nodes, .. } => assert!(nodes.last().unwrap().contains("system")),
        _ => panic!("expected a path in engagement B"),
    }
}

#[test]
fn default_is_the_most_recently_touched_engagement() {
    let db = ScratchDb::new("default");
    two_colliding_engagements(&db); // B has last_touched 500, A has 100
    let facts = load_from_sqlite(db.path_str()).unwrap();
    assert_eq!(facts.engagement_id, Some(2));
    assert_eq!(facts.credentials.len(), 1);
    assert_eq!(facts.credentials[0].secret, "bbb-secret-of-B");
}

#[test]
fn touching_the_older_engagement_makes_it_the_default() {
    let db = ScratchDb::new("retouch");
    two_colliding_engagements(&db);
    let conn = rusqlite::Connection::open(&db.path).unwrap();
    conn.execute("UPDATE engagements SET last_touched = 900 WHERE id = 1", []).unwrap();
    drop(conn);
    assert_eq!(load_from_sqlite(db.path_str()).unwrap().engagement_id, Some(1));
}

#[test]
fn unknown_engagement_is_an_error_that_lists_the_known_ids() {
    let db = ScratchDb::new("unknown");
    two_colliding_engagements(&db);
    let err = load_engagement_from_sqlite(db.path_str(), Some(999)).err().expect("must fail");
    assert!(err.contains("999") && err.contains("1, 2"), "{err}");
}

#[test]
fn list_engagements_is_most_recent_first() {
    let db = ScratchDb::new("list");
    two_colliding_engagements(&db);
    let ids: Vec<i64> = list_engagements(db.path_str()).unwrap().iter().map(|e| e.id).collect();
    assert_eq!(ids, vec![2, 1]);
}

#[test]
fn default_objective_comes_from_the_chosen_engagement_only() {
    let db = ScratchDb::new("objective");
    two_colliding_engagements(&db);

    // Engagement A holds only a credential, so its objective must be A's credential.
    let a = open_session(db.path_str(), &SessionOptions { engagement: Some(1), ..Default::default() }).unwrap();
    assert_eq!(a.to.as_deref(), Some(format!("cred:{HOST}:admin:aaa-secret-of-A").as_str()));

    // Engagement B's objective is its access level, which the shared host string must not leak into A.
    let b = open_session(db.path_str(), &SessionOptions { engagement: Some(2), ..Default::default() }).unwrap();
    assert_eq!(b.to.as_deref(), Some(format!("access:{HOST}:admin:system").as_str()));
    assert_eq!(b.engagement_id, Some(2));
}

#[test]
fn legacy_store_loads_whole_and_rejects_an_engagement_flag() {
    let legacy = legacy_fixture_path();
    let facts = load_from_sqlite(legacy.to_str().unwrap()).unwrap();
    assert_eq!(facts.engagement_id, None);
    assert_eq!((facts.targets.len(), facts.services.len(), facts.credentials.len(), facts.access_levels.len()), (1, 2, 1, 2));

    let err = load_engagement_from_sqlite(legacy.to_str().unwrap(), Some(1)).err().expect("must fail");
    assert!(err.contains("pre-engagement"), "{err}");
}

#[test]
fn migrated_legacy_store_loads_identically_as_engagement_one() {
    let db = ScratchDb::new("migrated");
    std::fs::copy(legacy_fixture_path(), &db.path).expect("copy legacy fixture into tmp");
    {
        let conn = rusqlite::Connection::open(&db.path).unwrap();
        migrate_legacy_store(&conn);
    }
    let facts = load_engagement_from_sqlite(db.path_str(), Some(1)).unwrap();
    assert_eq!(facts.engagement_id, Some(1));
    assert_eq!(
        (facts.targets.len(), facts.services.len(), facts.credentials.len(), facts.access_levels.len()),
        (1, 2, 1, 2),
        "migration must keep every legacy fact, reachable through the same target ids"
    );
    assert_eq!(facts.targets[0].host, "10.10.11.5");
}

#[test]
fn empty_scoped_store_is_an_empty_fact_set_not_an_error() {
    let db = ScratchDb::new("empty");
    let _conn = create_contract_store(&db.path);
    let facts = load_from_sqlite(db.path_str()).unwrap();
    assert_eq!(facts.engagement_id, None);
    assert!(facts.targets.is_empty());
}
