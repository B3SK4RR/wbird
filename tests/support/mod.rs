//! Test-only helpers: build scratch fact stores that match the Amban/wbird engagement contract, in
//! an isolated tmp file per test. Nothing here ever opens a real data store.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};

/// A scratch sqlite file under the OS tmp dir, deleted (with its -journal/-wal siblings) on drop.
pub struct ScratchDb {
    pub path: PathBuf,
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

impl ScratchDb {
    pub fn new(name: &str) -> ScratchDb {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("wbird-test-{}-{nanos}-{n}-{name}.db", std::process::id()));
        ScratchDb { path }
    }

    pub fn path_str(&self) -> &str {
        self.path.to_str().expect("tmp path is utf-8")
    }
}

impl Drop for ScratchDb {
    fn drop(&mut self) {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(p));
        }
    }
}

/// Creates the engagement-contract schema in a fresh file: `engagements`, `targets` with
/// `engagement_id` and `UNIQUE(engagement_id, host)`, and the four fact tables with the same
/// columns Amban writes today (services/credentials/access_levels keyed off `target_id`).
pub fn create_contract_store(path: &Path) -> Connection {
    let conn = Connection::open(path).expect("open scratch db");
    conn.execute_batch(CONTRACT_SCHEMA).expect("apply contract schema");
    conn
}

const CONTRACT_SCHEMA: &str = "
CREATE TABLE engagements(
    id INTEGER PRIMARY KEY,
    label TEXT,
    created INTEGER,
    last_touched INTEGER
);
CREATE TABLE targets(
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id),
    host TEXT NOT NULL,
    first_seen INTEGER,
    last_seen INTEGER,
    authorized_at INTEGER,
    UNIQUE(engagement_id, host)
);
CREATE TABLE services(
    target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT,
    product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER,
    PRIMARY KEY(target_id, port, proto)
);
CREATE TABLE credentials(
    target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, source_rule TEXT, run_id INTEGER,
    port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER,
    PRIMARY KEY(target_id, principal, secret)
);
CREATE TABLE access_levels(
    target_id INTEGER, principal TEXT, level TEXT, source_rule TEXT, run_id INTEGER,
    port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER,
    PRIMARY KEY(target_id, principal, level)
);
CREATE TABLE findings(
    target_id INTEGER NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, name TEXT, cve TEXT,
    severity TEXT, port INTEGER, proto TEXT, service TEXT, source_rule TEXT, evidence TEXT, last_seen INTEGER NOT NULL,
    PRIMARY KEY(target_id, source, ref)
);
";

pub fn add_engagement(conn: &Connection, id: i64, label: &str, last_touched: i64) {
    conn.execute(
        "INSERT INTO engagements(id, label, created, last_touched) VALUES (?1, ?2, 0, ?3)",
        params![id, label, last_touched],
    )
    .expect("insert engagement");
}

/// Inserts a target under an engagement and returns its `targets.id`.
pub fn add_target(conn: &Connection, engagement_id: i64, host: &str) -> i64 {
    conn.execute("INSERT INTO targets(engagement_id, host) VALUES (?1, ?2)", params![engagement_id, host])
        .expect("insert target");
    conn.last_insert_rowid()
}

/// Inserts a target with `authorized_at` set, so write-back (`record_facts`) accepts it. Returns
/// its `targets.id`.
pub fn add_authorized_target(conn: &Connection, engagement_id: i64, host: &str) -> i64 {
    conn.execute(
        "INSERT INTO targets(engagement_id, host, authorized_at) VALUES (?1, ?2, 1700000000)",
        params![engagement_id, host],
    )
    .expect("insert authorized target");
    conn.last_insert_rowid()
}

pub fn add_open_service(conn: &Connection, target_id: i64, port: i64, proto: &str, canon: &str) {
    conn.execute(
        "INSERT INTO services(target_id, port, proto, state, canon, product, version) \
         VALUES (?1, ?2, ?3, 'open', ?4, '', '')",
        params![target_id, port, proto, canon],
    )
    .expect("insert service");
}

pub fn add_credential(conn: &Connection, target_id: i64, principal: &str, secret: &str, port: i64, service: &str) {
    conn.execute(
        "INSERT INTO credentials(target_id, principal, secret, kind, port, proto, service) \
         VALUES (?1, ?2, ?3, 'password', ?4, 'tcp', ?5)",
        params![target_id, principal, secret, port, service],
    )
    .expect("insert credential");
}

pub fn add_access(conn: &Connection, target_id: i64, principal: &str, level: &str, port: i64, service: &str) {
    conn.execute(
        "INSERT INTO access_levels(target_id, principal, level, port, proto, service) \
         VALUES (?1, ?2, ?3, ?4, 'tcp', ?5)",
        params![target_id, principal, level, port, service],
    )
    .expect("insert access level");
}

/// Migration helper: upgrades a legacy (pre-engagement) store in place to the contract schema.
/// Every existing target is attached to a new engagement `1` ("legacy"); the fact tables are
/// untouched, since they key off `target_id` and that id is preserved.
pub fn migrate_legacy_store(conn: &Connection) {
    conn.execute_batch(
        "BEGIN;
         CREATE TABLE engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER, last_touched INTEGER);
         INSERT INTO engagements(id, label, created, last_touched) VALUES (1, 'legacy', 0, 0);
         ALTER TABLE targets RENAME TO targets_legacy;
         CREATE TABLE targets(
             id INTEGER PRIMARY KEY,
             engagement_id INTEGER NOT NULL REFERENCES engagements(id),
             host TEXT NOT NULL,
             first_seen INTEGER,
             last_seen INTEGER,
             authorized_at INTEGER,
             UNIQUE(engagement_id, host)
         );
         INSERT INTO targets(id, engagement_id, host, first_seen, last_seen, authorized_at)
             SELECT id, 1, host, first_seen, last_seen, authorized_at FROM targets_legacy;
         DROP TABLE targets_legacy;
         COMMIT;",
    )
    .expect("migrate legacy store");
}

/// Path of the checked-in legacy fixture. Tests copy it; they never open it read-write.
pub fn legacy_fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample.db")
}

/// A bare target with two open services and no credential or access fact. Its default objective
/// is the hypothetical access node, so the number of candidates is set entirely by the graph's
/// phishing and exploit edges: 4 phishing routes x 3 payload routes from the target, plus one
/// exploit route per open service, each continuing into the same 3 payload routes.
pub fn seed_bare_two_service_target(conn: &Connection, engagement_id: i64, host: &str) -> i64 {
    let t = add_target(conn, engagement_id, host);
    add_open_service(conn, t, 22, "tcp", "ssh");
    add_open_service(conn, t, 80, "tcp", "http");
    t
}
