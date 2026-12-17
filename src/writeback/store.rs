//! Writes parsed facts into Amban's live SQLite store. The statements mirror Amban's own
//! `Store::upsert_credential` and `Store::upsert_access_level` (mando-recon, src/store.rs): the same
//! column lists, the same `ON CONFLICT ... DO UPDATE` keys, and `last_seen` in unix seconds.
//!
//! Safety under WAL: Amban opens its file with `PRAGMA journal_mode=WAL`, so readers never block
//! this writer and this writer never blocks them. SQLite still allows one writer at a time, so the
//! connection waits up to [`BUSY_WAIT`] for Amban's write lock before failing, and all facts of one
//! fire are written in a single transaction (all or nothing).
//!
//! Provenance: `source_rule` is `wbird:<ability>` on every row written here. Because Amban's upserts
//! overwrite on conflict, a fact that wbird confirms on a row Amban created earlier replaces that
//! row's `kind`, `source_rule` and `evidence`. That is Amban's own conflict behavior, mirrored on
//! purpose, and it is noted in the report.

use std::time::Duration;

use rusqlite::{params, Connection};

use super::parse::NewFact;

/// How long a write waits for Amban to release its write lock before it fails.
pub const BUSY_WAIT: Duration = Duration::from_secs(5);

/// Writes `facts` for `host` in `engagement_id`, tagged with `ability` and the given `evidence`.
/// Returns a plain description of each row written. Secret values are never part of a description.
///
/// Refuses unless `host` is a recorded target of the engagement and is still authorized in the
/// store at this moment, so a fact is never attached to a host that is no longer authorized.
pub fn record_facts(
    db_path: &str,
    engagement_id: i64,
    host: &str,
    ability: &str,
    facts: &[NewFact],
    evidence: &str,
    now_secs: i64,
) -> Result<Vec<String>, String> {
    if facts.is_empty() {
        return Ok(vec![]);
    }
    let mut conn = Connection::open(db_path).map_err(|e| format!("cannot open the store {db_path}: {e}"))?;
    conn.busy_timeout(BUSY_WAIT).map_err(|e| e.to_string())?;
    let tx = conn.transaction().map_err(|e| format!("cannot begin a store write: {e}"))?;

    let rows: Vec<Option<i64>> = {
        let mut st = tx
            .prepare("SELECT id, authorized_at FROM targets WHERE engagement_id = ?1 AND host = ?2")
            .map_err(|e| e.to_string())?;
        let mapped = st
            .query_map(params![engagement_id, host], |r| {
                let id: i64 = r.get(0)?;
                let authorized: Option<i64> = r.get(1)?;
                Ok(authorized.map(|_| id))
            })
            .map_err(|e| e.to_string())?;
        mapped.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };
    let target_id = match rows.as_slice() {
        [Some(id)] => *id,
        [None] => return Err(format!("{host} is not authorized in engagement {engagement_id}, so no fact is written for it")),
        [] => return Err(format!("{host} is not a recorded target of engagement {engagement_id}")),
        _ => return Err(format!("{host} appears more than once in engagement {engagement_id}")),
    };

    let source_rule = format!("wbird:{ability}");
    let mut described = Vec::with_capacity(facts.len());
    for fact in facts {
        match fact {
            NewFact::Credential { principal, secret, kind, port, proto, service } => {
                tx.execute(
                    "INSERT INTO credentials(target_id,principal,secret,kind,source_rule,run_id,port,proto,service,evidence,last_seen)
                     VALUES(?1,?2,?3,?4,?5,NULL,?6,?7,?8,?9,?10)
                     ON CONFLICT(target_id,principal,secret) DO UPDATE SET kind=?4,source_rule=?5,run_id=NULL,port=?6,proto=?7,service=?8,evidence=?9,last_seen=?10",
                    params![target_id, principal, secret, kind, source_rule, port, proto, service, evidence, now_secs],
                )
                .map_err(|e| format!("credential write failed: {e}"))?;
                described.push(format!("credential {principal} ({kind}) on {host}"));
            }
            NewFact::Access { principal, level, port, proto, service } => {
                tx.execute(
                    "INSERT INTO access_levels(target_id,principal,level,source_rule,run_id,port,proto,service,evidence,last_seen)
                     VALUES(?1,?2,?3,?4,NULL,?5,?6,?7,?8,?9)
                     ON CONFLICT(target_id,principal,level) DO UPDATE SET source_rule=?4,run_id=NULL,port=?5,proto=?6,service=?7,evidence=?8,last_seen=?9",
                    params![target_id, principal, level, source_rule, port, proto, service, evidence, now_secs],
                )
                .map_err(|e| format!("access write failed: {e}"))?;
                described.push(format!("access {level} for {principal} on {host}"));
            }
            NewFact::Finding { source, r#ref, name, cve, severity, port, proto, service } => {
                tx.execute(
                    "INSERT INTO findings(target_id,source,ref,name,cve,severity,port,proto,service,source_rule,evidence,last_seen)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
                     ON CONFLICT(target_id,source,ref) DO UPDATE SET name=?4,cve=?5,severity=?6,port=?7,proto=?8,service=?9,source_rule=?10,evidence=?11,last_seen=?12",
                    params![target_id, source, r#ref, name, cve, severity, port, proto, service, source_rule, evidence, now_secs],
                )
                .map_err(|e| format!("finding write failed: {e}"))?;
                described.push(match cve {
                    Some(c) if !c.is_empty() => format!("finding {name} [{c}] ({source}) on {host}"),
                    _ => format!("finding {name} ({source}) on {host}"),
                });
            }
        }
    }
    tx.commit().map_err(|e| format!("the store write did not commit: {e}"))?;
    Ok(described)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writeback::parse::NewFact;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    /// A scratch store with Amban's engagement schema, WAL mode as Amban sets it, and one authorized
    /// host (10.10.11.5) and one discovered-only host (10.99.0.7).
    fn scratch(name: &str) -> String {
        let p = std::env::temp_dir().join(format!("wbird-writeback-{}-{}-{name}.db", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_file(&p);
        let c = Connection::open(&p).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER NOT NULL, last_touched INTEGER NOT NULL);
             CREATE TABLE targets(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagements(id), host TEXT NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER, UNIQUE(engagement_id, host));
             CREATE TABLE credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id,principal,secret));
             CREATE TABLE access_levels(target_id INTEGER, principal TEXT, level TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id,principal,level));
             CREATE TABLE findings(target_id INTEGER NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, name TEXT, cve TEXT, severity TEXT, port INTEGER, proto TEXT, service TEXT, source_rule TEXT, evidence TEXT, last_seen INTEGER NOT NULL, PRIMARY KEY(target_id,source,ref));
             INSERT INTO engagements(id,label,created,last_touched) VALUES (1,'lab',0,0);
             INSERT INTO targets(id,engagement_id,host,authorized_at) VALUES (1,1,'10.10.11.5',1700000000);
             INSERT INTO targets(id,engagement_id,host,authorized_at) VALUES (2,1,'10.99.0.7',NULL);",
        )
        .unwrap();
        p.to_str().unwrap().to_string()
    }

    fn cred(secret: &str) -> NewFact {
        NewFact::Credential { principal: "admin".into(), secret: secret.into(), kind: "confirmed".into(), port: Some(445), proto: Some("tcp".into()), service: Some("smb".into()) }
    }

    #[test]
    fn a_new_credential_lands_with_wbird_provenance() {
        let db = scratch("new");
        let out = record_facts(&db, 1, "10.10.11.5", "netexec_smb_auth_check", &[cred("pw-one")], "evidence A", 1_800_000_000).unwrap();
        assert_eq!(out, vec!["credential admin (confirmed) on 10.10.11.5".to_string()]);
        let c = Connection::open(&db).unwrap();
        let row: (i64, String, String, String, String, Option<i64>, i64, String, String) = c
            .query_row(
                "SELECT target_id, principal, secret, kind, source_rule, run_id, port, proto, evidence FROM credentials",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
            )
            .unwrap();
        assert_eq!(row.0, 1);
        assert_eq!((row.1.as_str(), row.2.as_str(), row.3.as_str()), ("admin", "pw-one", "confirmed"));
        assert_eq!(row.4, "wbird:netexec_smb_auth_check");
        assert_eq!(row.5, None, "run_id is NULL, as Amban writes it without a run");
        assert_eq!((row.6, row.7.as_str(), row.8.as_str()), (445, "tcp", "evidence A"));
    }

    #[test]
    fn the_same_principal_and_secret_is_one_row_and_the_later_write_wins() {
        let db = scratch("upsert");
        record_facts(&db, 1, "10.10.11.5", "netexec_smb_auth_check", &[cred("pw-one")], "first", 100).unwrap();
        record_facts(&db, 1, "10.10.11.5", "netexec_smb_auth_check", &[cred("pw-one")], "second", 200).unwrap();
        let c = Connection::open(&db).unwrap();
        let (n, evidence, seen): (i64, String, i64) = c
            .query_row("SELECT COUNT(*), MAX(evidence), MAX(last_seen) FROM credentials", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap();
        assert_eq!((n, evidence.as_str(), seen), (1, "second", 200));
    }

    #[test]
    fn access_level_upserts_on_principal_and_level() {
        let db = scratch("access");
        let a = NewFact::Access { principal: "session-1".into(), level: "meterpreter".into(), port: None, proto: None, service: None };
        record_facts(&db, 1, "10.10.11.5", "metasploit_exploit", std::slice::from_ref(&a), "x", 100).unwrap();
        record_facts(&db, 1, "10.10.11.5", "metasploit_exploit", std::slice::from_ref(&a), "y", 150).unwrap();
        let c = Connection::open(&db).unwrap();
        let (n, src, lvl): (i64, String, String) = c
            .query_row("SELECT COUNT(*), MAX(source_rule), MAX(level) FROM access_levels", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap();
        assert_eq!((n, src.as_str(), lvl.as_str()), (1, "wbird:metasploit_exploit", "meterpreter"));
    }

    #[test]
    fn a_discovered_only_host_is_refused_and_nothing_is_written() {
        let db = scratch("refuse");
        let err = record_facts(&db, 1, "10.99.0.7", "netexec_smb_auth_check", &[cred("pw")], "x", 1).unwrap_err();
        assert!(err.contains("not authorized"), "{err}");
        let c = Connection::open(&db).unwrap();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn an_unknown_host_or_engagement_is_refused() {
        let db = scratch("unknown");
        assert!(record_facts(&db, 1, "192.0.2.9", "netexec_smb_auth_check", &[cred("pw")], "x", 1).is_err());
        assert!(record_facts(&db, 9, "10.10.11.5", "netexec_smb_auth_check", &[cred("pw")], "x", 1).is_err());
    }

    #[test]
    fn no_facts_means_no_write_and_no_error() {
        let db = scratch("empty");
        assert_eq!(record_facts(&db, 1, "10.10.11.5", "netexec_smb_auth_check", &[], "x", 1).unwrap(), Vec::<String>::new());
    }

    fn finding(reference: &str, cve: Option<&str>, sev: &str) -> NewFact {
        NewFact::Finding {
            source: "nuclei".into(),
            r#ref: reference.into(),
            name: "nginx resolver off-by-one".into(),
            cve: cve.map(str::to_string),
            severity: sev.into(),
            port: Some(443),
            proto: Some("tcp".into()),
            service: Some("http".into()),
        }
    }

    #[test]
    fn a_finding_lands_and_reupserts_in_place() {
        let db = scratch("finding");
        let out = record_facts(&db, 1, "10.10.11.5", "nuclei_scan", &[finding("CVE-2021-23017", Some("CVE-2021-23017"), "high")], "ev1", 100).unwrap();
        assert_eq!(out, vec!["finding nginx resolver off-by-one [CVE-2021-23017] (nuclei) on 10.10.11.5".to_string()]);
        // same (source,ref) with a changed severity updates, does not duplicate
        record_facts(&db, 1, "10.10.11.5", "nuclei_scan", &[finding("CVE-2021-23017", Some("CVE-2021-23017"), "critical")], "ev2", 200).unwrap();
        let c = Connection::open(&db).unwrap();
        let (n, src, sev, seen): (i64, String, String, i64) = c
            .query_row("SELECT COUNT(*), MAX(source_rule), MAX(severity), MAX(last_seen) FROM findings", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap();
        assert_eq!((n, src.as_str(), sev.as_str(), seen), (1, "wbird:nuclei_scan", "critical", 200));
    }

    #[test]
    fn a_finding_on_a_discovered_only_host_is_refused() {
        let db = scratch("finding-refuse");
        let err = record_facts(&db, 1, "10.99.0.7", "nuclei_scan", &[finding("CVE-2021-23017", Some("CVE-2021-23017"), "high")], "x", 1).unwrap_err();
        assert!(err.contains("not authorized"), "{err}");
        let c = Connection::open(&db).unwrap();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }
}
