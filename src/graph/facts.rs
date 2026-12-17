use rusqlite::{Connection, OpenFlags, OptionalExtension, ToSql};

pub struct Target {
    pub id: i64,
    pub host: String,
    /// Amban's `targets.authorized_at`, read as-is: `Some(unix seconds)` when the operator
    /// authorized this exact host in this engagement, `None` for a host recorded only as
    /// discovered (for example a subdomain Amban found passively). A store with no such column
    /// reads as `None` for every host: missing authorization is never treated as authorized.
    pub authorized_at: Option<i64>,
}

impl Target {
    /// True only when Amban recorded an authorization timestamp for this host.
    pub fn is_authorized(&self) -> bool {
        self.authorized_at.is_some()
    }
}

pub struct Service {
    pub target_id: i64,
    pub port: i64,
    pub proto: String,
    pub canon: String,
    pub product: String,
    pub version: String,
}

pub struct Credential {
    pub target_id: i64,
    pub principal: String,
    pub secret: String,
    pub kind: String,
    pub port: Option<i64>,
    pub proto: Option<String>,
    pub service: Option<String>,
}

pub struct AccessLevel {
    pub target_id: i64,
    pub principal: String,
    pub level: String,
    pub port: Option<i64>,
    pub proto: Option<String>,
    pub service: Option<String>,
}

/// A finding Amban (or wbird's own write-back) recorded: an exploit candidate from searchsploit,
/// a nuclei scan hit, etc. Read as a graph node so the planner can chain off real results instead
/// of only off hypotheticals.
pub struct Finding {
    pub target_id: i64,
    pub source: String,
    pub r#ref: String,
    pub name: String,
    pub cve: Option<String>,
    pub severity: String,
    pub port: Option<i64>,
    pub proto: Option<String>,
    pub service: Option<String>,
}

#[derive(Default)]
pub struct FactSet {
    /// The engagement these facts were loaded from. `None` only for a legacy store that predates
    /// the `engagements` table (nothing to scope by), or for a store with no engagements at all.
    pub engagement_id: Option<i64>,
    pub targets: Vec<Target>,
    pub services: Vec<Service>,
    pub credentials: Vec<Credential>,
    pub access_levels: Vec<AccessLevel>,
    pub findings: Vec<Finding>,
}

/// One row of Amban's `engagements` table, as listed by [`list_engagements`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngagementInfo {
    pub id: i64,
    pub label: Option<String>,
    pub last_touched: Option<i64>,
}

/// Loads the facts of the most recently touched engagement (max `last_touched`, ties broken by
/// the higher id). Equivalent to [`load_engagement_from_sqlite`] with `None`.
pub fn load_from_sqlite(db_path: &str) -> Result<FactSet, String> {
    load_engagement_from_sqlite(db_path, None)
}

/// Opens the sqlite file at `db_path` read-only and loads one engagement's facts into a FactSet.
///
/// Scoping contract: every row loaded belongs to `engagement` (`targets.engagement_id`), and
/// services/credentials/access levels are reached only through their `target_id` joined to that
/// same engagement. Facts from two engagements are never loaded together, so two engagements that
/// share a host string can never collapse into one graph node.
///
/// `engagement = None` selects the most recently touched engagement. An explicit id that does not
/// exist is an error, not a silent fallback. A legacy store with no `engagement_id` column is
/// loaded whole (it has only one implicit engagement) and rejects an explicit engagement id.
pub fn load_engagement_from_sqlite(db_path: &str, engagement: Option<i64>) -> Result<FactSet, String> {
    let conn = open_read_only(db_path)?;
    if !targets_are_engagement_scoped(&conn)? {
        if let Some(id) = engagement {
            return Err(format!(
                "{db_path} is a pre-engagement store (targets has no engagement_id); cannot select engagement {id}"
            ));
        }
        return load_unscoped(&conn);
    }
    let Some(eng) = resolve_engagement(&conn, db_path, engagement)? else {
        // Scoped store with no engagement rows at all: nothing was ever recorded.
        return Ok(FactSet::default());
    };
    load_scoped(&conn, eng)
}

/// Lists the engagements in the store, most recently touched first. Empty for a legacy store
/// that has no `engagements` table.
pub fn list_engagements(db_path: &str) -> Result<Vec<EngagementInfo>, String> {
    let conn = open_read_only(db_path)?;
    if !table_exists(&conn, "engagements")? {
        return Ok(vec![]);
    }
    collect(
        &conn,
        "SELECT id, label, last_touched FROM engagements ORDER BY last_touched DESC, id DESC",
        &[],
        |r| Ok(EngagementInfo { id: r.get(0)?, label: r.get(1)?, last_touched: r.get(2)? }),
    )
}

fn open_read_only(db_path: &str) -> Result<Connection, String> {
    Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [name],
        |r| r.get(0),
    )
    .map_err(|e| e.to_string())
}

fn targets_are_engagement_scoped(conn: &Connection) -> Result<bool, String> {
    let mut stmt = conn.prepare("PRAGMA table_info(targets)").map_err(|e| e.to_string())?;
    let names = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    for name in names {
        if name.map_err(|e| e.to_string())? == "engagement_id" {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolves the requested engagement to a concrete id. `Ok(None)` means the store has no
/// engagements at all, so there is nothing to load.
fn resolve_engagement(conn: &Connection, db_path: &str, requested: Option<i64>) -> Result<Option<i64>, String> {
    match requested {
        Some(id) => {
            let exists: bool = conn
                .query_row("SELECT EXISTS(SELECT 1 FROM engagements WHERE id = ?1)", [id], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            if exists {
                return Ok(Some(id));
            }
            let known: Vec<String> = list_ids(conn)?.iter().map(|i| i.to_string()).collect();
            Err(format!(
                "no engagement with id {id} in {db_path} (known ids: {})",
                if known.is_empty() { "none".to_string() } else { known.join(", ") }
            ))
        }
        None => conn
            .query_row(
                "SELECT id FROM engagements ORDER BY last_touched DESC, id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string()),
    }
}

fn list_ids(conn: &Connection) -> Result<Vec<i64>, String> {
    collect(conn, "SELECT id FROM engagements ORDER BY id", &[], |r| r.get(0))
}

fn load_scoped(conn: &Connection, eng: i64) -> Result<FactSet, String> {
    let e: &[&dyn ToSql] = &[&eng];
    Ok(FactSet {
        engagement_id: Some(eng),
        targets: collect(
            conn,
            &format!("SELECT id, host, {} FROM targets WHERE engagement_id = ?1 ORDER BY id", authorized_column(conn)?),
            e,
            map_target,
        )?,
        services: collect(
            conn,
            "SELECT s.target_id, s.port, s.proto, s.canon, s.product, s.version \
             FROM services s JOIN targets t ON t.id = s.target_id \
             WHERE t.engagement_id = ?1 AND s.state = 'open' ORDER BY s.rowid",
            e,
            map_service,
        )?,
        credentials: collect(
            conn,
            "SELECT c.target_id, c.principal, c.secret, c.kind, c.port, c.proto, c.service \
             FROM credentials c JOIN targets t ON t.id = c.target_id \
             WHERE t.engagement_id = ?1 ORDER BY c.rowid",
            e,
            map_credential,
        )?,
        access_levels: collect(
            conn,
            "SELECT a.target_id, a.principal, a.level, a.port, a.proto, a.service \
             FROM access_levels a JOIN targets t ON t.id = a.target_id \
             WHERE t.engagement_id = ?1 ORDER BY a.rowid",
            e,
            map_access,
        )?,
        findings: if table_exists(conn, "findings")? {
            collect(
                conn,
                "SELECT f.target_id, f.source, f.ref, f.name, f.cve, f.severity, f.port, f.proto, f.service \
                 FROM findings f JOIN targets t ON t.id = f.target_id \
                 WHERE t.engagement_id = ?1 ORDER BY f.rowid",
                e,
                map_finding,
            )?
        } else {
            vec![]
        },
    })
}

/// Legacy (pre-engagement) store: no scoping is possible, so load every row as before.
fn load_unscoped(conn: &Connection) -> Result<FactSet, String> {
    let none: &[&dyn ToSql] = &[];
    Ok(FactSet {
        engagement_id: None,
        targets: collect(
            conn,
            &format!("SELECT id, host, {} FROM targets ORDER BY id", authorized_column(conn)?),
            none,
            map_target,
        )?,
        services: collect(
            conn,
            "SELECT target_id, port, proto, canon, product, version FROM services WHERE state = 'open' ORDER BY rowid",
            none,
            map_service,
        )?,
        credentials: collect(
            conn,
            "SELECT target_id, principal, secret, kind, port, proto, service FROM credentials ORDER BY rowid",
            none,
            map_credential,
        )?,
        access_levels: collect(
            conn,
            "SELECT target_id, principal, level, port, proto, service FROM access_levels ORDER BY rowid",
            none,
            map_access,
        )?,
        findings: if table_exists(conn, "findings")? {
            collect(
                conn,
                "SELECT target_id, source, ref, name, cve, severity, port, proto, service FROM findings ORDER BY rowid",
                none,
                map_finding,
            )?
        } else {
            vec![]
        },
    })
}

fn map_target(r: &rusqlite::Row) -> rusqlite::Result<Target> {
    Ok(Target { id: r.get(0)?, host: r.get(1)?, authorized_at: r.get(2)? })
}

/// The SQL expression that reads a target's authorization timestamp. A store written before
/// `authorized_at` existed has no such column, and then every host reads as NULL (not authorized).
fn authorized_column(conn: &Connection) -> Result<&'static str, String> {
    let mut stmt = conn.prepare("PRAGMA table_info(targets)").map_err(|e| e.to_string())?;
    let names = stmt.query_map([], |r| r.get::<_, String>(1)).map_err(|e| e.to_string())?;
    for name in names {
        if name.map_err(|e| e.to_string())? == "authorized_at" {
            return Ok("authorized_at");
        }
    }
    Ok("NULL")
}

/// Fresh, read-only check of whether the store, right now, records `host` as authorized in
/// `engagement_id`. Reads the file again instead of trusting an earlier load, so an authorization
/// removed after the GUI loaded is honored. Any failure to read is an `Err`, never `Ok(true)`.
pub fn host_authorized_now(db_path: &str, engagement_id: i64, host: &str) -> Result<bool, String> {
    let conn = open_read_only(db_path)?;
    if !targets_are_engagement_scoped(&conn)? {
        return Err(format!("{db_path} is a pre-engagement store; authorization cannot be scoped"));
    }
    let col = authorized_column(&conn)?;
    let sql = format!("SELECT {col} FROM targets WHERE engagement_id = ?1 AND host = ?2");
    let rows: Vec<Option<i64>> = collect(&conn, &sql, &[&engagement_id, &host], |r| r.get::<_, Option<i64>>(0))?;
    match rows.as_slice() {
        [] => Err(format!("{host} is not a recorded target of engagement {engagement_id}")),
        [one] => Ok(one.is_some()),
        _ => Err(format!("{host} appears {} times in engagement {engagement_id}", rows.len())),
    }
}

fn map_service(r: &rusqlite::Row) -> rusqlite::Result<Service> {
    Ok(Service {
        target_id: r.get(0)?,
        port: r.get(1)?,
        proto: r.get(2)?,
        canon: r.get(3)?,
        product: r.get(4)?,
        version: r.get(5)?,
    })
}

fn map_credential(r: &rusqlite::Row) -> rusqlite::Result<Credential> {
    Ok(Credential {
        target_id: r.get(0)?,
        principal: r.get(1)?,
        secret: r.get(2)?,
        kind: r.get(3)?,
        port: r.get(4)?,
        proto: r.get(5)?,
        service: r.get(6)?,
    })
}

fn map_access(r: &rusqlite::Row) -> rusqlite::Result<AccessLevel> {
    Ok(AccessLevel {
        target_id: r.get(0)?,
        principal: r.get(1)?,
        level: r.get(2)?,
        port: r.get(3)?,
        proto: r.get(4)?,
        service: r.get(5)?,
    })
}

fn map_finding(r: &rusqlite::Row) -> rusqlite::Result<Finding> {
    Ok(Finding {
        target_id: r.get(0)?,
        source: r.get(1)?,
        r#ref: r.get(2)?,
        name: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        cve: r.get(4)?,
        severity: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        port: r.get(6)?,
        proto: r.get(7)?,
        service: r.get(8)?,
    })
}

fn collect<T>(
    conn: &Connection,
    sql: &str,
    params: &[&dyn ToSql],
    map: impl Fn(&rusqlite::Row) -> rusqlite::Result<T>,
) -> Result<Vec<T>, String> {
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params, |r| map(r)).map_err(|e| e.to_string())?;
    rows.map(|row| row.map_err(|e| e.to_string())).collect()
}
