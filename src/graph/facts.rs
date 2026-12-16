use rusqlite::{Connection, OpenFlags};

pub struct Target {
    pub id: i64,
    pub host: String,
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

#[derive(Default)]
pub struct FactSet {
    pub targets: Vec<Target>,
    pub services: Vec<Service>,
    pub credentials: Vec<Credential>,
    pub access_levels: Vec<AccessLevel>,
}

/// Opens the sqlite file at `db_path` read-only and loads every row from the 4 tables above
/// (services filtered to state='open') into a FactSet. Return Err(String) on any sqlite error.
pub fn load_from_sqlite(db_path: &str) -> Result<FactSet, String> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| e.to_string())?;
    let mut facts = FactSet::default();

    {
        let mut stmt = conn
            .prepare("SELECT id, host FROM targets")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(Target {
                    id: r.get(0)?,
                    host: r.get(1)?,
                })
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            facts.targets.push(row.map_err(|e| e.to_string())?);
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT target_id, port, proto, canon, product, version \
                 FROM services WHERE state = 'open'",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(Service {
                    target_id: r.get(0)?,
                    port: r.get(1)?,
                    proto: r.get(2)?,
                    canon: r.get(3)?,
                    product: r.get(4)?,
                    version: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            facts.services.push(row.map_err(|e| e.to_string())?);
        }
    }

    {
        let mut stmt = conn
            .prepare("SELECT target_id, principal, secret, kind, port, proto, service FROM credentials")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(Credential {
                    target_id: r.get(0)?,
                    principal: r.get(1)?,
                    secret: r.get(2)?,
                    kind: r.get(3)?,
                    port: r.get(4)?,
                    proto: r.get(5)?,
                    service: r.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            facts.credentials.push(row.map_err(|e| e.to_string())?);
        }
    }

    {
        let mut stmt = conn
            .prepare("SELECT target_id, principal, level, port, proto, service FROM access_levels")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AccessLevel {
                    target_id: r.get(0)?,
                    principal: r.get(1)?,
                    level: r.get(2)?,
                    port: r.get(3)?,
                    proto: r.get(4)?,
                    service: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            facts.access_levels.push(row.map_err(|e| e.to_string())?);
        }
    }

    Ok(facts)
}
