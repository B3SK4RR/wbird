//! sqlite cache for the intel feeds. See the module docs in `mod.rs` for the size budget.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};

use super::{Epss, Kev, PocRef};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS kev(cve TEXT PRIMARY KEY, date_added TEXT NOT NULL, known_ransomware INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS epss(cve TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL, model_date TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS poc_ref(cve TEXT NOT NULL, url TEXT NOT NULL, source TEXT NOT NULL, in_cve_references INTEGER NOT NULL, PRIMARY KEY(cve, url));
CREATE TABLE IF NOT EXISTS feed_meta(source TEXT PRIMARY KEY, last_refreshed INTEGER NOT NULL, marker TEXT);
";

pub struct Cache {
    conn: Mutex<Connection>,
}

fn e(x: rusqlite::Error) -> String {
    x.to_string()
}

impl Cache {
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|x| format!("cannot open intel cache {}: {x}", path.display()))?;
        Self::init(conn)
    }

    pub fn in_memory() -> Result<Self, String> {
        Self::init(Connection::open_in_memory().map_err(e)?)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(e)?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        conn.execute_batch(SCHEMA).map_err(e)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn last_refreshed(&self, source: &str) -> Option<i64> {
        self.c().query_row("SELECT last_refreshed FROM feed_meta WHERE source=?1", [source], |r| r.get(0)).optional().ok().flatten()
    }

    pub fn marker(&self, source: &str) -> Option<String> {
        self.c()
            .query_row("SELECT marker FROM feed_meta WHERE source=?1", [source], |r| r.get::<_, Option<String>>(0))
            .optional()
            .ok()
            .flatten()
            .flatten()
    }

    fn set_meta(conn: &Connection, source: &str, now: i64, marker: Option<&str>) -> Result<(), String> {
        conn.execute(
            "INSERT INTO feed_meta(source,last_refreshed,marker) VALUES(?1,?2,?3)
             ON CONFLICT(source) DO UPDATE SET last_refreshed=?2, marker=COALESCE(?3, marker)",
            params![source, now, marker],
        )
        .map_err(e)?;
        Ok(())
    }

    /// Records a successful check without changing data (feed was not modified).
    pub fn touch(&self, source: &str, now: i64) -> Result<(), String> {
        Self::set_meta(&self.c(), source, now, None)
    }

    pub fn replace_kev(&self, rows: &[Kev], marker: &str, now: i64) -> Result<(), String> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("DELETE FROM kev", []).map_err(e)?;
        {
            let mut st = tx.prepare("INSERT OR REPLACE INTO kev(cve,date_added,known_ransomware) VALUES(?1,?2,?3)").map_err(e)?;
            for k in rows {
                st.execute(params![k.cve.to_ascii_uppercase(), k.date_added, k.known_ransomware]).map_err(e)?;
            }
        }
        Self::set_meta(&tx, "kev", now, Some(marker))?;
        tx.commit().map_err(e)
    }

    pub fn replace_epss(&self, rows: &[Epss], now: i64) -> Result<(), String> {
        if rows.is_empty() {
            return Err("epss feed was empty, keeping the cached scores".into());
        }
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("DELETE FROM epss", []).map_err(e)?;
        {
            let mut st = tx.prepare("INSERT OR REPLACE INTO epss(cve,score,percentile,model_date) VALUES(?1,?2,?3,?4)").map_err(e)?;
            for r in rows {
                st.execute(params![r.cve.to_ascii_uppercase(), r.score, r.percentile, r.model_date]).map_err(e)?;
            }
        }
        Self::set_meta(&tx, "epss", now, None)?;
        tx.commit().map_err(e)
    }

    pub fn replace_pocs(&self, cve: &str, rows: &[PocRef], meta_key: &str, now: i64) -> Result<(), String> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("DELETE FROM poc_ref WHERE cve=?1", [cve]).map_err(e)?;
        {
            let mut st = tx.prepare("INSERT OR REPLACE INTO poc_ref(cve,url,source,in_cve_references) VALUES(?1,?2,?3,?4)").map_err(e)?;
            for p in rows {
                st.execute(params![cve, p.url, p.source, p.in_cve_references]).map_err(e)?;
            }
        }
        Self::set_meta(&tx, meta_key, now, None)?;
        tx.commit().map_err(e)
    }

    pub fn get_kev(&self, cve: &str) -> Result<Option<Kev>, String> {
        self.c()
            .query_row("SELECT cve,date_added,known_ransomware FROM kev WHERE cve=?1", [cve], |r| {
                Ok(Kev { cve: r.get(0)?, date_added: r.get(1)?, known_ransomware: r.get(2)? })
            })
            .optional()
            .map_err(e)
    }

    pub fn get_epss(&self, cve: &str) -> Result<Option<Epss>, String> {
        self.c()
            .query_row("SELECT cve,score,percentile,model_date FROM epss WHERE cve=?1", [cve], |r| {
                Ok(Epss { cve: r.get(0)?, score: r.get(1)?, percentile: r.get(2)?, model_date: r.get(3)? })
            })
            .optional()
            .map_err(e)
    }

    pub fn get_pocs(&self, cve: &str) -> Result<Vec<PocRef>, String> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT cve,url,source,in_cve_references FROM poc_ref WHERE cve=?1 ORDER BY in_cve_references DESC, url")
            .map_err(e)?;
        let rows = st
            .query_map([cve], |r| Ok(PocRef { cve: r.get(0)?, url: r.get(1)?, source: r.get(2)?, in_cve_references: r.get(3)? }))
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }
}
