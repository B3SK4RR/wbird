//! intel: a small vulnerability-intelligence cache fusing CISA KEV + EPSS + PoC references, so
//! candidates can be ranked and filtered by real-world exploitability. Metadata and links only:
//! no exploit code is stored, fetched or run here.
//!
//! Storage: a sidecar sqlite file (`intel.db`, see [`default_db_path`]) next to the fact store,
//! never new tables inside Amban's store. Amban owns that schema and its WAL writer; a sidecar
//! cannot collide with it, can be deleted at any time to reset, and keeps wbird read-only on
//! the fact store apart from the existing writeback path.
//!
//! On-disk budget: kev ~1.5k rows (<0.5 MB), epss ~250k rows of (cve, score, percentile)
//! (~10 MB worst case), poc_ref only for cves someone looked up (a few kB each). Target total
//! under 16 MB. NVD is never stored; only the reference urls that look like a PoC.
//!
//! Off the hot path: [`Intel::enrich`] only reads the cache. Network work lives in
//! [`Intel::refresh_if_stale`] / [`Intel::poll`] / [`Intel::lookup_pocs`], meant for a
//! background thread. An unreachable feed returns an error string and leaves the cache as is.

mod cache;
mod fetch;

pub use cache::Cache;
pub use fetch::{Fetcher, HttpFetcher};

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct Kev {
    pub cve: String,
    pub date_added: String,
    pub known_ransomware: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Epss {
    pub cve: String,
    pub score: f64,
    pub percentile: f64,
    pub model_date: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PocRef {
    pub cve: String,
    pub url: String,
    pub source: String,
    /// true when the url is in the cve's own reference list. Gates "trusted enough to arm";
    /// false means link-only.
    pub in_cve_references: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Enrichment {
    pub cve: String,
    pub kev: Option<Kev>,
    pub epss: Option<Epss>,
    pub pocs: Vec<PocRef>,
    pub exploitability: f64,
}

/// Feeds refresh at most this often (kev and epss both publish daily).
pub const DAILY_SECS: i64 = 86_400;
/// Default interval for the cheap "anything new" poll.
pub const DEFAULT_POLL_SECS: i64 = 120;

/// `intel.db` next to the fact store.
pub fn default_db_path(fact_store: &Path) -> PathBuf {
    fact_store.with_file_name("intel.db")
}

/// Fused exploitability in [0,1]. Weights:
///   kev listed        0.60 floor (+0.05 when known ransomware use)
///   epss              + 0.30 * score (score is a 0..1 probability)
///   poc available     + 0.10 (any poc ref)
/// clamped to 1.0. Ordering holds by construction: any kev (>=0.6) beats any non-kev (<=0.4);
/// a 0.3 epss bump beats the 0.1 poc bump unless epss is below 0.33.
pub fn exploitability_score(e: &Enrichment) -> f64 {
    let mut s = 0.0;
    if let Some(k) = &e.kev {
        s += 0.60;
        if k.known_ransomware {
            s += 0.05;
        }
    }
    if let Some(p) = &e.epss {
        s += 0.30 * p.score.clamp(0.0, 1.0);
    }
    if !e.pocs.is_empty() {
        s += 0.10;
    }
    s.clamp(0.0, 1.0)
}

/// Facade over the cache with the refresh policy.
pub struct Intel {
    pub cache: Cache,
    /// seconds between "anything new" polls.
    pub poll_secs: i64,
}

impl Intel {
    pub fn open(path: &Path) -> Result<Self, String> {
        Ok(Self { cache: Cache::open(path)?, poll_secs: DEFAULT_POLL_SECS })
    }

    pub fn in_memory() -> Result<Self, String> {
        Ok(Self { cache: Cache::in_memory()?, poll_secs: DEFAULT_POLL_SECS })
    }

    /// Reads the cache only. Never touches the network.
    pub fn enrich(&self, cve: &str) -> Enrichment {
        let cve = cve.trim().to_ascii_uppercase();
        let kev = self.cache.get_kev(&cve).ok().flatten();
        let epss = self.cache.get_epss(&cve).ok().flatten();
        let pocs = self.cache.get_pocs(&cve).unwrap_or_default();
        let mut e = Enrichment { cve, kev, epss, pocs, exploitability: 0.0 };
        e.exploitability = exploitability_score(&e);
        e
    }

    /// True when `source` has never been refreshed or is older than `max_age` seconds.
    pub fn is_stale(&self, source: &str, now: i64, max_age: i64) -> bool {
        match self.cache.last_refreshed(source) {
            Some(t) => now - t >= max_age,
            None => true,
        }
    }

    /// Refreshes kev and epss when older than a day. Each source is independent: a failure in one
    /// is reported and the cached data stays. Returns the sources refreshed and the errors.
    pub fn refresh_if_stale(&self, f: &dyn Fetcher, now: i64) -> (Vec<&'static str>, Vec<String>) {
        let mut done = vec![];
        let mut errs = vec![];
        if self.is_stale("kev", now, DAILY_SECS) {
            match self.fetch_kev(f, now) {
                Ok(_) => done.push("kev"),
                Err(e) => errs.push(format!("kev: {e}")),
            }
        }
        if self.is_stale("epss", now, DAILY_SECS) {
            match f.epss_all().and_then(|rows| self.cache.replace_epss(&rows, now)) {
                Ok(()) => done.push("epss"),
                Err(e) => errs.push(format!("epss: {e}")),
            }
        }
        (done, errs)
    }

    fn fetch_kev(&self, f: &dyn Fetcher, now: i64) -> Result<bool, String> {
        let marker = self.cache.marker("kev");
        match f.kev(marker.as_deref())? {
            Some((rows, new_marker)) => {
                self.cache.replace_kev(&rows, &new_marker, now)?;
                Ok(true)
            }
            None => {
                self.cache.touch("kev", now)?;
                Ok(false)
            }
        }
    }

    /// Cheap check meant to run on start and every `poll_secs`: a conditional GET of the kev feed
    /// (the one that can change mid-day). Returns true when new kev data landed. Skipped when
    /// the last check was under `poll_secs` ago.
    pub fn poll(&self, f: &dyn Fetcher, now: i64) -> Result<bool, String> {
        if !self.is_stale("kev_poll", now, self.poll_secs) {
            return Ok(false);
        }
        let changed = self.fetch_kev(f, now)?;
        self.cache.touch("kev_poll", now)?;
        Ok(changed)
    }

    /// Fetches poc refs for one cve on demand and caches them. A cve checked in the last day is
    /// not re-fetched. Marks `in_cve_references` from the cve's own reference list.
    pub fn lookup_pocs(&self, f: &dyn Fetcher, cve: &str, now: i64) -> Result<Vec<PocRef>, String> {
        let cve = cve.trim().to_ascii_uppercase();
        let key = format!("poc:{cve}");
        if !self.is_stale(&key, now, DAILY_SECS) {
            return self.cache.get_pocs(&cve);
        }
        let refs = f.cve_references(&cve)?;
        let mut out: Vec<PocRef> = vec![];
        for u in refs.iter().filter(|u| fetch::looks_like_poc(u)) {
            out.push(PocRef { cve: cve.clone(), url: u.clone(), source: "cve-references".into(), in_cve_references: true });
        }
        // the index is optional: a failure there must not lose the reference-derived pocs.
        if let Ok(idx) = f.poc_index(&cve) {
            for u in idx {
                match out.iter_mut().find(|p| p.url == u) {
                    Some(_) => {}
                    None => out.push(PocRef {
                        in_cve_references: refs.contains(&u),
                        cve: cve.clone(),
                        url: u,
                        source: "poc-index".into(),
                    }),
                }
            }
        }
        self.cache.replace_pocs(&cve, &out, &key, now)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
