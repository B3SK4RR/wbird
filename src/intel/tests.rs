use std::cell::Cell;

use super::fetch::*;
use super::*;

const KEV_JSON: &str = r#"{"title":"x","dateReleased":"2026-12-16T10:00:00Z","count":2,"vulnerabilities":[
 {"cveID":"CVE-2021-44228","dateAdded":"2021-12-10","knownRansomwareCampaignUse":"Known"},
 {"cveID":"CVE-2019-0708","dateAdded":"2021-11-03","knownRansomwareCampaignUse":"Unknown"}]}"#;
const EPSS_CSV: &str = "#model_version:v2025.03.14,score_date:2026-12-16T00:00:00Z\ncve,epss,percentile\nCVE-2021-44228,0.97,0.999\nCVE-2022-1111,0.80,0.97\nCVE-2020-0001,0.001,0.1\n";
const CVE_JSON: &str = r#"{"containers":{"cna":{"references":[
 {"url":"https://example.com/advisory"},{"url":"https://www.exploit-db.com/exploits/50000"}]},"adp":[{"references":[{"url":"https://example.com/advisory"}]}]}}"#;

struct Fake {
    kev_calls: Cell<u32>,
    refs: Vec<String>,
    idx: Vec<String>,
    down: bool,
}
impl Fake {
    fn new() -> Self {
        Self { kev_calls: Cell::new(0), refs: parse_cve_references(CVE_JSON).unwrap(), idx: vec![], down: false }
    }
}
impl Fetcher for Fake {
    fn kev(&self, marker: Option<&str>) -> Result<Option<(Vec<Kev>, String)>, String> {
        if self.down {
            return Err("offline".into());
        }
        self.kev_calls.set(self.kev_calls.get() + 1);
        let (rows, m) = parse_kev(KEV_JSON)?;
        Ok(if marker == Some(m.as_str()) { None } else { Some((rows, m)) })
    }
    fn epss_all(&self) -> Result<Vec<Epss>, String> {
        if self.down {
            return Err("offline".into());
        }
        Ok(parse_epss_csv(EPSS_CSV))
    }
    fn cve_references(&self, _: &str) -> Result<Vec<String>, String> {
        Ok(self.refs.clone())
    }
    fn poc_index(&self, _: &str) -> Result<Vec<String>, String> {
        Ok(self.idx.clone())
    }
}

#[test]
fn parsers_read_fixtures() {
    let (k, m) = parse_kev(KEV_JSON).unwrap();
    assert_eq!(k.len(), 2);
    assert!(k[0].known_ransomware && !k[1].known_ransomware);
    assert_eq!(m, "2026-12-16T10:00:00Z#2");
    let e = parse_epss_csv(EPSS_CSV);
    assert_eq!(e.len(), 3);
    assert_eq!(e[0].model_date, "2026-12-16T00:00:00Z");
    assert_eq!(parse_cve_references(CVE_JSON).unwrap().len(), 2, "adp duplicate collapsed");
}

#[test]
fn cache_round_trip_and_enrich_merges_all_three() {
    let intel = Intel::in_memory().unwrap();
    let f = Fake::new();
    let (done, errs) = intel.refresh_if_stale(&f, 1000);
    assert_eq!(done, vec!["kev", "epss"]);
    assert!(errs.is_empty());
    let pocs = intel.lookup_pocs(&f, "cve-2021-44228", 1000).unwrap();
    assert_eq!(pocs.len(), 1);
    assert!(pocs[0].in_cve_references);
    let e = intel.enrich("CVE-2021-44228");
    assert!(e.kev.as_ref().unwrap().known_ransomware);
    assert_eq!(e.epss.as_ref().unwrap().score, 0.97);
    assert_eq!(e.pocs.len(), 1);
    assert!(e.exploitability > 0.9);
    let none = intel.enrich("CVE-1999-0001");
    assert!(none.kev.is_none() && none.epss.is_none() && none.pocs.is_empty());
    assert_eq!(none.exploitability, 0.0);
}

#[test]
fn poc_in_index_only_is_link_only() {
    let intel = Intel::in_memory().unwrap();
    let mut f = Fake::new();
    f.refs = vec!["https://example.com/advisory".into()];
    f.idx = vec!["https://github.com/someone/cve-2022-1111-poc".into()];
    let p = intel.lookup_pocs(&f, "CVE-2022-1111", 5).unwrap();
    assert_eq!(p.len(), 1);
    assert!(!p[0].in_cve_references);
    assert_eq!(p[0].source, "poc-index");
}

#[test]
fn score_ordering_kev_over_epss_over_poc_over_nothing() {
    let intel = Intel::in_memory().unwrap();
    let f = Fake::new();
    intel.refresh_if_stale(&f, 1);
    intel.lookup_pocs(&f, "CVE-2018-9999", 1).unwrap(); // poc only
    let kev = intel.enrich("CVE-2019-0708").exploitability; // kev, no epss row
    let epss = intel.enrich("CVE-2022-1111").exploitability; // high epss, no kev
    let poc = intel.enrich("CVE-2018-9999").exploitability;
    let nothing = intel.enrich("CVE-1999-0001").exploitability;
    assert!(kev > epss && epss > poc && poc > nothing, "{kev} {epss} {poc} {nothing}");
    let max = Enrichment {
        cve: "x".into(),
        kev: Some(Kev { cve: "x".into(), date_added: "".into(), known_ransomware: true }),
        epss: Some(Epss { cve: "x".into(), score: 1.0, percentile: 1.0, model_date: "".into() }),
        pocs: vec![PocRef { cve: "x".into(), url: "u".into(), source: "s".into(), in_cve_references: true }],
        exploitability: 0.0,
    };
    assert!(exploitability_score(&max) <= 1.0);
}

#[test]
fn staleness_daily_and_poll() {
    let intel = Intel::in_memory().unwrap();
    let f = Fake::new();
    assert!(intel.is_stale("kev", 0, DAILY_SECS));
    intel.refresh_if_stale(&f, 1000);
    assert_eq!(f.kev_calls.get(), 1);
    // inside a day: nothing refreshes
    let (done, _) = intel.refresh_if_stale(&f, 1000 + DAILY_SECS - 1);
    assert!(done.is_empty());
    assert_eq!(f.kev_calls.get(), 1);
    // after a day: refreshed again; kev unchanged so marker match, still counted as checked
    let (done, _) = intel.refresh_if_stale(&f, 1000 + DAILY_SECS);
    assert_eq!(done, vec!["kev", "epss"]);
    // poll respects its interval and reports no change for an unchanged feed
    let t = 1000 + DAILY_SECS;
    assert_eq!(intel.poll(&f, t), Ok(false));
    let calls = f.kev_calls.get();
    assert_eq!(intel.poll(&f, t + 10), Ok(false));
    assert_eq!(f.kev_calls.get(), calls, "poll within interval must not fetch");
    assert_eq!(intel.poll(&f, t + intel.poll_secs), Ok(false));
    assert_eq!(f.kev_calls.get(), calls + 1);
}

#[test]
fn offline_feed_keeps_cache_and_does_not_crash() {
    let intel = Intel::in_memory().unwrap();
    let mut f = Fake::new();
    intel.refresh_if_stale(&f, 1);
    f.down = true;
    let (done, errs) = intel.refresh_if_stale(&f, 1 + DAILY_SECS);
    assert!(done.is_empty());
    assert_eq!(errs.len(), 2);
    assert!(intel.poll(&f, 1 + DAILY_SECS).is_err());
    assert!(intel.enrich("CVE-2021-44228").kev.is_some(), "cached data survives");
}

#[test]
fn file_cache_persists() {
    let p = std::env::temp_dir().join(format!("wbird-intel-test-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&p);
    {
        let intel = Intel::open(&p).unwrap();
        intel.refresh_if_stale(&Fake::new(), 1);
    }
    let again = Intel::open(&p).unwrap();
    assert!(again.enrich("CVE-2021-44228").kev.is_some());
    assert!(!again.is_stale("kev", 2, DAILY_SECS));
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{s}", p.display()));
    }
}
