//! Feed fetchers behind a trait so tests inject fakes. The http impl uses ureq with short
//! timeouts; every failure is a plain error string, never a panic.

use std::io::Read;
use std::time::Duration;

use super::{Epss, Kev};

pub const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const EPSS_URL: &str = "https://epss.cyentia.com/epss_scores-current.csv.gz";
pub const CVE_API: &str = "https://cveawg.mitre.org/api/cve/";
pub const POC_INDEX: &str = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master";

pub trait Fetcher {
    /// kev catalog. `marker` is what the previous call returned; `Ok(None)` means not modified.
    /// The returned marker is the catalog's own release stamp.
    fn kev(&self, marker: Option<&str>) -> Result<Option<(Vec<Kev>, String)>, String>;
    /// the whole epss table (cve, score, percentile, model date).
    fn epss_all(&self) -> Result<Vec<Epss>, String>;
    /// reference urls from the cve's own record.
    fn cve_references(&self, cve: &str) -> Result<Vec<String>, String>;
    /// optional poc index urls for the cve (links only).
    fn poc_index(&self, cve: &str) -> Result<Vec<String>, String>;
}

/// Heuristic over a cve's own reference list: tagged exploit, or a well-known exploit host.
/// Kept as a url filter because tags are not available in every record shape.
pub fn looks_like_poc(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    u.contains("exploit-db.com/exploits/")
        || u.contains("packetstormsecurity.com/files/")
        || u.contains("/poc")
        || u.contains("github.com/") && (u.contains("poc") || u.contains("exploit") || u.contains("cve-"))
        || u.contains("#exploit")
}

pub fn parse_kev(json: &str) -> Result<(Vec<Kev>, String), String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|x| format!("kev json: {x}"))?;
    let list = v.get("vulnerabilities").and_then(|x| x.as_array()).ok_or("kev json has no vulnerabilities array")?;
    let marker = format!(
        "{}#{}",
        v.get("dateReleased").and_then(|x| x.as_str()).unwrap_or(""),
        v.get("count").and_then(|x| x.as_i64()).unwrap_or(list.len() as i64)
    );
    let rows = list
        .iter()
        .filter_map(|e| {
            Some(Kev {
                cve: e.get("cveID")?.as_str()?.to_ascii_uppercase(),
                date_added: e.get("dateAdded").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                known_ransomware: e.get("knownRansomwareCampaignUse").and_then(|x| x.as_str()) == Some("Known"),
            })
        })
        .collect();
    Ok((rows, marker))
}

/// `#model_version:...,score_date:2025-01-01T00:00:00Z` then `cve,epss,percentile`.
pub fn parse_epss_csv(csv: &str) -> Vec<Epss> {
    let mut date = String::new();
    let mut out = Vec::new();
    for line in csv.lines() {
        if let Some(rest) = line.strip_prefix('#') {
            if let Some(i) = rest.find("score_date:") {
                date = rest[i + 11..].split(',').next().unwrap_or("").trim().to_string();
            }
            continue;
        }
        let mut p = line.split(',');
        let (Some(c), Some(s), Some(pc)) = (p.next(), p.next(), p.next()) else { continue };
        if let (Ok(score), Ok(percentile)) = (s.trim().parse::<f64>(), pc.trim().parse::<f64>()) {
            out.push(Epss { cve: c.trim().to_ascii_uppercase(), score, percentile, model_date: date.clone() });
        }
    }
    out
}

/// cve.org record 5.x: containers.cna.references[].url plus any adp containers.
pub fn parse_cve_references(json: &str) -> Result<Vec<String>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|x| format!("cve json: {x}"))?;
    let mut urls = vec![];
    let c = v.get("containers");
    let mut grab = |node: Option<&serde_json::Value>| {
        if let Some(arr) = node.and_then(|n| n.get("references")).and_then(|r| r.as_array()) {
            for r in arr {
                if let Some(u) = r.get("url").and_then(|u| u.as_str()) {
                    if !urls.iter().any(|x| x == u) {
                        urls.push(u.to_string());
                    }
                }
            }
        }
    };
    grab(c.and_then(|c| c.get("cna")));
    if let Some(adp) = c.and_then(|c| c.get("adp")).and_then(|a| a.as_array()) {
        for a in adp {
            grab(Some(a));
        }
    }
    Ok(urls)
}

/// poc index file: array of repos with `html_url`; capped at 25 links per cve to bound the cache.
pub fn parse_poc_index(json: &str) -> Vec<String> {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()
        .and_then(|v| v.as_array().map(|a| a.iter().filter_map(|r| r.get("html_url")?.as_str().map(String::from)).take(25).collect()))
        .unwrap_or_default()
}

pub struct HttpFetcher {
    agent: ureq::Agent,
}

impl Default for HttpFetcher {
    fn default() -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(5))
                .timeout(Duration::from_secs(60))
                .user_agent("wbird-intel")
                .build(),
        }
    }
}

impl HttpFetcher {
    fn text(&self, url: &str) -> Result<String, String> {
        self.agent.get(url).call().map_err(|x| format!("{url}: {x}"))?.into_string().map_err(|x| format!("{url}: {x}"))
    }
}

impl Fetcher for HttpFetcher {
    fn kev(&self, marker: Option<&str>) -> Result<Option<(Vec<Kev>, String)>, String> {
        let body = self.text(KEV_URL)?;
        let (rows, new) = parse_kev(&body)?;
        if marker == Some(new.as_str()) {
            return Ok(None);
        }
        Ok(Some((rows, new)))
    }

    fn epss_all(&self) -> Result<Vec<Epss>, String> {
        let resp = self.agent.get(EPSS_URL).call().map_err(|x| format!("{EPSS_URL}: {x}"))?;
        let mut csv = String::new();
        flate2::read::GzDecoder::new(resp.into_reader())
            .take(64 * 1024 * 1024)
            .read_to_string(&mut csv)
            .map_err(|x| format!("epss gunzip: {x}"))?;
        Ok(parse_epss_csv(&csv))
    }

    fn cve_references(&self, cve: &str) -> Result<Vec<String>, String> {
        parse_cve_references(&self.text(&format!("{CVE_API}{cve}"))?)
    }

    fn poc_index(&self, cve: &str) -> Result<Vec<String>, String> {
        // layout is <year>/<cve>.json; a 404 just means no known pocs.
        let year = cve.split('-').nth(1).ok_or("bad cve id")?;
        match self.agent.get(&format!("{POC_INDEX}/{year}/{cve}.json")).call() {
            Ok(r) => Ok(parse_poc_index(&r.into_string().map_err(|x| x.to_string())?)),
            Err(ureq::Error::Status(404, _)) => Ok(vec![]),
            Err(x) => Err(x.to_string()),
        }
    }
}
