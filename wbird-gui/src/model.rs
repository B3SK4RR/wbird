//! Glue between the `wbird` library and the GUI. It loads a store through the library's own
//! session API, keeps one live view (the loaded graph plus the TUI-shared edit/dispatch state),
//! and turns library types into serializable view models. No graph or COA logic lives here:
//! every number and sentence shown comes from the `wbird` crate.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde::Serialize;
use wbird::backends;
use wbird::tui::{App, EditTarget};
use wbird::{
    candidate_detail, choke_points, derivation, list_engagements, open_session, pareto_front, run_query, FactGraph,
    FactSet, Operation, QueryResult, RiskSource, SessionOptions, DEFAULT_MAX_CANDIDATES,
};

use crate::audit::{self, LogEntry};
use crate::fire::{self, FiredOk, GateDto, Pending};
use wbird::blast_label;

/// What to load. `max_candidates == usize::MAX` means no cap.
#[derive(Debug, Clone)]
pub struct LoadRequest {
    pub db_path: String,
    pub engagement: Option<i64>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub max_candidates: usize,
}

/// The live view: one engagement's graph, its candidates (inside `app`), and the fire state. The
/// dispatch audit log itself lives in its own append-only file (see `audit`), not in this view.
pub struct Loaded {
    /// The store file this view was read from. A fresh authorization check re-reads it.
    pub db_path: String,
    pub engagement_id: Option<i64>,
    pub facts: FactSet,
    pub graph: FactGraph,
    pub from: Option<String>,
    pub to: Option<String>,
    pub max_candidates: usize,
    /// The wbird TUI's own app state. Candidate edits and dispatch go through its methods, so the
    /// GUI and the terminal share one implementation of "edit a step, build its command line".
    pub app: App,
    /// The one armed step, if any. Cleared by any reload, so an arm never outlives its candidates.
    pub pending: Option<Pending>,
    /// Bumped on every load. A confirm or a chain from an earlier load is refused.
    pub generation: u64,
    /// Set when this view was started from a step that fired successfully and whose result was not
    /// recognized in its output. The view assumes that step worked.
    pub assumed: Option<AssumedStep>,
    /// Set when this view was started from a step whose output was recognized and written to the
    /// store. The view's facts come from the store, which now holds those rows.
    pub grounded: Option<GroundedStep>,
    /// The last successful fire in this view, which "chain further" may start from.
    pub fired_ok: Option<FiredOk>,
}

/// What a chained view starts from: nothing (a plain load), a step assumed to have worked, or a
/// step whose real output was recorded in the store.
#[derive(Clone, Debug)]
pub enum ChainBasis {
    Fresh,
    Assumed(AssumedStep),
    Grounded(GroundedStep),
}

/// The step whose real output was written to the store, and the facts it wrote.
#[derive(Clone, Debug)]
pub struct GroundedStep {
    pub ability: String,
    pub from_label: String,
    pub recorded: Vec<String>,
}

#[derive(Serialize)]
pub struct GroundedDto {
    pub ability: String,
    pub from_label: String,
    pub recorded: Vec<String>,
}

/// The step a chained view assumes succeeded. Its labels come from the fact graph and never carry a secret.
#[derive(Clone, Debug)]
pub struct AssumedStep {
    pub ability: String,
    pub from_label: String,
    pub to_label: String,
}

#[derive(Serialize)]
pub struct AssumedDto {
    pub ability: String,
    pub from_label: String,
    pub to_label: String,
}

#[derive(Serialize, Clone)]
pub struct StoreStatus {
    pub path: String,
    /// "ok", "missing" (no file there), or "unreadable" (a directory, or not a usable store).
    pub state: &'static str,
    pub message: Option<String>,
}

#[derive(Serialize)]
pub struct EngagementDto {
    pub id: i64,
    pub label: Option<String>,
    /// Unix seconds, as Amban writes it.
    pub last_touched: Option<i64>,
    pub active: bool,
}

#[derive(Serialize)]
pub struct CountsDto {
    pub targets: usize,
    pub services: usize,
    pub credentials: usize,
    pub access_levels: usize,
}

#[derive(Serialize)]
pub struct CandidateDto {
    pub index: usize,
    pub total_cost: f64,
    pub total_detection_risk: f64,
    pub min_reversibility: f64,
    pub total_blast_radius: f64,
    pub blast_label: &'static str,
    pub step_count: usize,
    pub pareto: bool,
    pub abilities: Vec<String>,
    /// Only the steps that resolve to a real backend, in chain order. The list headline shows these.
    pub techniques: Vec<String>,
    /// Ability id of each technique step, parallel to and in the same order as `techniques`.
    pub technique_abilities: Vec<String>,
    /// Backend category of each technique step, parallel to and in the same order as `techniques`.
    pub technique_categories: Vec<&'static str>,
    /// Node labels along the chain: the start, then the node each step reaches.
    pub chain: Vec<String>,
    /// Vulnerability intelligence for the CVEs this candidate's findings carry, or `null` when it
    /// has no CVE-bearing finding yet (nothing fired, or the hits had no CVE). Drives the KEV /
    /// actively-exploited / newest-CVE / probability ranking and filtering in the GUI.
    pub intel: Option<CandidateIntelDto>,
}

/// Fused vulnerability intelligence for one candidate, aggregated over the CVEs of the findings on
/// the hosts it touches. All of it comes from the local intel cache (CISA KEV + EPSS + PoC refs);
/// when the cache is empty the CVE ids still populate `top_cve`/`newest_cve`, with zero scores.
#[derive(Serialize)]
pub struct CandidateIntelDto {
    /// Highest fused exploitability (0..1) among this candidate's CVEs.
    pub exploitability: f64,
    /// Any CVE is on CISA KEV (known exploited in the wild).
    pub kev: bool,
    /// Any KEV entry is flagged known-ransomware.
    pub ransomware: bool,
    /// Highest EPSS probability (0..1) among this candidate's CVEs.
    pub epss: f64,
    /// Any CVE has a public PoC reference.
    pub poc: bool,
    /// The CVE driving the highest exploitability (for display).
    pub top_cve: String,
    /// The most recent CVE id (by year then number).
    pub newest_cve: String,
    /// Numeric rank of `newest_cve` (year*1_000_000 + number) for the "newest" sort.
    pub newest_rank: i64,
    /// How many distinct CVEs this candidate's findings carry.
    pub cve_count: usize,
}

#[derive(Serialize)]
pub struct ChokeDto {
    pub from: String,
    pub to: String,
    pub ability: String,
}

#[derive(Serialize)]
pub struct TargetRow {
    pub id: i64,
    pub host: String,
}

#[derive(Serialize)]
pub struct ServiceRow {
    pub target: String,
    pub port: i64,
    pub proto: String,
    pub canon: String,
    pub product: String,
    pub version: String,
}

/// What the GUI receives in place of a credential's secret. Computed here, before serialization:
/// the raw value is never put into any view model. Only `reveal_credential_secret` returns it, and
/// only when the frontend asks for that one credential.
pub const MASKED_SECRET: &str = "••••••";

#[derive(Serialize)]
pub struct CredentialRow {
    /// Position in the loaded store's credential list. Pass it to `reveal_credential_secret`. It
    /// is an index, not the secret, so it is safe to send in every payload.
    pub id: usize,
    pub target: String,
    pub principal: String,
    pub secret: &'static str,
    pub kind: String,
    pub port: Option<i64>,
    pub service: Option<String>,
}

#[derive(Serialize)]
pub struct AccessRow {
    pub target: String,
    pub principal: String,
    pub level: String,
    pub port: Option<i64>,
    pub service: Option<String>,
}

#[derive(Serialize)]
pub struct FactsDto {
    pub targets: Vec<TargetRow>,
    pub services: Vec<ServiceRow>,
    pub credentials: Vec<CredentialRow>,
    pub access_levels: Vec<AccessRow>,
}

#[derive(Serialize)]
pub struct SessionDto {
    pub engagement_id: Option<i64>,
    pub from: Option<String>,
    pub to: Option<String>,
    /// None when the cap is "all".
    pub cap: Option<usize>,
    pub counts: CountsDto,
    pub candidates: Vec<CandidateDto>,
    pub choke_points: Vec<ChokeDto>,
    pub facts: FactsDto,
    /// A plain-language reason the candidate list is empty, when there is one.
    pub note: Option<String>,
    /// Set on a view started by "chain further": the step it assumes succeeded.
    pub assumed: Option<AssumedDto>,
    /// Set on a view started by "chain further" after a step's output was recorded in the store.
    pub grounded: Option<GroundedDto>,
}

#[derive(Serialize)]
pub struct BootState {
    pub app_version: &'static str,
    pub store: StoreStatus,
    pub engagements: Vec<EngagementDto>,
    /// True for a store that predates engagements: its whole file is one implicit engagement.
    pub legacy: bool,
    pub session: Option<SessionDto>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct StepDto {
    pub index: usize,
    pub from: String,
    pub to: String,
    pub from_label: String,
    pub to_label: String,
    pub ability: String,
    pub backend_name: Option<String>,
    /// "backend" when the ability resolves to a registered tool, else "generic".
    pub risk_source: &'static str,
    pub risk_source_text: &'static str,
    pub editable_fields: Vec<String>,
    /// Coarse backend category for future GUI grouping/filtering ("phishing", "vuln-scan", ...);
    /// `null` for a generic-bucket edge that has no backend.
    pub category: Option<&'static str>,
    pub blast_radius: f64,
    pub blast_label: &'static str,
    pub params: BTreeMap<String, String>,
    pub cost: f64,
    pub detection_risk: f64,
    pub reversibility: f64,
    pub from_derivation: Option<String>,
    pub to_derivation: Option<String>,
    pub rationale: String,
    /// True when every candidate in the list crosses this exact edge.
    pub choke: bool,
    /// Whether this step can be armed for live execution, and the reason when it cannot.
    pub fire: GateDto,
    /// The required params this step is still missing, each explained in plain language, so the UI
    /// never shows a bare "missing required param: x". Empty when the step is ready to fire.
    pub needs: Vec<StepNeedDto>,
}

/// One required parameter a step is still missing, in plain language.
#[derive(Serialize)]
pub struct StepNeedDto {
    /// The backend's own field name (what the editor edits), e.g. "username".
    pub field: String,
    /// What the field is, in a few plain words.
    pub human: String,
    /// Where the value comes from / how to get it.
    pub hint: String,
}

#[derive(Serialize)]
pub struct CandidateDetailDto {
    pub index: usize,
    pub total_cost: f64,
    pub total_detection_risk: f64,
    pub min_reversibility: f64,
    pub total_blast_radius: f64,
    pub blast_label: &'static str,
    pub pareto: bool,
    pub steps: Vec<StepDto>,
}

#[derive(Serialize)]
pub struct QueryNodeDto {
    pub id: String,
    pub label: String,
}

#[derive(Serialize)]
pub struct QueryDto {
    /// "path" or "nodes".
    pub kind: &'static str,
    pub cost: Option<f64>,
    pub nodes: Vec<QueryNodeDto>,
}

#[derive(Serialize)]
pub struct AppInfo {
    pub version: &'static str,
    pub default_db: String,
    /// The operating system this build runs on: "macos", "windows" or "linux".
    pub os: &'static str,
    /// "native" when the OS backdrop was really applied to the window, otherwise "none".
    pub backdrop: &'static str,
}

/// Loads a store and builds the live view. Never panics: a missing or unreadable store, a bad
/// engagement id, or a corrupt file all come back as `BootState` fields the UI can show.
#[cfg(test)]
pub fn load(req: &LoadRequest) -> (BootState, Option<Loaded>) {
    load_with(req, ChainBasis::Fresh)
}

/// As [`load`], and records what the view was started from (see [`ChainBasis`]).
pub fn load_with(req: &LoadRequest, basis: ChainBasis) -> (BootState, Option<Loaded>) {
    let (assumed, grounded) = match basis {
        ChainBasis::Fresh => (None, None),
        ChainBasis::Assumed(a) => (Some(a), None),
        ChainBasis::Grounded(g) => (None, Some(g)),
    };
    let store = check_store(&req.db_path);
    if store.state != "ok" {
        return (
            BootState { app_version: env!("CARGO_PKG_VERSION"), store, engagements: vec![], legacy: false, session: None, error: None },
            None,
        );
    }

    let engagements = match list_engagements(&req.db_path) {
        Ok(list) => list,
        Err(e) => {
            let mut store = store;
            store.state = "unreadable";
            store.message = Some(format!("could not read {}: {e}", req.db_path));
            return (
                BootState { app_version: env!("CARGO_PKG_VERSION"), store, engagements: vec![], legacy: false, session: None, error: None },
                None,
            );
        }
    };

    let opts = SessionOptions {
        engagement: req.engagement,
        from: req.from.clone(),
        to: req.to.clone(),
        max_candidates: req.max_candidates,
    };
    let session = match open_session(&req.db_path, &opts) {
        Ok(s) => s,
        Err(e) => {
            // Keep the engagement list so the picker still works, e.g. after an unknown id.
            let active = req.engagement;
            return (
                BootState {
                    app_version: env!("CARGO_PKG_VERSION"),
                    store,
                    engagements: engagement_dtos(&engagements, active),
                    legacy: false,
                    session: None,
                    error: Some(e),
                },
                None,
            );
        }
    };

    let view = Loaded {
        db_path: req.db_path.clone(),
        engagement_id: session.engagement_id,
        facts: session.facts,
        graph: session.graph,
        from: session.from,
        to: session.to,
        max_candidates: req.max_candidates,
        app: App::new(session.candidates),
        pending: None,
        generation: 0,
        assumed,
        grounded,
        fired_ok: None,
    };

    let legacy = view.engagement_id.is_none() && !view.facts.targets.is_empty();
    let dto = session_dto(&view);
    let boot = BootState {
        app_version: env!("CARGO_PKG_VERSION"),
        store,
        engagements: engagement_dtos(&engagements, view.engagement_id),
        legacy,
        session: Some(dto),
        error: None,
    };
    (boot, Some(view))
}

fn engagement_dtos(list: &[wbird::EngagementInfo], active: Option<i64>) -> Vec<EngagementDto> {
    list.iter()
        .map(|e| EngagementDto { id: e.id, label: e.label.clone(), last_touched: e.last_touched, active: Some(e.id) == active })
        .collect()
}

/// Says whether a path can be opened as a store at all, before the library tries to read it.
fn check_store(path: &str) -> StoreStatus {
    let state = |state: &'static str, message: Option<String>| StoreStatus { path: path.to_string(), state, message };
    if path.trim().is_empty() {
        return state("missing", Some("no store path given".to_string()));
    }
    match std::fs::metadata(Path::new(path)) {
        Err(_) => state("missing", Some(format!("no file at {path}"))),
        Ok(m) if m.is_dir() => state("unreadable", Some(format!("{path} is a directory, not a fact store"))),
        Ok(_) => state("ok", None),
    }
}

/// Credential node ids embed the secret (`cred:<host>:<principal>:<secret>`, the same format the
/// graph uses). Every node id that goes into a payload goes through this, so no payload carries a
/// raw secret through an id. The credential table's own `secret` field is masked separately, in
/// `facts_dto`.
pub struct IdMasker(HashMap<String, String>);

impl IdMasker {
    pub fn new(facts: &FactSet) -> IdMasker {
        let hosts: HashMap<i64, &str> = facts.targets.iter().map(|t| (t.id, t.host.as_str())).collect();
        let mut map = HashMap::new();
        for c in &facts.credentials {
            let Some(host) = hosts.get(&c.target_id) else { continue };
            let raw = format!("cred:{}:{}:{}", host, c.principal, c.secret);
            map.insert(raw, format!("cred:{}:{}:••••••", host, c.principal));
        }
        IdMasker(map)
    }

    pub fn mask(&self, id: &str) -> String {
        self.0.get(id).cloned().unwrap_or_else(|| id.to_string())
    }
}

/// Builds the session view model from the live view. Pure: reads `view`, changes nothing.
fn session_dto(view: &Loaded) -> SessionDto {
    let masker = IdMasker::new(&view.facts);
    let facts = &view.facts;
    let counts = CountsDto {
        targets: facts.targets.len(),
        services: facts.services.len(),
        credentials: facts.credentials.len(),
        access_levels: facts.access_levels.len(),
    };

    let front = pareto_front(&view.app.candidates);
    // Open the intel sidecar (CISA KEV + EPSS + PoC) next to the fact store, read-only and
    // best-effort: if it isn't there or won't open, candidates simply carry no intel.
    let intel = wbird::intel::Intel::open(&wbird::intel::default_db_path(std::path::Path::new(&view.db_path))).ok();
    let candidates: Vec<CandidateDto> = view
        .app
        .candidates
        .iter()
        .enumerate()
        .map(|(i, c)| CandidateDto {
            index: i,
            total_cost: c.total_cost,
            total_detection_risk: c.total_detection_risk,
            min_reversibility: c.min_reversibility,
            total_blast_radius: c.total_blast_radius,
            blast_label: blast_label(c.total_blast_radius),
            step_count: c.steps.len(),
            pareto: front.iter().any(|f| f == c),
            abilities: c.steps.iter().map(|s| s.ability.clone()).collect(),
            techniques: techniques_of(&c.steps),
            technique_abilities: technique_abilities_of(&c.steps),
            technique_categories: technique_categories_of(&c.steps),
            chain: chain_labels(&view.graph, c, &masker),
            intel: intel.as_ref().and_then(|i| candidate_intel(view, i, c)),
        })
        .collect();

    let choke = choke_dtos(&view.app.candidates, &masker);

    let note = if facts.targets.is_empty() {
        Some("No target has been recorded in this engagement yet, so there is nothing to plan from.".to_string())
    } else if candidates.is_empty() {
        Some("No chain of known abilities links the start to the objective within the depth limit.".to_string())
    } else {
        None
    };

    SessionDto {
        engagement_id: view.engagement_id,
        from: view.from.as_ref().map(|f| masker.mask(f)),
        to: view.to.as_ref().map(|t| masker.mask(t)),
        cap: (view.max_candidates != usize::MAX).then_some(view.max_candidates),
        counts,
        candidates,
        choke_points: choke,
        facts: facts_dto(facts),
        note,
        assumed: view.assumed.as_ref().map(|a| AssumedDto { ability: a.ability.clone(), from_label: a.from_label.clone(), to_label: a.to_label.clone() }),
        grounded: view.grounded.as_ref().map(|g| GroundedDto { ability: g.ability.clone(), from_label: g.from_label.clone(), recorded: g.recorded.clone() }),
    }
}

/// The ability ids that resolve to a registered backend. Observed-fact edges are not techniques.
/// The host a candidate-path node id refers to (`target:`, `service:`, `hypothetical:<tier>:`).
/// Splitting a `service:` id from the right keeps an IPv6 host intact. Other node kinds yield None.
fn node_host(id: &str) -> Option<String> {
    if let Some(h) = id.strip_prefix("target:") {
        return (!h.is_empty()).then(|| h.to_string());
    }
    if let Some(rest) = id.strip_prefix("service:") {
        let mut p = rest.rsplitn(3, ':');
        let _proto = p.next()?;
        let _port = p.next()?;
        let host = p.next()?;
        return (!host.is_empty()).then(|| host.to_string());
    }
    if let Some(rest) = id.strip_prefix("hypothetical:") {
        let (_tier, host) = rest.split_once(':')?;
        return (!host.is_empty()).then(|| host.to_string());
    }
    None
}

/// Sort key for "newest CVE": `CVE-YYYY-NNNN` -> year*1_000_000 + number. Non-CVE ids rank 0.
fn cve_rank(cve: &str) -> i64 {
    let Some(rest) = cve.strip_prefix("CVE-") else { return 0 };
    let Some((year, num)) = rest.split_once('-') else { return 0 };
    match (year.parse::<i64>(), num.parse::<i64>()) {
        (Ok(y), Ok(n)) => y * 1_000_000 + n.min(999_999),
        _ => 0,
    }
}

/// Aggregates intel over the CVEs of the findings on the hosts a candidate touches. Returns None
/// when the candidate has no CVE-bearing finding (so the GUI shows no intel for it).
fn candidate_intel(view: &Loaded, intel: &wbird::intel::Intel, cand: &Operation) -> Option<CandidateIntelDto> {
    use std::collections::{BTreeSet, HashMap, HashSet};
    let mut hosts: HashSet<String> = HashSet::new();
    for s in &cand.steps {
        if let Some(h) = node_host(&s.from) {
            hosts.insert(h);
        }
        if let Some(h) = node_host(&s.to) {
            hosts.insert(h);
        }
    }
    let id_host: HashMap<i64, &str> = view.facts.targets.iter().map(|t| (t.id, t.host.as_str())).collect();
    let mut cves: BTreeSet<String> = BTreeSet::new();
    for f in &view.facts.findings {
        if let (Some(host), Some(cve)) = (id_host.get(&f.target_id), f.cve.as_deref()) {
            if hosts.contains(*host) && !cve.is_empty() {
                cves.insert(cve.to_ascii_uppercase());
            }
        }
    }
    if cves.is_empty() {
        return None;
    }
    let (mut exploitability, mut kev, mut ransomware, mut epss, mut poc) = (0.0_f64, false, false, 0.0_f64, false);
    let (mut top_cve, mut newest_cve, mut newest_rank) = (String::new(), String::new(), -1_i64);
    for cve in &cves {
        let e = intel.enrich(cve);
        if e.exploitability >= exploitability || top_cve.is_empty() {
            exploitability = e.exploitability;
            top_cve = cve.clone();
        }
        if let Some(k) = &e.kev {
            kev = true;
            ransomware |= k.known_ransomware;
        }
        if let Some(ep) = &e.epss {
            epss = epss.max(ep.score);
        }
        poc |= !e.pocs.is_empty();
        let r = cve_rank(cve);
        if r > newest_rank {
            newest_rank = r;
            newest_cve = cve.clone();
        }
    }
    Some(CandidateIntelDto {
        exploitability,
        kev,
        ransomware,
        epss,
        poc,
        top_cve,
        newest_cve,
        newest_rank: newest_rank.max(0),
        cve_count: cves.len(),
    })
}

pub fn techniques_of(steps: &[wbird::OperationStep]) -> Vec<String> {
    steps.iter().filter(|s| backends::find(&s.ability).is_some()).map(|s| s.ability.clone()).collect()
}

/// The ability id of each technique step, parallel to and in the same order as `techniques_of`.
pub fn technique_abilities_of(steps: &[wbird::OperationStep]) -> Vec<String> {
    steps.iter().filter(|s| backends::find(&s.ability).is_some()).map(|s| s.ability.clone()).collect()
}

/// The backend category of each technique step, parallel to and in the same order as `techniques_of`.
pub fn technique_categories_of(steps: &[wbird::OperationStep]) -> Vec<&'static str> {
    steps.iter().filter_map(|s| backends::find(&s.ability)).map(|b| b.category()).collect()
}

/// A node's fact label, or its masked id when the graph has no label for it.
pub fn label_for(view: &Loaded, node: &str) -> String {
    derivation(&view.graph, node).unwrap_or_else(|| IdMasker::new(&view.facts).mask(node))
}

/// Choke edges for the payload. Their endpoints are raw graph node ids, so they go through the
/// masker like every other id the GUI sends.
fn choke_dtos(candidates: &[Operation], m: &IdMasker) -> Vec<ChokeDto> {
    choke_points(candidates)
        .into_iter()
        .map(|(from, to, ability)| ChokeDto { from: m.mask(&from), to: m.mask(&to), ability })
        .collect()
}

fn chain_labels(g: &FactGraph, c: &Operation, m: &IdMasker) -> Vec<String> {
    let mut out = Vec::with_capacity(c.steps.len() + 1);
    if let Some(first) = c.steps.first() {
        out.push(label(g, &first.from, m));
    }
    for s in &c.steps {
        out.push(label(g, &s.to, m));
    }
    out
}

fn label(g: &FactGraph, id: &str, m: &IdMasker) -> String {
    derivation(g, id).unwrap_or_else(|| m.mask(id))
}

fn facts_dto(facts: &FactSet) -> FactsDto {
    let hosts: HashMap<i64, &str> = facts.targets.iter().map(|t| (t.id, t.host.as_str())).collect();
    let host = |id: i64| hosts.get(&id).copied().unwrap_or("?").to_string();
    FactsDto {
        targets: facts.targets.iter().map(|t| TargetRow { id: t.id, host: t.host.clone() }).collect(),
        services: facts
            .services
            .iter()
            .map(|s| ServiceRow {
                target: host(s.target_id),
                port: s.port,
                proto: s.proto.clone(),
                canon: s.canon.clone(),
                product: s.product.clone(),
                version: s.version.clone(),
            })
            .collect(),
        credentials: facts
            .credentials
            .iter()
            .enumerate()
            .map(|(id, c)| CredentialRow {
                id,
                target: host(c.target_id),
                principal: c.principal.clone(),
                secret: MASKED_SECRET,
                kind: c.kind.clone(),
                port: c.port,
                service: c.service.clone(),
            })
            .collect(),
        access_levels: facts
            .access_levels
            .iter()
            .map(|a| AccessRow {
                target: host(a.target_id),
                principal: a.principal.clone(),
                level: a.level.clone(),
                port: a.port,
                service: a.service.clone(),
            })
            .collect(),
    }
}

/// Full explanation of one candidate, from the library's own `candidate_detail`.
/// The required params a step is still missing, each explained in plain language. Found by asking
/// the backend to build its command and reading back the field it reports missing, one at a time,
/// until the command would build — so it stays correct as backends change, with no second list to
/// maintain. A backend with no `missing required param:` convention simply yields no needs.
fn needs_for(ability: &str, params: &wbird::backends::AbilityParams) -> Vec<StepNeedDto> {
    let Some(backend) = wbird::backends::find(ability) else {
        return vec![];
    };
    let mut probe = params.clone();
    let mut needs = vec![];
    for _ in 0..16 {
        match backend.build_command(&probe) {
            Ok(_) => break,
            Err(e) => {
                let Some(field) = e.strip_prefix("missing required param: ") else { break };
                let field = field.trim().to_string();
                if field.is_empty() || needs.iter().any(|n: &StepNeedDto| n.field == field) {
                    break;
                }
                let (human, hint) = explain_need(ability, &field);
                probe = probe.with(&field, "__probe__");
                needs.push(StepNeedDto { field, human, hint });
            }
        }
    }
    needs
}

/// Plain-language "(what it is, where it comes from)" for a missing param. Keyed on the field name,
/// with a couple of backend-specific overrides. The fallback still names the field, never a bare id.
fn explain_need(ability: &str, field: &str) -> (String, String) {
    let (human, hint) = match field {
        "username" => ("the account to log in as", "a username a cred-check or dump turned up — none on file yet, so run one first or type one"),
        "password" => ("that account's password", "from a crack or dump; type it if you already have it"),
        "hash" => ("that account's NTLM hash", "from a secretsdump step; paste the hash or crack it first"),
        "hashfile" => ("a file of hashes to crack", "the file a dump wrote (e.g. ntds.dump)"),
        "wordlist" => ("a wordlist to crack against", "a path like /usr/share/wordlists/rockyou.txt"),
        "module" => ("the Metasploit module to run", "pick one matching an exploit candidate found for this service (searchsploit/nuclei)"),
        "input_vba" | "input_shellcode" | "input" => ("the payload file to work on", "your own generated payload (.vba / .bin), not a target fact"),
        "proxy_host" => ("your redirector / attacker IP for the tunnel", "your own host, not a target"),
        "query" => ("the product to search exploits for", "normally auto-filled from the service — type it if the service wasn't fingerprinted"),
        "target" | "rhosts" | "rhost" => ("the target host", "normally auto-filled from the step's host"),
        "domain" => ("the Active Directory domain", "from AD recon, e.g. corp.local"),
        "dc" | "dc_ip" => ("the domain controller", "the DC's host or IP from recon"),
        _ => return (format!("a value for \"{field}\""), format!("{ability} needs this before it can run; set it in the knobs")),
    };
    (human.to_string(), hint.to_string())
}

pub fn candidate_detail_dto(view: &Loaded, index: usize) -> Result<CandidateDetailDto, String> {
    let masker = IdMasker::new(&view.facts);
    let front = pareto_front(&view.app.candidates);
    let op = view.app.candidates.get(index).ok_or_else(|| format!("no candidate #{index}"))?;
    let detail = candidate_detail(&view.graph, op);
    let choke = choke_points(&view.app.candidates);

    let steps = detail
        .steps
        .iter()
        .map(|s| {
            let is_choke = choke.iter().any(|(f, t, a)| f == &s.from && t == &s.to && a == &s.ability);
            let (risk_source, risk_text) = match s.risk_source {
                RiskSource::Backend => ("backend", "Declared by the backend's own risk table."),
                RiskSource::GenericBucket => ("generic", "Generic bucket for an edge that restates an observed fact."),
            };
            StepDto {
                index: s.index,
                from: masker.mask(&s.from),
                to: masker.mask(&s.to),
                from_label: label(&view.graph, &s.from, &masker),
                to_label: label(&view.graph, &s.to, &masker),
                ability: s.ability.clone(),
                backend_name: s.backend_name.map(|n| n.to_string()),
                risk_source,
                risk_source_text: risk_text,
                editable_fields: s.editable_fields.iter().map(|f| f.to_string()).collect(),
                category: s.category,
                blast_radius: s.blast_radius,
                blast_label: blast_label(s.blast_radius),
                params: s.params.0.clone(),
                cost: s.cost,
                detection_risk: s.detection_risk,
                reversibility: s.reversibility,
                from_derivation: s.from_derivation.clone(),
                to_derivation: s.to_derivation.clone(),
                rationale: s.rationale.clone(),
                choke: is_choke,
                fire: fire::evaluate(view, index, s.index, false).dto,
                needs: needs_for(&s.ability, &s.params),
            }
        })
        .collect();

    Ok(CandidateDetailDto {
        index,
        total_cost: detail.total_cost,
        total_detection_risk: detail.total_detection_risk,
        min_reversibility: detail.min_reversibility,
        total_blast_radius: detail.total_blast_radius,
        blast_label: blast_label(detail.total_blast_radius),
        pareto: front.iter().any(|f| f == op),
        steps,
    })
}

/// The raw secret of one credential, by its `CredentialRow::id`. This is the only place the raw
/// value leaves the backend, and it is called only when the operator asks to reveal secrets.
pub fn reveal_credential_secret(view: &Loaded, id: usize) -> Result<String, String> {
    view.facts
        .credentials
        .get(id)
        .map(|c| c.secret.clone())
        .ok_or_else(|| format!("no credential #{id} in this engagement"))
}

/// Sets one editable field of one step (`"ability"` or a backend's declared parameter), through
/// the TUI's own edit path. Returns the refreshed detail for that candidate.
pub fn set_step_field(view: &mut Loaded, candidate: usize, step: usize, field: &str, value: &str) -> Result<CandidateDetailDto, String> {
    let op = view.app.candidates.get(candidate).ok_or_else(|| format!("no candidate #{candidate}"))?;
    let step_ref = op.steps.get(step).ok_or_else(|| format!("no step {step} in candidate #{candidate}"))?;
    let target = if field == "ability" {
        if value.trim().is_empty() {
            return Err("an ability id cannot be empty".to_string());
        }
        EditTarget::Ability
    } else {
        let backend = backends::find(&step_ref.ability)
            .ok_or_else(|| format!("'{}' has no registered backend, so it has no editable fields", step_ref.ability))?;
        let i = backend
            .editable_fields()
            .iter()
            .position(|f| *f == field)
            .ok_or_else(|| format!("'{field}' is not an editable field of {}", backend.name()))?;
        EditTarget::Param(i)
    };

    view.app.selected = candidate;
    view.app.step_focus = step;
    view.app.edit_target = target;
    view.app.start_edit();
    for ch in value.chars() {
        view.app.push_edit_char(ch);
    }
    view.app.commit_edit()?;
    candidate_detail_dto(view, candidate)
}

/// Builds the focused step's real command line through the registry, and records the attempt in
/// the audit log. Nothing is executed: this only assembles the string, the same as the terminal.
/// Fails, and builds nothing, if the record cannot be written.
pub fn dispatch_step(view: &mut Loaded, audit_path: &std::path::Path, candidate: usize, step: usize) -> Result<LogEntry, String> {
    let op = view.app.candidates.get(candidate).ok_or_else(|| format!("no candidate #{candidate}"))?;
    if op.steps.get(step).is_none() {
        return Err(format!("no step {step} in candidate #{candidate}"));
    }
    view.app.selected = candidate;
    view.app.step_focus = step;
    let before = view.app.dispatch_log.len();
    view.app.dispatch_selected();
    let dispatched = view
        .app
        .dispatch_log
        .get(before)
        .cloned()
        .ok_or_else(|| "dispatch did not record an outcome".to_string())?;
    let ok = !dispatched.outcome.starts_with("error:");
    let gate = fire::evaluate(view, candidate, step, false).dto;
    // The built command line carries the step's typed secrets, so it is masked like every fire record.
    let secrets = fire::secrets_for(view, Some((candidate, step)));
    let mut e = LogEntry::new(if ok { "built" } else { "error" }, fire::now_ms());
    e.engagement_id = view.engagement_id;
    e.candidate = Some(candidate);
    e.step = Some(step);
    e.ability = dispatched.ability;
    e.hosts = gate.hosts;
    e.authorized = gate.fire_offered;
    e.ok = ok;
    e.command = if ok { fire::mask_secrets(&secrets, &dispatched.outcome) } else { String::new() };
    e.outcome = if ok {
        "command line built; nothing was executed".into()
    } else {
        fire::mask_secrets(&secrets, &dispatched.outcome)
    };
    audit::append(audit_path, &e)?;
    Ok(e)
}

/// The request that starts a chained view: FROM the destination of the step that just fired, TO the
/// same objective. Only a step that fired successfully in this very load can be chained from. The
/// basis says whether that step's real output was recorded (grounded) or only assumed to work.
pub fn chain_request(view: &Loaded, candidate: usize, step: usize) -> Result<(LoadRequest, ChainBasis), String> {
    let fired = view
        .fired_ok
        .as_ref()
        .filter(|f| f.generation == view.generation && f.candidate == candidate && f.step == step)
        .ok_or("only a step that just fired successfully can be chained from; fire it first")?;
    let from_node = view.app.candidates.get(candidate).and_then(|c| c.steps.get(step)).map(|s| s.from.clone()).unwrap_or_default();
    let req = LoadRequest {
        db_path: view.db_path.clone(),
        engagement: view.engagement_id,
        from: Some(fired.to_node.clone()),
        to: view.to.clone(),
        max_candidates: view.max_candidates,
    };
    let from_label = label_for(view, &from_node);
    let basis = if fired.recorded.is_empty() {
        ChainBasis::Assumed(AssumedStep { ability: fired.ability.clone(), from_label, to_label: fired.to_label.clone() })
    } else {
        ChainBasis::Grounded(GroundedStep { ability: fired.ability.clone(), from_label, recorded: fired.recorded.clone() })
    };
    Ok((req, basis))
}

/// Runs one query in the library's query DSL and labels the result for display.
pub fn query_dto(view: &Loaded, query: &str) -> Result<QueryDto, String> {
    let masker = IdMasker::new(&view.facts);
    let node = |id: String| QueryNodeDto { label: label(&view.graph, &id, &masker), id: masker.mask(&id) };
    match run_query(&view.graph, query)? {
        QueryResult::Path { cost, nodes } => Ok(QueryDto { kind: "path", cost: Some(cost), nodes: nodes.into_iter().map(node).collect() }),
        QueryResult::Nodes(ids) => Ok(QueryDto { kind: "nodes", cost: None, nodes: ids.into_iter().map(node).collect() }),
    }
}

/// Maps the IPC-level cap (`None` = default, `Some(0)` = no cap) to the library's `usize`.
pub fn cap_from_ipc(v: Option<u64>) -> usize {
    match v {
        None => DEFAULT_MAX_CANDIDATES,
        Some(0) => usize::MAX,
        Some(n) => usize::try_from(n).unwrap_or(usize::MAX),
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{params, Connection};
    use wbird::{Operation, OperationStep};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Same engagement schema Amban writes (see wbird's tests/support). Two engagements that
    /// share the host string `10.10.11.5` exercise the scoping contract end to end.
    const SCHEMA: &str = "
    CREATE TABLE engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER, last_touched INTEGER);
    CREATE TABLE targets(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagements(id),
        host TEXT NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER, UNIQUE(engagement_id, host));
    CREATE TABLE services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT,
        product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER,
        PRIMARY KEY(target_id, port, proto));
    CREATE TABLE credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, source_rule TEXT, run_id INTEGER,
        port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id, principal, secret));
    CREATE TABLE access_levels(target_id INTEGER, principal TEXT, level TEXT, source_rule TEXT, run_id INTEGER,
        port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id, principal, level));
    ";

    static N: AtomicU64 = AtomicU64::new(0);

    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(name: &str) -> Scratch {
            let n = N.fetch_add(1, Ordering::SeqCst);
            Scratch(std::env::temp_dir().join(format!("wbird-gui-test-{}-{n}-{name}.db", std::process::id())))
        }
        fn path(&self) -> String {
            self.0.to_str().unwrap().to_string()
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Engagement 1 "alpha" (older) and engagement 2 "bravo" (most recently touched). Both have a
    /// target at the same host; each has its own credential and service.
    fn two_engagement_store(path: &str) {
        let c = Connection::open(path).unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c.execute("INSERT INTO engagements(id,label,created,last_touched) VALUES (1,'alpha',100,100)", []).unwrap();
        c.execute("INSERT INTO engagements(id,label,created,last_touched) VALUES (2,'bravo',200,200)", []).unwrap();
        c.execute("INSERT INTO targets(id,engagement_id,host) VALUES (1,1,'10.10.11.5')", []).unwrap();
        c.execute("INSERT INTO targets(id,engagement_id,host) VALUES (2,2,'10.10.11.5')", []).unwrap();
        c.execute("INSERT INTO services(target_id,port,proto,state,canon,product,version) VALUES (1,22,'tcp','open','ssh','OpenSSH','8.2')", []).unwrap();
        c.execute("INSERT INTO services(target_id,port,proto,state,canon,product,version) VALUES (2,445,'tcp','open','smb','Samba','4.15')", []).unwrap();
        c.execute("INSERT INTO credentials(target_id,principal,secret,kind,port,proto,service) VALUES (1,'admin','alpha-pass','password',22,'tcp','ssh')", []).unwrap();
        c.execute("INSERT INTO credentials(target_id,principal,secret,kind,port,proto,service) VALUES (2,'svc','bravo-pass','password',445,'tcp','smb')", []).unwrap();
        c.execute("INSERT INTO access_levels(target_id,principal,level,port,proto,service) VALUES (2,'svc','user',445,'tcp','smb')", params![]).unwrap();
    }

    fn req(path: &str, engagement: Option<i64>) -> LoadRequest {
        LoadRequest { db_path: path.to_string(), engagement, from: None, to: None, max_candidates: DEFAULT_MAX_CANDIDATES }
    }

    #[test]
    fn missing_store_reports_missing_without_a_session() {
        let (boot, view) = load(&req("/definitely/not/here/store.db", None));
        assert_eq!(boot.store.state, "missing");
        assert!(boot.session.is_none() && boot.error.is_none() && view.is_none());
        assert!(boot.engagements.is_empty());
    }

    #[test]
    fn directory_is_unreadable_not_a_crash() {
        let dir = std::env::temp_dir();
        let (boot, view) = load(&req(dir.to_str().unwrap(), None));
        assert_eq!(boot.store.state, "unreadable");
        assert!(view.is_none());
    }

    #[test]
    fn corrupt_file_is_reported_unreadable_with_the_reason() {
        let s = Scratch::new("corrupt");
        std::fs::write(s.path(), b"this is not a sqlite database at all, just text padding padding").unwrap();
        let (boot, view) = load(&req(&s.path(), None));
        assert_eq!(boot.store.state, "unreadable");
        let msg = boot.store.message.expect("unreadable store should say why");
        assert!(msg.contains("could not read"), "{msg}");
        assert!(view.is_none());
    }

    #[test]
    fn default_selects_most_recently_touched_engagement() {
        let s = Scratch::new("default");
        two_engagement_store(&s.path());
        let (boot, view) = load(&req(&s.path(), None));
        let view = view.expect("store should load");
        assert_eq!(view.engagement_id, Some(2));
        let active: Vec<i64> = boot.engagements.iter().filter(|e| e.active).map(|e| e.id).collect();
        assert_eq!(active, vec![2]);
        assert_eq!(boot.engagements.len(), 2);
    }

    #[test]
    fn switching_engagement_loads_only_that_engagements_facts() {
        let s = Scratch::new("switch");
        two_engagement_store(&s.path());
        let (_, alpha) = load(&req(&s.path(), Some(1)));
        let alpha = alpha.unwrap();
        assert_eq!(alpha.facts.credentials.len(), 1);
        assert_eq!(alpha.facts.credentials[0].secret, "alpha-pass");
        assert_eq!(alpha.facts.access_levels.len(), 0, "bravo's access level must not leak into alpha");

        let (_, bravo) = load(&req(&s.path(), Some(2)));
        let bravo = bravo.unwrap();
        assert_eq!(bravo.facts.credentials[0].secret, "bravo-pass");
        assert_eq!(bravo.facts.access_levels.len(), 1);
    }

    #[test]
    fn unknown_engagement_id_is_an_error_that_keeps_the_picker() {
        let s = Scratch::new("unknown");
        two_engagement_store(&s.path());
        let (boot, view) = load(&req(&s.path(), Some(99)));
        assert!(view.is_none());
        let err = boot.error.expect("unknown id should error");
        assert!(err.contains("99") && err.contains("known ids"), "{err}");
        assert_eq!(boot.engagements.len(), 2, "picker must still list real engagements");
    }

    #[test]
    fn legacy_fixture_loads_whole_and_is_flagged_legacy() {
        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sample.db");
        let (boot, view) = load(&req(fixture, None));
        let view = view.expect("fixture should load");
        assert!(boot.legacy, "fixture has no engagements table");
        assert!(boot.engagements.is_empty());
        assert!(view.engagement_id.is_none());
        let session = boot.session.unwrap();
        assert!(!session.candidates.is_empty(), "fixture target should yield candidates via hypothetical objective");
    }

    #[test]
    fn candidate_detail_explains_each_step_with_backend_and_derivation() {
        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sample.db");
        let (_, view) = load(&req(fixture, None));
        let view = view.unwrap();
        let detail = candidate_detail_dto(&view, 0).unwrap();
        assert!(!detail.steps.is_empty());
        for step in &detail.steps {
            assert!(!step.rationale.is_empty());
            assert!(!step.from_label.is_empty() && !step.to_label.is_empty());
        }
        assert!(candidate_detail_dto(&view, 10_000).is_err());
    }

    /// The planner's new candidates reach the frontend: a `searchsploit_lookup` step carries the
    /// product/version Amban recorded as its real `query`, every backend step carries a `category`,
    /// and the shared foothold label no longer claims phishing.
    #[test]
    fn new_cve_steps_and_categories_reach_the_serialized_payload() {
        let db = Scratch::new("cve-payload");
        two_engagement_store(&db.path());
        // Engagement 1's default goal is its stored credential, which never passes through the
        // foothold, so aim at the hypothetical access node that every target gets.
        let goal = LoadRequest {
            to: Some("hypothetical:access:10.10.11.5".to_string()),
            ..req(&db.path(), Some(1))
        };
        let (_, view) = load(&goal);
        let view = view.unwrap();
        let mut seen_searchsploit = false;
        for i in 0..view.app.candidates.len() {
            let detail = candidate_detail_dto(&view, i).unwrap();
            let json = serde_json::to_value(&detail).unwrap();
            for (step, step_json) in detail.steps.iter().zip(json["steps"].as_array().unwrap()) {
                assert!(!step.to_label.contains("via phishing"), "{}", step.to_label);
                if step.ability == "searchsploit_lookup" {
                    seen_searchsploit = true;
                    assert_eq!(step.params.get("query").map(String::as_str), Some("OpenSSH 8.2"));
                    assert_eq!(step_json["category"], "vuln-scan");
                }
                if step.backend_name.is_some() {
                    assert!(step_json["category"].is_string(), "backend step lost its category: {step_json}");
                } else {
                    assert!(step_json["category"].is_null());
                }
            }
        }
        assert!(seen_searchsploit, "no searchsploit_lookup candidate was generated for the ssh service");
    }

    /// The candidate summary exposes `technique_abilities` and `technique_categories`, parallel
    /// to and in the same order as `techniques`, filtered to backend steps only (observed-fact
    /// edges like `has_service`/`has_credential`/`has_access` are excluded from all three).
    #[test]
    fn candidate_summary_exposes_technique_abilities_and_categories() {
        let db = Scratch::new("cve-summary");
        two_engagement_store(&db.path());
        let goal = LoadRequest {
            to: Some("hypothetical:access:10.10.11.5".to_string()),
            ..req(&db.path(), Some(1))
        };
        let (_, view) = load(&goal);
        let view = view.unwrap();
        let dto = session_dto(&view);
        let json = serde_json::to_value(&dto).unwrap();

        let mut seen_non_empty = false;
        let mut seen_searchsploit_category = false;
        for (c, c_json) in dto.candidates.iter().zip(json["candidates"].as_array().unwrap()) {
            assert_eq!(c.technique_abilities.len(), c.techniques.len());
            assert_eq!(c.technique_categories.len(), c.techniques.len());
            assert_eq!(&c.technique_abilities, &c.techniques);
            assert_eq!(
                c_json["technique_abilities"].as_array().unwrap().len(),
                c.techniques.len(),
                "technique_abilities must serialize under its snake_case field name"
            );
            assert_eq!(
                c_json["technique_categories"].as_array().unwrap().len(),
                c.techniques.len(),
                "technique_categories must serialize under its snake_case field name"
            );
            for ability in &["has_service", "has_credential", "has_access", "service_access"] {
                assert!(
                    !c.technique_abilities.iter().any(|a| a == ability),
                    "observed-fact edge {ability} leaked into technique_abilities"
                );
            }
            if !c.techniques.is_empty() {
                seen_non_empty = true;
            }
            if let Some(pos) = c.technique_abilities.iter().position(|a| a == "searchsploit_lookup") {
                assert_eq!(c.technique_categories[pos], "vuln-scan");
                seen_searchsploit_category = true;
            }
        }
        assert!(seen_non_empty, "expected at least one candidate with technique steps");
        assert!(seen_searchsploit_category, "expected a searchsploit_lookup technique with category vuln-scan");
    }

    fn audit_scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wbird-model-audit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("audit.jsonl")
    }

    #[test]
    fn dispatch_of_a_registered_backend_names_the_missing_parameter_and_is_audited() {
        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sample.db");
        let (_, view) = load(&req(fixture, None));
        let mut view = view.unwrap();
        let audit_path = audit_scratch("missing-param");
        let entry = dispatch_step(&mut view, &audit_path, 0, 0).unwrap();
        assert_eq!(entry.ability, view.app.candidates[0].steps[0].ability);
        assert!(!entry.outcome.is_empty());
        let recorded = audit::read_all(&audit_path).unwrap();
        assert_eq!(recorded.len(), 1, "every build attempt is written to the audit log");
        assert_eq!(recorded[0].kind, if entry.ok { "built" } else { "error" });
        let _ = std::fs::remove_dir_all(audit_path.parent().unwrap());
    }

    #[test]
    fn editing_an_ability_to_an_unknown_id_dispatches_as_an_error() {
        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sample.db");
        let (_, view) = load(&req(fixture, None));
        let mut view = view.unwrap();
        let audit_path = audit_scratch("unknown-ability");
        set_step_field(&mut view, 0, 0, "ability", "custom_ability").unwrap();
        let entry = dispatch_step(&mut view, &audit_path, 0, 0).unwrap();
        assert!(!entry.ok);
        assert!(entry.outcome.contains("custom_ability"), "{}", entry.outcome);
        assert_eq!(audit::read_all(&audit_path).unwrap()[0].kind, "error");
        let _ = std::fs::remove_dir_all(audit_path.parent().unwrap());
    }

    #[test]
    fn setting_a_non_editable_field_is_rejected_not_silently_stored() {
        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sample.db");
        let (_, view) = load(&req(fixture, None));
        let mut view = view.unwrap();
        assert!(set_step_field(&mut view, 0, 0, "definitely_not_a_field", "x").is_err());
    }

    #[test]
    fn empty_store_has_no_engagements_and_no_candidates() {
        let s = Scratch::new("empty");
        let c = Connection::open(s.path()).unwrap();
        c.execute_batch(SCHEMA).unwrap();
        drop(c);
        let (boot, view) = load(&req(&s.path(), None));
        let view = view.expect("empty but valid store should load");
        assert!(boot.engagements.is_empty());
        assert!(!boot.legacy);
        let session = boot.session.unwrap();
        assert!(session.candidates.is_empty());
        assert!(session.note.is_some());
        assert!(view.engagement_id.is_none());
    }

    #[test]
    fn credential_secrets_never_appear_in_node_ids_the_gui_shows() {
        let s = Scratch::new("mask");
        two_engagement_store(&s.path());
        let (boot, view) = load(&req(&s.path(), Some(2)));
        let view = view.unwrap();
        let masker = IdMasker::new(&view.facts);
        assert_eq!(masker.mask("cred:10.10.11.5:svc:bravo-pass"), "cred:10.10.11.5:svc:••••••");
        assert_eq!(masker.mask("target:10.10.11.5"), "target:10.10.11.5");
        // The objective shown in the status bar and the session DTO must be masked as well.
        let session = boot.session.unwrap();
        let shown = format!("{:?} {:?}", session.from, session.to);
        assert!(!shown.contains("bravo-pass"), "{shown}");
        // Every node id in the detail and query output is masked.
        let q = query_dto(&view, "NODES WHERE kind = Credential").unwrap();
        for n in &q.nodes {
            assert!(!n.id.contains("bravo-pass"), "{}", n.id);
        }
    }

    /// The serialized payload is what the webview receives. A raw secret must not be in it; the
    /// masked placeholder must be (so the check cannot pass just because nothing was serialized).
    #[test]
    fn serialized_payloads_never_contain_a_raw_secret() {
        let s = Scratch::new("payload");
        two_engagement_store(&s.path());
        let (boot, view) = load(&req(&s.path(), Some(2)));
        let view = view.unwrap();
        let json = serde_json::to_string(&boot).unwrap();
        assert!(!json.contains("bravo-pass"), "raw secret leaked into the session payload: {json}");
        assert!(json.contains(MASKED_SECRET), "credential row should carry the masked form: {json}");
        let q = query_dto(&view, "NODES WHERE kind = Credential").unwrap();
        let qjson = serde_json::to_string(&q).unwrap();
        assert!(!qjson.contains("bravo-pass"), "raw secret leaked into a query payload: {qjson}");
    }

    /// A credential node can be a choke point, and its id embeds the secret. The choke list must
    /// carry the masked id.
    #[test]
    fn choke_points_carry_masked_node_ids_not_the_secret() {
        let s = Scratch::new("choke");
        two_engagement_store(&s.path());
        let (_, view) = load(&req(&s.path(), Some(2)));
        let view = view.unwrap();
        let masker = IdMasker::new(&view.facts);
        let step = |from: &str, to: &str| OperationStep {
            from: from.into(),
            to: to.into(),
            ability: "use_credential".into(),
            cost: 1.0,
            detection_risk: 0.1,
            reversibility: 0.9,
            blast_radius: 0.1,
            params: wbird::backends::AbilityParams::new(),
        };
        let through_cred = "cred:10.10.11.5:svc:bravo-pass";
        let a = Operation::from_steps(vec![step("target:10.10.11.5", through_cred), step(through_cred, "access:10.10.11.5:svc:user")]);
        let b = Operation::from_steps(vec![step("target:10.10.11.5", through_cred), step(through_cred, "target:10.10.11.5")]);
        let dtos = choke_dtos(&[a, b], &masker);
        assert!(!dtos.is_empty(), "the shared first edge should be a choke point");
        let json = serde_json::to_string(&dtos).unwrap();
        assert!(!json.contains("bravo-pass"), "raw secret leaked through a choke point: {json}");
        assert!(json.contains("cred:10.10.11.5:svc:••••••"), "{json}");
    }

    /// The raw value comes back only from the explicit reveal call, by credential index.
    #[test]
    fn reveal_returns_one_secret_on_request_and_rejects_unknown_ids() {
        let s = Scratch::new("reveal");
        two_engagement_store(&s.path());
        let (boot, view) = load(&req(&s.path(), Some(2)));
        let view = view.unwrap();
        let row = &boot.session.as_ref().unwrap().facts.credentials[0];
        assert_eq!(row.secret, MASKED_SECRET);
        assert_eq!(reveal_credential_secret(&view, row.id).unwrap(), "bravo-pass");
        assert!(reveal_credential_secret(&view, 99).is_err());
    }

    #[test]
    fn cap_mapping_defaults_and_zero_means_all() {
        assert_eq!(cap_from_ipc(None), DEFAULT_MAX_CANDIDATES);
        assert_eq!(cap_from_ipc(Some(0)), usize::MAX);
        assert_eq!(cap_from_ipc(Some(25)), 25);
    }

    #[test]
    fn needs_explains_each_missing_param_in_plain_language() {
        use wbird::backends::AbilityParams;
        // netexec has target + username + password; supply only the target.
        let p = AbilityParams::new().with("target", "10.10.11.5");
        let needs = needs_for("netexec_smb_auth_check", &p);
        let fields: Vec<&str> = needs.iter().map(|n| n.field.as_str()).collect();
        assert!(fields.contains(&"username") && fields.contains(&"password"), "both still-missing params are reported: {fields:?}");
        assert!(!fields.contains(&"target"), "a param already set is not a need");
        for n in &needs {
            assert!(!n.human.is_empty() && !n.hint.is_empty(), "each need is explained, not a bare id");
            assert!(!n.human.contains("missing required param"), "no raw backend error leaks into the human text");
        }
    }

    #[test]
    fn a_fully_specified_step_reports_no_needs() {
        use wbird::backends::AbilityParams;
        let p = AbilityParams::new().with("query", "nginx 1.4.0");
        assert!(needs_for("searchsploit_lookup", &p).is_empty(), "searchsploit with a query is ready");
    }

    #[test]
    fn an_unknown_field_still_gets_a_plain_explanation_not_a_bare_id() {
        let (human, hint) = explain_need("some_tool", "weird_field");
        assert!(human.contains("weird_field") && !hint.is_empty());
    }

    #[test]
    fn cve_rank_and_node_host_parse_as_expected() {
        assert!(cve_rank("CVE-2024-0001") > cve_rank("CVE-2021-99999"), "newer year ranks higher");
        assert_eq!(cve_rank("not-a-cve"), 0);
        assert_eq!(node_host("target:10.10.11.5").as_deref(), Some("10.10.11.5"));
        assert_eq!(node_host("service:10.10.11.5:443:tcp").as_deref(), Some("10.10.11.5"));
        assert_eq!(node_host("hypothetical:escalation:10.10.11.5").as_deref(), Some("10.10.11.5"));
        assert_eq!(node_host("cred:10.10.11.5:admin:pw"), None, "non-path nodes yield no host");
    }

    /// A store (with the findings table) holding one authorized target, an open http service, and one
    /// nuclei finding carrying a CVE — enough for the planner to produce a candidate on that host.
    fn store_with_a_cve_finding(path: &str) {
        let c = Connection::open(path).unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c.execute_batch("CREATE TABLE findings(target_id INTEGER NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, name TEXT, cve TEXT, severity TEXT, port INTEGER, proto TEXT, service TEXT, source_rule TEXT, evidence TEXT, last_seen INTEGER NOT NULL, PRIMARY KEY(target_id,source,ref));").unwrap();
        c.execute("INSERT INTO engagements(id,label,created,last_touched) VALUES (1,'lab',100,100)", []).unwrap();
        c.execute("INSERT INTO targets(id,engagement_id,host,authorized_at) VALUES (1,1,'10.10.11.5',1700000000)", []).unwrap();
        c.execute("INSERT INTO services(target_id,port,proto,state,canon,product,version) VALUES (1,443,'tcp','open','https','nginx','1.20')", []).unwrap();
        c.execute("INSERT INTO findings(target_id,source,ref,name,cve,severity,port,proto,source_rule,evidence,last_seen) VALUES (1,'nuclei','CVE-2021-23017','nginx off-by-one','CVE-2021-23017','high',443,'tcp','wbird:nuclei_scan','ev',1)", []).unwrap();
    }

    #[test]
    fn candidate_intel_reflects_kev_epss_for_the_hosts_findings() {
        let s = Scratch::new("intel-rank");
        store_with_a_cve_finding(&s.path());
        let (_boot, view) = load(&req(&s.path(), Some(1)));
        let view = view.unwrap();

        // seed the intel cache: CVE-2021-23017 is on KEV with a 0.42 EPSS score
        let intel = wbird::intel::Intel::in_memory().unwrap();
        intel.cache.replace_kev(&[wbird::intel::Kev { cve: "CVE-2021-23017".into(), date_added: "2022-01-01".into(), known_ransomware: false }], "marker", 0).unwrap();
        intel.cache.replace_epss(&[wbird::intel::Epss { cve: "CVE-2021-23017".into(), score: 0.42, percentile: 0.9, model_date: "2026-01-01".into() }], 0).unwrap();

        // at least one candidate touches 10.10.11.5 and should carry the finding's intel
        let hit = view.app.candidates.iter().find_map(|c| candidate_intel(&view, &intel, c)).expect("a candidate with intel");
        assert!(hit.kev, "the CVE is on KEV");
        assert!((hit.epss - 0.42).abs() < 1e-9, "epss carried through");
        assert!(hit.exploitability > 0.6, "kev floor + epss, got {}", hit.exploitability);
        assert_eq!(hit.top_cve, "CVE-2021-23017");
        assert_eq!(hit.newest_cve, "CVE-2021-23017");
        assert_eq!(hit.cve_count, 1);
    }

    #[test]
    fn candidate_intel_is_none_without_a_cve_finding() {
        // the two-engagement store has no findings table at all -> no intel
        let s = Scratch::new("intel-none");
        two_engagement_store(&s.path());
        let (_boot, view) = load(&req(&s.path(), Some(2)));
        let view = view.unwrap();
        let intel = wbird::intel::Intel::in_memory().unwrap();
        assert!(view.app.candidates.iter().all(|c| candidate_intel(&view, &intel, c).is_none()));
    }
}
