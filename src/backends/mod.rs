//! Agent 2 owns the rest of this directory (one file per backend tool). This file defines the
//! shared `Ability` trait every backend implements — decided once, here, so no adapter invents
//! its own shape.
pub mod metasploit;
pub mod searchsploit;
pub mod nuclei;
pub mod impacket;
pub mod netexec;
pub mod hashcat;
pub mod ligolo;
pub mod bloodhound;
pub mod set;
pub mod gophish;
pub mod evilginx2;
pub mod phishery;
pub mod evilclippy;
pub mod shellforge;
pub mod scarecrow;
pub mod export;
use std::collections::BTreeMap;

/// Parameters an operator (or a COA candidate) supplies to an Ability, by name. Deliberately a
/// plain string map, not a typed struct per backend — `editable_fields` is what lets the TUI
/// know which keys a given backend actually uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AbilityParams(pub BTreeMap<String, String>);

impl AbilityParams {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }
    pub fn with(mut self, key: &str, value: &str) -> Self {
        self.0.insert(key.to_string(), value.to_string());
        self
    }
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|s| s.as_str())
    }
}

/// Static risk score. v1 is a plain lookup table per backend — not a model, not learned, just
/// numbers a human picked. All in [0.0, 1.0]: detection_risk 0.0 = very unlikely to be noticed,
/// 1.0 = very likely; reversibility 0.0 = hard/impossible to clean up, 1.0 = trivially reversible;
/// blast_radius 0.0 = affects only its intended target, 1.0 = can reach beyond it (a service
/// crash, an account lockout, or a real third party such as a phishing recipient).
#[derive(Debug, Clone, Copy)]
pub struct RiskScore {
    pub detection_risk: f64,
    pub reversibility: f64,
    pub blast_radius: f64,
}

/// One real tool backend. The edge label `EdgeData::ability` in `crate::graph::model` (Agent 1's
/// graph) is this trait's `id()` string — that's how a COA candidate's abstract edge becomes a
/// concrete, runnable thing.
pub trait Ability {
    /// Stable id, matches the ability string used as a graph edge label. snake_case.
    fn id(&self) -> &'static str;
    /// Human-readable name for the TUI.
    fn name(&self) -> &'static str;
    /// Coarse category for grouping/filtering in the GUI - not used by risk scoring or the planner
    /// itself, purely descriptive. One of: "phishing", "exploit", "vuln-scan", "credential-access",
    /// "lateral-movement", "payload-delivery", "reporting".
    fn category(&self) -> &'static str;
    /// Builds the real command line for this backend from the given parameters. Err(String)
    /// names the missing/invalid parameter — never silently default a required one.
    fn build_command(&self, params: &AbilityParams) -> Result<String, String>;
    /// Which parameter keys this backend's own UI may let the operator edit — Mythic's
    /// `supported_ui_features` idea, per-backend, not one generic form for every tool.
    fn editable_fields(&self) -> &'static [&'static str];
    /// Static v1 lookup-table score. Not computed from params — same for every call.
    fn risk(&self) -> RiskScore;
}

/// Every backend this binary knows how to task, in one place. This is what turns an abstract
/// `EdgeData::ability` string into something that can actually build a real command line —
/// add a backend module above, then one line here, and dispatch/risk-scoring see it immediately.
pub fn registry() -> Vec<Box<dyn Ability>> {
    vec![
        Box::new(metasploit::Metasploit),
        Box::new(searchsploit::Searchsploit),
        Box::new(nuclei::Nuclei),
        Box::new(impacket::ImpacketSecretsdump),
        Box::new(netexec::NetExec),
        Box::new(hashcat::Hashcat),
        Box::new(ligolo::LigoloAgent),
        Box::new(bloodhound::BloodHoundCollect),
        Box::new(set::Set),
        Box::new(gophish::Gophish),
        Box::new(evilginx2::Evilginx2),
        Box::new(phishery::Phishery),
        Box::new(evilclippy::EvilClippy),
        Box::new(shellforge::ShellForge),
        Box::new(scarecrow::ScareCrow),
        Box::new(export::ReportExport),
    ]
}

/// Looks up one backend by its `id()`. None means the ability string doesn't match any
/// registered backend — e.g. it was hand-edited to something custom in the TUI.
pub fn find(id: &str) -> Option<Box<dyn Ability>> {
    registry().into_iter().find(|a| a.id() == id)
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    #[test]
    fn every_backend_resolves_by_its_own_id() {
        for backend in registry() {
            let id = backend.id();
            let found = find(id).unwrap_or_else(|| panic!("registry entry '{id}' doesn't resolve via find()"));
            assert_eq!(found.id(), id);
        }
    }

    #[test]
    fn every_backend_declares_a_known_category() {
        const CATEGORIES: [&str; 7] = [
            "phishing",
            "exploit",
            "vuln-scan",
            "credential-access",
            "lateral-movement",
            "payload-delivery",
            "reporting",
        ];
        let backends = registry();
        assert_eq!(backends.len(), 16, "the test is meant to cover every registered backend");
        for backend in backends {
            let c = backend.category();
            assert!(CATEGORIES.contains(&c), "{} has unknown category '{c}'", backend.id());
        }
    }

    #[test]
    fn unknown_ability_id_resolves_to_none() {
        assert!(find("not_a_real_ability").is_none());
    }
}
