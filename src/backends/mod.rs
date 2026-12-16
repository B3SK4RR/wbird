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
#[derive(Debug, Clone, Default)]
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

/// Static detection-risk / reversibility score. v1 is a plain lookup table per backend — not a
/// model, not learned, just two numbers a human picked. Both in [0.0, 1.0]: detection_risk 0.0
/// = very unlikely to be noticed, 1.0 = very likely; reversibility 0.0 = hard/impossible to
/// clean up, 1.0 = trivially reversible.
#[derive(Debug, Clone, Copy)]
pub struct RiskScore {
    pub detection_risk: f64,
    pub reversibility: f64,
}

/// One real tool backend. The edge label `EdgeData::ability` in `crate::graph::model` (Agent 1's
/// graph) is this trait's `id()` string — that's how a COA candidate's abstract edge becomes a
/// concrete, runnable thing.
pub trait Ability {
    /// Stable id, matches the ability string used as a graph edge label. snake_case.
    fn id(&self) -> &'static str;
    /// Human-readable name for the TUI.
    fn name(&self) -> &'static str;
    /// Builds the real command line for this backend from the given parameters. Err(String)
    /// names the missing/invalid parameter — never silently default a required one.
    fn build_command(&self, params: &AbilityParams) -> Result<String, String>;
    /// Which parameter keys this backend's own UI may let the operator edit — Mythic's
    /// `supported_ui_features` idea, per-backend, not one generic form for every tool.
    fn editable_fields(&self) -> &'static [&'static str];
    /// Static v1 lookup-table score. Not computed from params — same for every call.
    fn risk(&self) -> RiskScore;
}
