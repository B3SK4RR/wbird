//! wbird: a course-of-action (COA) generator over Amban's fact store.
//!
//! wbird never re-scans anything itself — it only reads Amban's existing SQLite fact store, one
//! engagement at a time. This library is the reusable core: fact-store reading ([`graph::facts`]),
//! attack-graph building ([`graph::model`]), candidate generation and derivation ([`coa`]), the
//! query DSL ([`graph::query`]), the backend registry ([`backends`]), and the TUI's app state
//! ([`tui::App`]). The `wbird` binary is a thin CLI over it; a GUI frontend can depend on this
//! crate directly and skip the terminal code entirely.

pub mod backends;
pub mod bloodhound;
pub mod writeback;
pub mod cli;
pub mod coa;
pub mod demo;
pub mod graph;
pub mod intel;
pub mod orchestrate;
pub mod session;
pub mod tui;

pub use cli::{parse_args, Args};
pub use coa::{
    candidate_detail, choke_points, derivation, generate_candidates, pareto_front, step_detail, CandidateDetail, Operation,
    OperationStep, RiskSource, StepDetail,
};
pub use coa::risk_table::blast_label;
pub use demo::run_demo;
pub use graph::{
    host_authorized_now, list_engagements, load_engagement_from_sqlite, load_from_sqlite, run_query, EngagementInfo,
    FactGraph, FactSet, QueryResult, Target,
};
pub use session::{default_objective, open_session, Session, SessionOptions, DEFAULT_MAX_CANDIDATES, MAX_DEPTH};
pub use tui::run_interactive;
