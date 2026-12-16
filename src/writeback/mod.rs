//! Real-fact write-back. A fired step that succeeded has its captured output read by a per-backend
//! parser, and each recognized fact is written into Amban's own `credentials` or `access_levels`
//! table, so the next load of the store reflects what actually happened.
//!
//! Only four backends have a parser (see [`parse`]). Every other backend returns `None` from
//! [`parse_output`], and its successful run keeps the honest "assumed success" chain behavior.
//! Every row written here is tagged `source_rule = 'wbird:<ability>'`.

pub mod parse;
pub mod store;

pub use parse::{parse_output, NewFact, Parsed};
pub use store::record_facts;
