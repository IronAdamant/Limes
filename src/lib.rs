//! Limes — pure-`std`, zero-dependency Rust Trust-Boundary & TCB Axiom Ledger.
//!
//! Enforces `#![forbid(unsafe_code)]` across the entire crate so Limes adds
//! zero `unsafe` axioms to its own Trusted Computing Base.

#![forbid(unsafe_code)]

pub mod allowlist;
pub mod allowlist_sig;
pub mod axiom_attr;
pub mod axiom_rules;
pub mod axiom_scan;
pub mod call_extract;
pub mod cli;
pub mod dep_audit;
pub mod git_exec;
pub mod include_resolve;
pub mod include_scan;
pub mod macro_axiom;
pub mod mcp;
pub mod path_guard;
pub mod ratchet;
pub mod ready;
pub mod report;
pub mod rust_strip;
pub mod taint_graph;
pub mod use_alias;
pub mod velum;
