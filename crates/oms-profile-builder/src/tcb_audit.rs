//! Deterministic Source-Tree Merkle SHA-256 Scanner and `build.rs` / Proc-Macro / `unsafe`
//! TCB Auditor (RFC-0001 v5 §4.3, §5.2, §7 Phase 3).

mod build_scripts;
mod cargo_manifest;
mod crate_audit;
mod macro_rules_check;
mod rust_lexer;
mod source_directives;
mod source_tree;
mod unsafe_tokens;

pub(crate) use crate_audit::compute_crate_directory_merkle;
pub use crate_audit::{CrateTcbAudit, audit_crate_tcb, compute_crate_tcb_digest};
pub use source_tree::sha256_hex;
pub(crate) use unsafe_tokens::expr_contains_unsafe;
