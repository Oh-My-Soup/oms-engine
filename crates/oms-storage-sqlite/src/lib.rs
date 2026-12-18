//! `oms-storage-sqlite` — SQLite WAL fenced transactional storage backend for OMS v2
//! (RFC-0001 §2.1, §4.4 Slot 4, Scenarios 4 & 10).
//!
//! # Guarantees
//! - `#![forbid(unsafe_code)]`
//! - SQLite WAL durability (`PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;`).
//! - Strictly separated histories (`execution_journal` vs `canonical_transcript`), atomic
//!   `retention_outbox`, `injection_receipts` enforcing RFC-0001 §2.2 rule 6 delivery invariants,
//!   and scope-authorized content-addressed `blobs`.
//! - Every mutation executes an atomic Fenced CAS inside `BEGIN IMMEDIATE` verifying
//!   `lease_valid == 1 && lease_holder == writer_id && lease_epoch == expected_lease_epoch && move_state == 'Active' && revision == expected_rev`.

#![forbid(unsafe_code)]

mod schema;
mod store;

pub use schema::{
    blob_ref_for_digest, context_blob_scope, session_blob_scope, MoveState, UNSCOPED_BLOB_SCOPE,
};
pub use store::{SqliteSessionStore, StoredInjectionReceipt};
