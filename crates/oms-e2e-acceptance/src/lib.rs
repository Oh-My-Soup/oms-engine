//! `oms-e2e-acceptance` — Master RFC-0001 Phase 1 End-to-End Acceptance Suite.
//!
//! All integration tests reside under `tests/phase1_acceptance.rs` and cover:
//! - Scenario 00: Full Phase 1 CLI walkthrough against real signed `oms-store-dev` + `oms-tool-files`
//! - Scenarios 01–15: All 15 mandatory RFC-0001 v5 acceptance scenarios.

#![forbid(unsafe_code)]
