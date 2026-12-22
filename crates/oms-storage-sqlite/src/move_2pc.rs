//! Durable SQLite WAL Distributed Two-Phase Session Moves (`2PC`) wired directly onto
//! the Verus-verified `oms-move-kernel` state machine (RFC-0001 v5 §3.2, §4.4 Slot 4, §7 Phase 3).
//!
//! # Protocol Phases & Crash Recovery
//! 1. **Phase 1a (`prepare_source_move_out`)**: Inside `BEGIN IMMEDIATE` on `source`, drives
//!    [`Move2pcMachine::init_move`] + [`Move2pcMachine::prepare_source`], transitions
//!    `sessions.move_state = 'PreparingMove'`, invalidates `lease_valid = 0`, monotonically bumps
//!    `lease_epoch`, and exports a deterministic SHA-256 [`SessionMoveBundle`].
//! 2. **Phase 1b (`prepare_dest_move_in`)**: Inside `BEGIN IMMEDIATE` on `dest`, verifies and
//!    persists every referenced content-addressed blob first (RFC-0001 §4.4 Slot 4), stages all
//!    session rows under `sessions.move_state = 'PreparedInbound'` and `lease_valid = 0` (mutations
//!    strictly blocked), recomputes `staged_digest` from the staged SQLite rows, and drives
//!    [`Move2pcMachine::prepare_dest`]. Any 1-byte tampering fails closed with
//!    [`SessionMoveError::DigestMismatch`] and rolls back the entire destination transaction.
//! 3. **Phase 2a ([`TwoPhaseMoveCoordinator::record_commit_decision`])**: Verifies both prepared
//!    nodes, drives [`Move2pcMachine::decide_commit`], and commits `decision = 'Commit'` durably
//!    to the coordinator's SQLite WAL (`move_2pc_transactions`). Once `Commit` is recorded,
//!    conservative abort is permanently forbidden to prevent split-brain.
//! 4. **Phase 2b (`commit_dest_move_in`)**: Verifies coordinator `Commit`, drives
//!    [`Move2pcMachine::commit_dest`], and atomically activates `dest` (`move_state = 'Active'`,
//!    `lease_valid = 1`, `lease_holder = new_dest_writer`, bumped `lease_epoch`).
//! 5. **Phase 2c (`finalize_source_moved_out`)**: Verifies coordinator `Commit` and active `dest`,
//!    drives [`Move2pcMachine::finalize_source_moved_out`], and permanently fences `source`
//!    (`move_state = 'MovedOut'`, `lease_valid = 0`).
//! 6. **Conservative Abort & Crash Recovery (`abort_two_phase_move`, `recover_two_phase_session_move`)**:
//!    Rolls forward to `MovedOut / Active` if coordinator durably recorded `Commit`, or
//!    conservatively aborts back to `source = Active` with a strictly bumped `lease_epoch` (fencing
//!    pre-move writers) and cleans/fences `dest = AbortedInbound` if coordinator remained `Pending`.
//!
//! A move that an older build prepared with a version 1 or 2 snapshot digest cannot continue and
//! fails with [`SessionMoveError::OutdatedSnapshot`]. Recovery still aborts it, or rolls it
//! forward if the older build had already recorded `Commit`.
//!
//! [`Move2pcMachine::init_move`]: oms_move_kernel::Move2pcMachine::init_move
//! [`Move2pcMachine::prepare_source`]: oms_move_kernel::Move2pcMachine::prepare_source
//! [`Move2pcMachine::prepare_dest`]: oms_move_kernel::Move2pcMachine::prepare_dest
//! [`Move2pcMachine::decide_commit`]: oms_move_kernel::Move2pcMachine::decide_commit
//! [`Move2pcMachine::commit_dest`]: oms_move_kernel::Move2pcMachine::commit_dest
//! [`Move2pcMachine::finalize_source_moved_out`]: oms_move_kernel::Move2pcMachine::finalize_source_moved_out

mod abort;
mod bundle;
mod commit;
mod coordinator;
mod error;
mod kernel_view;
mod node_state;
mod prepare;
mod recovery;
mod snapshot;

pub use abort::abort_two_phase_move;
pub use bundle::{
    PreparedDestMove, PreparedSourceMove, SESSION_MOVE_SNAPSHOT_DOMAIN, SessionMoveBlob,
    SessionMoveBundle, SessionMoveReceiptRecord,
};
pub use commit::{commit_dest_move_in, finalize_source_moved_out};
pub use coordinator::{CoordinatorTxRecord, TwoPhaseMoveCoordinator};
pub use error::SessionMoveError;
pub use prepare::{prepare_dest_move_in, prepare_source_move_out};
pub use recovery::{
    CompletedSessionMoveReport, MoveRecoveryOutcome, execute_two_phase_session_move,
    recover_two_phase_session_move,
};
