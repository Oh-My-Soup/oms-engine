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
//! A move that an older build prepared with a version 1 snapshot digest cannot continue and fails
//! with [`SessionMoveError::OutdatedSnapshot`]. Recovery still aborts it, or rolls it forward if
//! the older build had already recorded `Commit`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex},
};

use oms_contracts::{
    BlobRef, BranchId, ContentDigest, ContractError, EffectId, EngineId, ExecutionContextScope,
    InjectionReceipt, JournalEntry, LeaseEpoch, RetentionRecord, RetentionStatus, SessionHeader,
    SessionId, StorageFence,
};
use oms_move_kernel::{
    CoordinatorDecision, DestNodeState, LeaseEpoch as KernelLeaseEpoch, Move2pcMachine,
    MoveKernelError, MoveTxId, NodeId, NodeMoveMode, PayloadDigest256, SessionRev, SourceNodeState,
    WriterId,
};
use oms_sdk::SdkError;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    jsonl_migration::{TranscriptArenaRow, collect_message_blob_refs, load_transcript_arena_conn},
    schema::{
        MoveState, UNSCOPED_BLOB_SCOPE, configure_pragmas, context_blob_scope, i64_to_u64,
        lifecycle_state_to_db, now_unix_ms, retention_status_to_db, session_blob_scope,
        sha256_hex_from_blob_ref, sqlite_err, u64_to_i64, verify_digest_and_blob_ref,
    },
    store::{
        SqliteSessionStore, harden_sqlite_db_files, insert_injection_receipt_for_effect_tx,
        persist_verified_blob_tx, prepare_private_sqlite_path, verify_blob_persisted_tx,
    },
};

/// Domain separation prefix for 256-bit canonical session move snapshot digests.
pub const SESSION_MOVE_SNAPSHOT_DOMAIN: &[u8] = b"OMS-2PC-SESSION-SNAPSHOT-V2\0";

/// Domain prefix of version 1 digests, which older builds may have left in a database.
const SNAPSHOT_DOMAIN_V1: &[u8] = b"OMS-2PC-SESSION-SNAPSHOT-V1\0";

/// Which snapshot digest to compute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnapshotVersion {
    /// Does not cover the `provider_effect_id` of injection receipts. Only used to recognize
    /// moves that an older build started.
    V1,
    /// Covers every field of the bundle.
    V2,
}

/// Typed error surface for Distributed Two-Phase Session Moves (`2PC`).
#[derive(Debug, Error)]
pub enum SessionMoveError {
    /// Mutation blocked because session is in a non-Active move state (`PreparingMove`,
    /// `PreparedInbound`, `MovedOut`, `AbortedInbound`, or `Frozen`).
    #[error(
        "session {session_id} move_state `{move_state:?}` blocks mutations (split-brain protection)"
    )]
    SessionMoveBlocksMutation {
        session_id: SessionId,
        move_state: MoveState,
    },

    /// Writer presented an invalidated lease, wrong writer ID, or stale `lease_epoch`.
    #[error("stale or invalid lease fence on session {session_id}: {reason}")]
    StaleLeaseFence {
        session_id: SessionId,
        reason: String,
    },

    /// Staged or observed session revision did not match expected revision.
    #[error("session {session_id} revision mismatch: expected {expected}, observed {observed}")]
    RevisionMismatch {
        session_id: SessionId,
        expected: u64,
        observed: u64,
    },

    /// Snapshot or blob SHA-256 digest mismatch detected prior to destination activation.
    #[error(
        "2PC snapshot/blob SHA-256 digest mismatch ({context}): expected {expected}, computed {actual}"
    )]
    DigestMismatch {
        context: String,
        expected: String,
        actual: String,
    },

    /// The move was prepared by an older build, whose snapshot digest does not cover everything
    /// this build moves. Recovering the move restores the session.
    #[error(
        "session {0} has a move that was prepared by an older version of OMS; recover that move, then start it again"
    )]
    OutdatedSnapshot(SessionId),

    /// Coordinator has already durably decided `Commit`; abort or conflicting transition refused.
    #[error("2PC move transaction {tx_id} has already durably decided Commit; abort is forbidden")]
    CommitAlreadyDecided { tx_id: u64 },

    /// Coordinator has already durably decided `Abort`; commit or prepare refused.
    #[error("2PC move transaction {tx_id} has already durably decided Abort")]
    AbortAlreadyDecided { tx_id: u64 },

    /// Target session was not found on the storage node.
    #[error("session {0} not found")]
    SessionNotFound(SessionId),

    /// Unknown 2PC move transaction ID across coordinator and participant nodes.
    #[error("2PC move transaction {0} not found")]
    TransactionNotFound(u64),

    /// Destination already holds an active or conflicting session with the same `SessionId`.
    #[error("session {0} already exists on destination node")]
    SessionAlreadyExistsOnDest(SessionId),

    /// Malformed bundle, invalid identifier, or unauthorized blob scope.
    #[error("invalid 2PC session move bundle: {0}")]
    InvalidBundle(String),

    /// Direct protocol error returned by the Verus-verified `oms-move-kernel` state machine.
    #[error("move kernel protocol error: {0:?}")]
    Kernel(MoveKernelError),

    /// Underlying `SqliteSessionStore` / `oms-sdk` storage error.
    #[error("storage error: {0}")]
    Storage(#[from] SdkError),
}

impl SessionMoveError {
    fn from_kernel_err(
        err: MoveKernelError,
        tx_id: Option<u64>,
        session_id: Option<SessionId>,
        move_state: Option<MoveState>,
    ) -> Self {
        match err {
            MoveKernelError::CommitAlreadyDecided => Self::CommitAlreadyDecided {
                tx_id: tx_id.unwrap_or(0),
            },
            MoveKernelError::AbortAlreadyDecided => Self::AbortAlreadyDecided {
                tx_id: tx_id.unwrap_or(0),
            },
            MoveKernelError::SplitBrainBlocked => match (session_id, move_state) {
                (Some(sid), Some(ms)) => Self::SessionMoveBlocksMutation {
                    session_id: sid,
                    move_state: ms,
                },
                _ => Self::Kernel(err),
            },
            MoveKernelError::StaleSourceFence | MoveKernelError::StaleDestFence => match session_id
            {
                Some(sid) => Self::StaleLeaseFence {
                    session_id: sid,
                    reason: format!("{err:?}"),
                },
                None => Self::Kernel(err),
            },
            _ => Self::Kernel(err),
        }
    }
}

/// Content-addressed scoped blob carried inside a [`SessionMoveBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMoveBlob {
    pub blob_ref: BlobRef,
    pub sha256_hex: String,
    pub scopes: Vec<String>,
    pub bytes: Vec<u8>,
}

/// Complete durable injection receipt row carried inside a [`SessionMoveBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMoveReceiptRecord {
    pub branch_id: BranchId,
    pub receipt: InjectionReceipt,
    pub erased: bool,
    pub erased_at_unix_ms: Option<u64>,
    /// Provider call that the receipt belongs to. Bundles from older builds do not have it.
    #[serde(default)]
    pub provider_effect_id: Option<EffectId>,
}

/// Complete, deterministically serializable & SHA-256 hashed authoritative session snapshot
/// exported by [`prepare_source_move_out`] and verified by [`prepare_dest_move_in`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionMoveBundle {
    pub tx_id: u64,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub source_pre_prepare_epoch: u64,
    pub header: SessionHeader,
    pub title: Option<String>,
    pub transcript_arena: Vec<TranscriptArenaRow>,
    pub execution_journal: Vec<JournalEntry>,
    pub injection_receipts: Vec<SessionMoveReceiptRecord>,
    pub retention_outbox: Vec<RetentionRecord>,
    pub blobs: Vec<SessionMoveBlob>,
    pub snapshot_digest_bytes: [u8; 32],
    pub snapshot_digest_hex: String,
}

impl SessionMoveBundle {
    /// Return the 256-bit Verus kernel [`PayloadDigest256`] recorded when the source snapshot froze.
    pub const fn snapshot_digest(&self) -> PayloadDigest256 {
        PayloadDigest256::new(self.snapshot_digest_bytes)
    }

    /// Deterministically recompute the canonical 256-bit SHA-256 digest over this bundle's
    /// complete logical state (`header`, `title`, `transcript_arena`, `execution_journal`,
    /// `injection_receipts`, `retention_outbox`, and `blobs`).
    pub fn compute_canonical_digest(&self) -> Result<PayloadDigest256, SessionMoveError> {
        self.compute_digest(SnapshotVersion::V2)
    }

    fn compute_digest(
        &self,
        version: SnapshotVersion,
    ) -> Result<PayloadDigest256, SessionMoveError> {
        compute_canonical_snapshot_digest(
            version,
            &self.header,
            self.title.as_deref(),
            &self.transcript_arena,
            &self.execution_journal,
            &self.injection_receipts,
            &self.retention_outbox,
            &self.blobs,
        )
    }
}

/// Output of Phase 1a ([`prepare_source_move_out`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreparedSourceMove {
    pub tx_id: u64,
    pub session_id: SessionId,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub frozen_revision: u64,
    pub source_lease_epoch: LeaseEpoch,
    pub snapshot_digest_bytes: [u8; 32],
    pub snapshot_digest_hex: String,
    pub bundle: SessionMoveBundle,
}

impl PreparedSourceMove {
    pub const fn snapshot_digest(&self) -> PayloadDigest256 {
        PayloadDigest256::new(self.snapshot_digest_bytes)
    }
}

/// Output of Phase 1b ([`prepare_dest_move_in`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedDestMove {
    pub tx_id: u64,
    pub session_id: SessionId,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub staged_revision: u64,
    pub dest_lease_epoch: LeaseEpoch,
    pub snapshot_digest_bytes: [u8; 32],
    pub snapshot_digest_hex: String,
}

impl PreparedDestMove {
    pub const fn snapshot_digest(&self) -> PayloadDigest256 {
        PayloadDigest256::new(self.snapshot_digest_bytes)
    }
}

/// Durable coordinator transaction record stored in `move_2pc_transactions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorTxRecord {
    pub tx_id: u64,
    pub session_id: SessionId,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub expected_revision: u64,
    pub snapshot_digest: PayloadDigest256,
    pub snapshot_digest_hex: String,
    pub decision: CoordinatorDecision,
    pub new_dest_writer: Option<EngineId>,
    pub restored_writer: Option<EngineId>,
    pub source_lease_epoch: u64,
    pub dest_lease_epoch: u64,
}

/// Summary report returned upon successful completion of a distributed 2PC session move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedSessionMoveReport {
    pub tx_id: u64,
    pub session_id: SessionId,
    pub source_node_id: u64,
    pub dest_node_id: u64,
    pub committed_revision: u64,
    pub snapshot_digest: PayloadDigest256,
    pub snapshot_digest_hex: String,
    pub source_final_epoch: LeaseEpoch,
    pub staged_dest_prepare_epoch: LeaseEpoch,
    pub dest_active_epoch: LeaseEpoch,
    pub dest_lease_holder: EngineId,
    pub dest_header: SessionHeader,
    pub coordinator_decision: CoordinatorDecision,
}

/// Crash-recovery outcome returned by [`recover_two_phase_session_move`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveRecoveryOutcome {
    /// Coordinator had durably decided `Commit`; recovery idempotently rolled forward
    /// `dest -> Active` and `source -> MovedOut` with zero duplicate rows.
    RolledForwardCommit(CompletedSessionMoveReport),
    /// Coordinator had NOT decided `Commit` (`Pending` or `Abort`); recovery conservatively
    /// aborted inbound staging on `dest` (`AbortedInbound` / `lease_valid = 0`) and restored
    /// `source -> Active` with a monotonically bumped `lease_epoch`.
    AbortedBackToSource {
        tx_id: u64,
        session_id: SessionId,
        restored_source_header: SessionHeader,
        dest_move_state: Option<MoveState>,
    },
}

/// Durable SQLite WAL 2PC Move Coordinator persisting `move_2pc_transactions` across crashes.
#[derive(Clone)]
pub struct TwoPhaseMoveCoordinator {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for TwoPhaseMoveCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoPhaseMoveCoordinator")
            .finish_non_exhaustive()
    }
}

fn ensure_machine_inv(machine: &Move2pcMachine) -> Result<(), SessionMoveError> {
    if !machine.check_inv() {
        return Err(SessionMoveError::InvalidBundle(
            "2PC kernel invariant violated on persisted state".to_owned(),
        ));
    }
    Ok(())
}

impl TwoPhaseMoveCoordinator {
    /// Open (or create) a file-backed SQLite WAL 2PC coordinator log (`PRAGMA synchronous = FULL`),
    /// enforcing `0o700` on private parent directories and `0o600` on the database file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SessionMoveError> {
        let path = path.as_ref();
        prepare_private_sqlite_path(path)?;

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_err)?;

        configure_pragmas(&conn, true)?;
        initialize_coordinator_schema(&conn)?;
        harden_sqlite_db_files(path)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an isolated in-memory SQLite 2PC coordinator log for unit/integration tests.
    pub fn open_in_memory() -> Result<Self, SessionMoveError> {
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        configure_pragmas(&conn, false)?;
        initialize_coordinator_schema(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, SessionMoveError> {
        self.conn.lock().map_err(|_| {
            SessionMoveError::Storage(SdkError::Internal(
                "coordinator sqlite connection mutex poisoned".to_owned(),
            ))
        })
    }

    /// Atomically allocate `MAX(tx_id) + 1` and persist a `Reserved` coordinator transaction row
    /// inside a single `BEGIN IMMEDIATE` transaction BEFORE participant preparation (Astra `H16`).
    ///
    /// Eliminates race conditions between concurrent move callers probing for free transaction IDs.
    /// Crashes after reservation and before participant preparation are cleanly abortable via
    /// [`recover_two_phase_session_move`] or [`abort_two_phase_move`].
    pub fn reserve_next_move_tx(
        &self,
        session_id: SessionId,
        source_node_id: NodeId,
        dest_node_id: NodeId,
    ) -> Result<MoveTxId, SdkError> {
        if session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "session_id",
            )));
        }
        if source_node_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "source_node_id",
            )));
        }
        if dest_node_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "dest_node_id",
            )));
        }
        if source_node_id == dest_node_id {
            return Err(SdkError::InvalidArgument(
                "source_node_id and dest_node_id must be distinct".to_owned(),
            ));
        }

        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let src_node_i64 = u64_to_i64(source_node_id.as_u64(), "source_node_id")?;
        let dst_node_i64 = u64_to_i64(dest_node_id.as_u64(), "dest_node_id")?;
        let now_i64 = u64_to_i64(now_unix_ms(), "created_at")?;
        let zero_digest_hex = "0".repeat(64);

        let mut conn = self.conn.lock().map_err(|_| {
            SdkError::Internal("coordinator sqlite connection mutex poisoned".to_owned())
        })?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let max_tx_i64: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(tx_id), 0) FROM move_2pc_transactions",
                [],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        let allocated_tx_id = i64_to_u64(max_tx_i64, "tx_id")?
            .checked_add(1)
            .ok_or(SdkError::Contract(ContractError::IdOverflow("tx_id")))?;
        let next_tx_i64 = u64_to_i64(allocated_tx_id, "tx_id")?;

        tx.execute(
            "INSERT INTO move_2pc_transactions (
                tx_id, session_id, source_node_id, dest_node_id, expected_revision,
                snapshot_digest_hex, decision, new_dest_writer, restored_writer,
                source_lease_epoch, dest_lease_epoch, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 0, ?5, 'Reserved', NULL, NULL, 1, 0, ?6, ?6)",
            params![
                next_tx_i64,
                session_id_i64,
                src_node_i64,
                dst_node_i64,
                zero_digest_hex,
                now_i64
            ],
        )
        .map_err(sqlite_err)?;

        tx.commit().map_err(sqlite_err)?;
        Ok(MoveTxId::new(allocated_tx_id))
    }

    /// Return `true` iff `tx_id` exists in the coordinator log and is still in the pre-prepare
    /// `Reserved` state.
    pub fn is_reserved(&self, tx_id: MoveTxId) -> Result<bool, SessionMoveError> {
        if tx_id.as_u64() == 0 {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        let conn = self.lock_conn()?;
        Ok(
            load_coordinator_tx_with_reserved_conn(&conn, tx_id.as_u64())?
                .is_some_and(|(_, reserved)| reserved),
        )
    }

    /// Load the durable coordinator transaction record for `tx_id`, if registered.
    pub fn load_transaction(
        &self,
        tx_id: MoveTxId,
    ) -> Result<Option<CoordinatorTxRecord>, SessionMoveError> {
        if tx_id.as_u64() == 0 {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        let conn = self.lock_conn()?;
        load_coordinator_tx_conn(&conn, tx_id.as_u64())
    }

    /// Idempotently register a `Pending` 2PC move transaction in the coordinator WAL after
    /// `prepare_source_move_out`.
    pub fn register_pending_move(
        &self,
        prepared_source: &PreparedSourceMove,
    ) -> Result<CoordinatorTxRecord, SessionMoveError> {
        if prepared_source.tx_id == 0 {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        if prepared_source.source_node_id == prepared_source.dest_node_id {
            return Err(SessionMoveError::Kernel(
                MoveKernelError::DistinctNodesRequired,
            ));
        }

        let tx_id_i64 = u64_to_i64(prepared_source.tx_id, "tx_id")?;
        let session_id_i64 = u64_to_i64(prepared_source.session_id.as_u64(), "session_id")?;
        let src_node_i64 = u64_to_i64(prepared_source.source_node_id, "source_node_id")?;
        let dst_node_i64 = u64_to_i64(prepared_source.dest_node_id, "dest_node_id")?;
        let rev_i64 = u64_to_i64(prepared_source.frozen_revision, "expected_revision")?;
        let src_ep_i64 = u64_to_i64(
            prepared_source.source_lease_epoch.as_u64(),
            "source_lease_epoch",
        )?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        if let Some((existing, is_reserved)) =
            load_coordinator_tx_with_reserved_conn(&tx, prepared_source.tx_id)?
        {
            if is_reserved {
                if existing.session_id != prepared_source.session_id
                    || existing.source_node_id != prepared_source.source_node_id
                    || existing.dest_node_id != prepared_source.dest_node_id
                {
                    return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
                }
                let now_i64 = u64_to_i64(now_unix_ms(), "updated_at")?;
                tx.execute(
                    "UPDATE move_2pc_transactions
                     SET expected_revision = ?1,
                         snapshot_digest_hex = ?2,
                         decision = 'Pending',
                         source_lease_epoch = ?3,
                         updated_at = ?4
                     WHERE tx_id = ?5 AND decision = 'Reserved'",
                    params![
                        rev_i64,
                        prepared_source.snapshot_digest_hex,
                        src_ep_i64,
                        now_i64,
                        tx_id_i64
                    ],
                )
                .map_err(sqlite_err)?;
                let rec =
                    load_coordinator_tx_conn(&tx, prepared_source.tx_id)?.ok_or_else(|| {
                        SdkError::Internal("updated coordinator tx missing".to_owned())
                    })?;
                tx.commit().map_err(sqlite_err)?;
                return Ok(rec);
            }

            if existing.session_id != prepared_source.session_id
                || existing.source_node_id != prepared_source.source_node_id
                || existing.dest_node_id != prepared_source.dest_node_id
                || existing.expected_revision != prepared_source.frozen_revision
                || existing.snapshot_digest_hex != prepared_source.snapshot_digest_hex
            {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            tx.commit().map_err(sqlite_err)?;
            return Ok(existing);
        }

        let now_i64 = u64_to_i64(now_unix_ms(), "created_at")?;
        tx.execute(
            "INSERT INTO move_2pc_transactions (
                tx_id, session_id, source_node_id, dest_node_id, expected_revision,
                snapshot_digest_hex, decision, new_dest_writer, restored_writer,
                source_lease_epoch, dest_lease_epoch, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'Pending', NULL, NULL, ?7, 0, ?8, ?8)",
            params![
                tx_id_i64,
                session_id_i64,
                src_node_i64,
                dst_node_i64,
                rev_i64,
                prepared_source.snapshot_digest_hex,
                src_ep_i64,
                now_i64
            ],
        )
        .map_err(sqlite_err)?;

        let rec = load_coordinator_tx_conn(&tx, prepared_source.tx_id)?
            .ok_or_else(|| SdkError::Internal("inserted coordinator tx missing".to_owned()))?;
        tx.commit().map_err(sqlite_err)?;
        Ok(rec)
    }

    /// Phase 2a (`Coordinator Decide Commit`): verify both `source` (`PreparingMove`) and `dest`
    /// (`PreparedInbound`), drive [`Move2pcMachine::decide_commit`], assert `check_inv()`, and
    /// durably commit `decision = 'Commit'` to the coordinator SQLite WAL.
    ///
    /// Idempotent if `Commit` was already recorded for `(tx_id, session_id, new_dest_writer)`.
    pub fn record_commit_decision(
        &self,
        source: &SqliteSessionStore,
        dest: &SqliteSessionStore,
        tx_id: MoveTxId,
        session_id: SessionId,
        new_dest_writer: EngineId,
    ) -> Result<CoordinatorTxRecord, SessionMoveError> {
        if tx_id.as_u64() == 0 {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        if new_dest_writer.as_u64() == 0 {
            return Err(SessionMoveError::Storage(SdkError::Contract(
                ContractError::ZeroIdentifier("new_dest_writer"),
            )));
        }

        let src_obs = inspect_node_session_state(source, session_id, true)?;
        let dst_obs = inspect_node_session_state(dest, session_id, true)?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        if let Some(existing) = load_coordinator_tx_conn(&tx, tx_id.as_u64())? {
            if existing.session_id != session_id {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            match existing.decision {
                CoordinatorDecision::Abort => {
                    return Err(SessionMoveError::AbortAlreadyDecided {
                        tx_id: tx_id.as_u64(),
                    });
                }
                CoordinatorDecision::Commit => {
                    if existing.new_dest_writer != Some(new_dest_writer) {
                        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
                    }
                    let mut machine = build_committed_machine_view(
                        &existing,
                        src_obs.as_ref(),
                        dst_obs.as_ref(),
                        new_dest_writer,
                    );
                    ensure_machine_inv(&machine)?;
                    machine
                        .decide_commit(WriterId::new(new_dest_writer.as_u64()))
                        .map_err(|error| {
                            SessionMoveError::from_kernel_err(
                                error,
                                Some(tx_id.as_u64()),
                                Some(session_id),
                                None,
                            )
                        })?;
                    ensure_machine_inv(&machine)?;
                    tx.commit().map_err(sqlite_err)?;
                    return Ok(existing);
                }
                CoordinatorDecision::Pending => {}
            }
        }

        let src = src_obs.ok_or(SessionMoveError::SessionNotFound(session_id))?;
        if src.move_state != MoveState::PreparingMove {
            return Err(SessionMoveError::Kernel(
                MoveKernelError::InvalidPhaseTransition,
            ));
        }
        let src_meta = src.move_meta.ok_or(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ))?;
        if src_meta.role != NodeRole::Source || src_meta.active_tx_id != Some(tx_id.as_u64()) {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        let source_node_id = NodeId::new(src_meta.local_node_id);
        let dest_node_id = NodeId::new(
            src_meta
                .peer_node_id
                .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?,
        );

        let Some(inbound) = dst_obs else {
            // Destination is still Unallocated (`p1` in Move2pcMachine::inv); drive kernel for
            // exact verified rejection (`InvalidPhaseTransition`).
            let mut machine = build_pending_p1_machine(
                tx_id,
                source_node_id,
                dest_node_id,
                src.revision,
                src_meta.snapshot_digest,
                src.lease_holder,
                src.lease_epoch,
                0,
            )?;
            ensure_machine_inv(&machine)?;
            let Err(err) = machine.decide_commit(WriterId::new(new_dest_writer.as_u64())) else {
                return Err(SessionMoveError::Storage(SdkError::Internal(
                    "decide_commit with unallocated dest must fail".to_owned(),
                )));
            };
            return Err(SessionMoveError::from_kernel_err(
                err,
                Some(tx_id.as_u64()),
                Some(session_id),
                Some(src.move_state),
            ));
        };

        if inbound.move_state != MoveState::PreparedInbound {
            return Err(SessionMoveError::Kernel(
                MoveKernelError::InvalidPhaseTransition,
            ));
        }
        let dst_meta = inbound.move_meta.ok_or(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ))?;
        if dst_meta.role != NodeRole::Destination
            || dst_meta.local_node_id != dest_node_id.as_u64()
            || dst_meta.active_tx_id != Some(tx_id.as_u64())
            || dst_meta.peer_node_id != Some(source_node_id.as_u64())
        {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }

        let live_src_digest = src.live_digest.unwrap_or(src_meta.snapshot_digest);
        let live_dst_digest = inbound.live_digest.unwrap_or(dst_meta.snapshot_digest);

        if inbound.revision != src.revision {
            return Err(SessionMoveError::RevisionMismatch {
                session_id,
                expected: src.revision,
                observed: inbound.revision,
            });
        }
        if live_src_digest != src_meta.snapshot_digest {
            let src_conn = source.lock_conn()?;
            let (_, v1_digest) =
                compute_session_snapshot_from_conn(&src_conn, session_id, SnapshotVersion::V1)?;
            if v1_digest == src_meta.snapshot_digest {
                return Err(SessionMoveError::OutdatedSnapshot(session_id));
            }
            return Err(SessionMoveError::DigestMismatch {
                context: format!("frozen source check for session {session_id}"),
                expected: src_meta.snapshot_digest_hex,
                actual: hex::encode(live_src_digest.as_bytes()),
            });
        }
        if live_dst_digest != live_src_digest
            || dst_meta.snapshot_digest != src_meta.snapshot_digest
        {
            return Err(SessionMoveError::DigestMismatch {
                context: format!("coordinator commit check for session {session_id}"),
                expected: hex::encode(live_src_digest.as_bytes()),
                actual: hex::encode(live_dst_digest.as_bytes()),
            });
        }

        // Drive Move2pcMachine through `p2 -> decide_commit` and assert `check_inv()` before & after!
        let mut machine = Move2pcMachine {
            tx_id,
            expected_rev: SessionRev::new(src.revision),
            expected_digest: live_src_digest,
            decision: CoordinatorDecision::Pending,
            source: SourceNodeState {
                node_id: source_node_id,
                mode: NodeMoveMode::PreparingMove,
                rev: SessionRev::new(src.revision),
                snapshot_digest: live_src_digest,
                lease_holder: WriterId::new(src.lease_holder),
                lease_epoch: KernelLeaseEpoch::new(src.lease_epoch),
                lease_valid: false,
                active_tx: Some(tx_id),
                target_dest: Some(dest_node_id),
            },
            dest: DestNodeState {
                node_id: dest_node_id,
                mode: NodeMoveMode::PreparedInbound,
                rev: SessionRev::new(inbound.revision),
                snapshot_digest: live_dst_digest,
                lease_holder: WriterId::new(inbound.lease_holder),
                lease_epoch: KernelLeaseEpoch::new(inbound.lease_epoch),
                lease_valid: false,
                active_tx: Some(tx_id),
                source_node: Some(source_node_id),
            },
        };
        ensure_machine_inv(&machine)?;
        machine
            .decide_commit(WriterId::new(new_dest_writer.as_u64()))
            .map_err(|error| {
                SessionMoveError::from_kernel_err(
                    error,
                    Some(tx_id.as_u64()),
                    Some(session_id),
                    Some(src.move_state),
                )
            })?;
        ensure_machine_inv(&machine)?;

        let tx_id_i64 = u64_to_i64(tx_id.as_u64(), "tx_id")?;
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let src_node_i64 = u64_to_i64(source_node_id.as_u64(), "source_node_id")?;
        let dst_node_i64 = u64_to_i64(dest_node_id.as_u64(), "dest_node_id")?;
        let rev_i64 = u64_to_i64(src.revision, "expected_revision")?;
        let digest_hex = hex::encode(live_src_digest.as_bytes());
        let writer_i64 = u64_to_i64(new_dest_writer.as_u64(), "new_dest_writer")?;
        let src_ep_i64 = u64_to_i64(src.lease_epoch, "source_lease_epoch")?;
        let dst_ep_i64 = u64_to_i64(inbound.lease_epoch, "dest_lease_epoch")?;
        let now_i64 = u64_to_i64(now_unix_ms(), "updated_at")?;

        tx.execute(
            "INSERT INTO move_2pc_transactions (
                tx_id, session_id, source_node_id, dest_node_id, expected_revision,
                snapshot_digest_hex, decision, new_dest_writer, restored_writer,
                source_lease_epoch, dest_lease_epoch, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'Commit', ?7, NULL, ?8, ?9, ?10, ?10)
             ON CONFLICT(tx_id) DO UPDATE SET
                expected_revision = excluded.expected_revision,
                snapshot_digest_hex = excluded.snapshot_digest_hex,
                decision = 'Commit',
                new_dest_writer = excluded.new_dest_writer,
                source_lease_epoch = excluded.source_lease_epoch,
                dest_lease_epoch = excluded.dest_lease_epoch,
                updated_at = excluded.updated_at",
            params![
                tx_id_i64,
                session_id_i64,
                src_node_i64,
                dst_node_i64,
                rev_i64,
                digest_hex,
                writer_i64,
                src_ep_i64,
                dst_ep_i64,
                now_i64
            ],
        )
        .map_err(sqlite_err)?;

        let rec = load_coordinator_tx_conn(&tx, tx_id.as_u64())?
            .ok_or_else(|| SdkError::Internal("committed coordinator tx missing".to_owned()))?;
        tx.commit().map_err(sqlite_err)?;
        Ok(rec)
    }

    fn update_dest_epoch_best_effort(
        &self,
        tx_id: u64,
        dest_epoch: u64,
    ) -> Result<(), SessionMoveError> {
        let tx_id_i64 = u64_to_i64(tx_id, "tx_id")?;
        let dst_ep_i64 = u64_to_i64(dest_epoch, "dest_lease_epoch")?;
        let now_i64 = u64_to_i64(now_unix_ms(), "updated_at")?;
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE move_2pc_transactions
             SET dest_lease_epoch = ?1, updated_at = ?2
             WHERE tx_id = ?3 AND dest_lease_epoch < ?1",
            params![dst_ep_i64, now_i64, tx_id_i64],
        )
        .map_err(sqlite_err)?;
        Ok(())
    }
}

// ============================================================================
// Convenience Methods on `SqliteSessionStore`
// ============================================================================

impl SqliteSessionStore {
    /// Validate a fenced mutation attempt against this node's live `(move_state, revision,
    /// lease_holder, lease_epoch, lease_valid)` using the Verus-verified
    /// [`oms_move_kernel::validate_fenced_write_on_node`] predicate.
    pub fn validate_fenced_mutation(&self, fence: &StorageFence) -> Result<u64, SessionMoveError> {
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<(i64, i64, i64, i64, String)> = conn
            .query_row(
                "SELECT revision, lease_holder, lease_epoch, lease_valid, move_state
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite_err)?;

        let Some((rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str)) = row else {
            return Err(SessionMoveError::SessionNotFound(fence.session_id));
        };

        let observed_rev = i64_to_u64(rev_i64, "revision")?;
        let observed_holder = i64_to_u64(holder_i64, "lease_holder")?;
        let observed_epoch = i64_to_u64(epoch_i64, "lease_epoch")?;
        let move_state = MoveState::from_db_str(&move_state_str)?;

        match oms_move_kernel::validate_fenced_write_on_node(
            move_state.to_kernel_node_mode(),
            SessionRev::new(observed_rev),
            WriterId::new(observed_holder),
            KernelLeaseEpoch::new(observed_epoch),
            lease_valid == 1,
            SessionRev::new(fence.expected_rev),
            WriterId::new(fence.writer_id.as_u64()),
            KernelLeaseEpoch::new(fence.expected_lease_epoch.as_u64()),
        ) {
            Ok(next_rev) => Ok(next_rev.as_u64()),
            Err(MoveKernelError::SplitBrainBlocked) => {
                Err(SessionMoveError::SessionMoveBlocksMutation {
                    session_id: fence.session_id,
                    move_state,
                })
            }
            Err(MoveKernelError::StaleSourceFence | MoveKernelError::StaleDestFence) => {
                let reason = if lease_valid != 1 {
                    "lease is invalidated".to_owned()
                } else if observed_epoch != fence.expected_lease_epoch.as_u64() {
                    format!(
                        "stale lease_epoch (expected {}, active {})",
                        fence.expected_lease_epoch.as_u64(),
                        observed_epoch
                    )
                } else {
                    format!(
                        "lease_holder mismatch (writer {}, active holder {})",
                        fence.writer_id.as_u64(),
                        observed_holder
                    )
                };
                Err(SessionMoveError::StaleLeaseFence {
                    session_id: fence.session_id,
                    reason,
                })
            }
            Err(MoveKernelError::RevisionMismatch) => Err(SessionMoveError::RevisionMismatch {
                session_id: fence.session_id,
                expected: fence.expected_rev,
                observed: observed_rev,
            }),
            Err(other) => Err(SessionMoveError::Kernel(other)),
        }
    }

    /// Delegate to [`prepare_source_move_out`] on `self`.
    pub fn prepare_source_move_out(
        &self,
        tx_id: MoveTxId,
        session_id: SessionId,
        source_node_id: NodeId,
        dest_node_id: NodeId,
    ) -> Result<PreparedSourceMove, SessionMoveError> {
        prepare_source_move_out(self, tx_id, session_id, source_node_id, dest_node_id)
    }

    /// Delegate to [`prepare_dest_move_in`] on `self`.
    pub fn prepare_dest_move_in(
        &self,
        tx_id: MoveTxId,
        bundle: &SessionMoveBundle,
    ) -> Result<PreparedDestMove, SessionMoveError> {
        prepare_dest_move_in(self, tx_id, bundle)
    }
}

// ============================================================================
// Phase 1a: `prepare_source_move_out`
// ============================================================================

/// Phase 1a (`Prepare Source`): inside `BEGIN IMMEDIATE` on `source`, drive
/// [`Move2pcMachine::init_move`] + [`Move2pcMachine::prepare_source`], transition
/// `sessions.move_state = 'PreparingMove'`, invalidate `lease_valid = 0`, monotonically bump
/// `lease_epoch`, and export a frozen [`SessionMoveBundle`] + [`PayloadDigest256`].
///
/// Idempotent on retry when `source` is already `PreparingMove` for `(tx_id, source_node_id, dest_node_id)`.
pub fn prepare_source_move_out(
    source: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
) -> Result<PreparedSourceMove, SessionMoveError> {
    if source_node_id.as_u64() == 0 || dest_node_id.as_u64() == 0 {
        return Err(SessionMoveError::InvalidBundle(
            "source_node_id and dest_node_id must be >= 1".to_owned(),
        ));
    }

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut conn = source.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row: Option<SourceSessionRow> = tx
        .query_row(
            "SELECT header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state, move_tx_id
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((
        header_json,
        _title,
        rev_i64,
        holder_i64,
        epoch_i64,
        lease_valid,
        move_state_str,
        move_tx_id_opt,
    )) = row
    else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };

    let observed_rev = i64_to_u64(rev_i64, "revision")?;
    let observed_holder = i64_to_u64(holder_i64, "lease_holder")?;
    let observed_epoch = i64_to_u64(epoch_i64, "lease_epoch")?;
    let move_state = MoveState::from_db_str(&move_state_str)?;
    let obs_move_tx_id = match move_tx_id_opt {
        Some(stored_tx_id) => Some(i64_to_u64(stored_tx_id, "move_tx_id")?),
        None => None,
    };
    let existing_meta = load_node_move_meta_conn(&tx, session_id_i64)?;

    // Idempotent retry branch: already `PreparingMove` on `source` for the exact same `tx_id`.
    if move_state == MoveState::PreparingMove {
        let meta = existing_meta.ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
        if meta.role != NodeRole::Source
            || meta.local_node_id != source_node_id.as_u64()
            || meta.active_tx_id != Some(tx_id.as_u64())
            || meta.peer_node_id != Some(dest_node_id.as_u64())
            || (obs_move_tx_id.is_some() && obs_move_tx_id != Some(tx_id.as_u64()))
        {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }

        let mut machine = build_pending_p1_machine(
            tx_id,
            source_node_id,
            dest_node_id,
            observed_rev,
            meta.snapshot_digest,
            observed_holder,
            observed_epoch,
            0,
        )?;
        ensure_machine_inv(&machine)?;
        let idemp_epoch = machine.prepare_source().map_err(|error| {
            SessionMoveError::from_kernel_err(
                error,
                Some(tx_id.as_u64()),
                Some(session_id),
                Some(move_state),
            )
        })?;
        ensure_machine_inv(&machine)?;
        assert_eq!(idemp_epoch.as_u64(), observed_epoch);

        let pre_prepare_epoch = observed_epoch.saturating_sub(1).max(1);
        let bundle = export_session_move_bundle_conn(
            &tx,
            session_id,
            tx_id.as_u64(),
            source_node_id.as_u64(),
            dest_node_id.as_u64(),
            pre_prepare_epoch,
        )?;
        if bundle.snapshot_digest() != meta.snapshot_digest {
            if bundle.compute_digest(SnapshotVersion::V1)? == meta.snapshot_digest {
                return Err(SessionMoveError::OutdatedSnapshot(session_id));
            }
            return Err(SessionMoveError::DigestMismatch {
                context: format!("frozen source re-export for session {session_id}"),
                expected: meta.snapshot_digest_hex,
                actual: bundle.snapshot_digest_hex,
            });
        }

        tx.commit().map_err(sqlite_err)?;
        return Ok(PreparedSourceMove {
            tx_id: tx_id.as_u64(),
            session_id,
            source_node_id: source_node_id.as_u64(),
            dest_node_id: dest_node_id.as_u64(),
            frozen_revision: observed_rev,
            source_lease_epoch: LeaseEpoch::new(idemp_epoch.as_u64()),
            snapshot_digest_bytes: bundle.snapshot_digest_bytes,
            snapshot_digest_hex: bundle.snapshot_digest_hex.clone(),
            bundle,
        });
    }

    if move_state == MoveState::MovedOut {
        if let Some(meta) = &existing_meta {
            if meta.active_tx_id == Some(tx_id.as_u64()) {
                return Err(SessionMoveError::CommitAlreadyDecided {
                    tx_id: tx_id.as_u64(),
                });
            }
        }
    }

    // If this replica was previously an inbound destination that committed `Active`, verify
    // `DestNodeState::into_active_source()` promotion cleanly via the Verus kernel!
    if move_state == MoveState::Active {
        if let Some(meta) = &existing_meta {
            if meta.local_node_id != source_node_id.as_u64() {
                return Err(SessionMoveError::InvalidBundle(format!(
                    "source node_id mismatch for session {session_id}: recorded {}, requested {}",
                    meta.local_node_id,
                    source_node_id.as_u64()
                )));
            }
            if meta.role == NodeRole::Destination && lease_valid == 1 {
                let committed_dst = DestNodeState {
                    node_id: source_node_id,
                    mode: NodeMoveMode::Active,
                    rev: SessionRev::new(observed_rev),
                    snapshot_digest: meta.snapshot_digest,
                    lease_holder: WriterId::new(observed_holder),
                    lease_epoch: KernelLeaseEpoch::new(observed_epoch),
                    lease_valid: true,
                    active_tx: meta.active_tx_id.map(MoveTxId::new),
                    source_node: meta.peer_node_id.map(NodeId::new),
                };
                let promoted = committed_dst.into_active_source().map_err(|error| {
                    SessionMoveError::from_kernel_err(
                        error,
                        Some(tx_id.as_u64()),
                        Some(session_id),
                        Some(move_state),
                    )
                })?;
                assert_eq!(promoted.mode, NodeMoveMode::Active);
            }
        }
    }

    let mut bundle = export_session_move_bundle_conn(
        &tx,
        session_id,
        tx_id.as_u64(),
        source_node_id.as_u64(),
        dest_node_id.as_u64(),
        observed_epoch,
    )?;
    let snapshot_digest = bundle.snapshot_digest();

    let existing_active_tx = match &existing_meta {
        Some(meta) if meta.role == NodeRole::Source => meta.active_tx_id.map(MoveTxId::new),
        _ => None,
    };

    let src_state = SourceNodeState {
        node_id: source_node_id,
        mode: move_state.to_kernel_node_mode(),
        rev: SessionRev::new(observed_rev),
        snapshot_digest,
        lease_holder: WriterId::new(observed_holder),
        lease_epoch: KernelLeaseEpoch::new(observed_epoch),
        lease_valid: move_state.permits_mutation() && lease_valid == 1,
        active_tx: existing_active_tx,
        target_dest: None,
    };

    let mut machine =
        Move2pcMachine::init_move(tx_id, src_state, dest_node_id, KernelLeaseEpoch::new(0))
            .map_err(|error| {
                SessionMoveError::from_kernel_err(
                    error,
                    Some(tx_id.as_u64()),
                    Some(session_id),
                    Some(move_state),
                )
            })?;
    ensure_machine_inv(&machine)?;

    let bumped_epoch = machine.prepare_source().map_err(|error| {
        SessionMoveError::from_kernel_err(
            error,
            Some(tx_id.as_u64()),
            Some(session_id),
            Some(move_state),
        )
    })?;
    ensure_machine_inv(&machine)?;

    let mut updated_header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    updated_header.revision = observed_rev;
    updated_header.lease_epoch = LeaseEpoch::new(bumped_epoch.as_u64());
    let updated_header_json = serde_json::to_string(&updated_header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;
    bundle.header = updated_header;
    let bumped_epoch_i64 = u64_to_i64(bumped_epoch.as_u64(), "lease_epoch")?;
    let tx_id_i64 = u64_to_i64(tx_id.as_u64(), "move_tx_id")?;

    let changed = tx
        .execute(
            "UPDATE sessions
             SET header_json = ?1,
                 lease_epoch = ?2,
                 lease_valid = 0,
                 move_state = 'PreparingMove',
                 move_tx_id = ?3
             WHERE session_id = ?4 AND move_state = 'Active'",
            params![
                updated_header_json,
                bumped_epoch_i64,
                tx_id_i64,
                session_id_i64
            ],
        )
        .map_err(sqlite_err)?;
    if changed != 1 {
        return Err(SessionMoveError::Kernel(MoveKernelError::SourceNotActive));
    }

    upsert_node_move_meta_tx(
        &tx,
        session_id_i64,
        source_node_id.as_u64(),
        NodeRole::Source,
        Some(tx_id.as_u64()),
        Some(dest_node_id.as_u64()),
        observed_rev,
        &bundle.snapshot_digest_hex,
    )?;

    tx.commit().map_err(sqlite_err)?;

    Ok(PreparedSourceMove {
        tx_id: tx_id.as_u64(),
        session_id,
        source_node_id: source_node_id.as_u64(),
        dest_node_id: dest_node_id.as_u64(),
        frozen_revision: observed_rev,
        source_lease_epoch: LeaseEpoch::new(bumped_epoch.as_u64()),
        snapshot_digest_bytes: bundle.snapshot_digest_bytes,
        snapshot_digest_hex: bundle.snapshot_digest_hex.clone(),
        bundle,
    })
}

// ============================================================================
// Phase 1b: `prepare_dest_move_in`
// ============================================================================

/// Phase 1b (`Prepare Destination`): inside `BEGIN IMMEDIATE` on `dest`, verify & persist every
/// referenced blob's SHA-256 first (RFC-0001 §4.4 Slot 4), stage all session tables under
/// `sessions.move_state = 'PreparedInbound'` and `lease_valid = 0` (mutations strictly blocked),
/// recompute `staged_digest` directly from the staged SQLite rows, verify
/// `staged_digest == bundle.snapshot_digest`, and drive [`Move2pcMachine::prepare_dest`].
///
/// Idempotent on retry with identical `(tx_id, bundle)`.
pub fn prepare_dest_move_in(
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    bundle: &SessionMoveBundle,
) -> Result<PreparedDestMove, SessionMoveError> {
    if tx_id.as_u64() == 0 || bundle.tx_id != tx_id.as_u64() {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    if bundle.source_node_id == 0 || bundle.dest_node_id == 0 {
        return Err(SessionMoveError::InvalidBundle(
            "source_node_id and dest_node_id must be >= 1".to_owned(),
        ));
    }
    let source_node_id = NodeId::new(bundle.source_node_id);
    let dest_node_id = NodeId::new(bundle.dest_node_id);
    if source_node_id == dest_node_id {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::DistinctNodesRequired,
        ));
    }

    let expected_digest = parse_and_verify_declared_bundle_digest(bundle)?;
    let session_id = bundle.header.session_id;
    if session_id.as_u64() == 0 || bundle.header.active_branch_id.as_u64() == 0 {
        return Err(SessionMoveError::InvalidBundle(
            "session_id and active_branch_id must be >= 1".to_owned(),
        ));
    }

    let sess_scope = session_blob_scope(session_id);
    let ctx_scope = context_blob_scope(&bundle.header.context_scope);

    // Pre-verify every blob's SHA-256 and scope authorization before touching SQLite rows!
    for blob in &bundle.blobs {
        verify_bundle_blob_integrity(blob, &sess_scope, &ctx_scope)?;
    }

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut conn = dest.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let existing_session: Option<(i64, i64, i64, String)> = tx
        .query_row(
            "SELECT revision, lease_holder, lease_epoch, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let existing_meta = load_node_move_meta_conn(&tx, session_id_i64)?;

    let mut initial_dest_epoch: u64 = 0;

    if let Some((obs_rev_i64, obs_holder_i64, obs_epoch_i64, obs_move_state_str)) = existing_session
    {
        let obs_rev = i64_to_u64(obs_rev_i64, "revision")?;
        let obs_holder = i64_to_u64(obs_holder_i64, "lease_holder")?;
        let obs_epoch = i64_to_u64(obs_epoch_i64, "lease_epoch")?;
        let obs_move_state = MoveState::from_db_str(&obs_move_state_str)?;

        match obs_move_state {
            MoveState::PreparedInbound => {
                let meta =
                    existing_meta.ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
                if meta.role != NodeRole::Destination
                    || meta.local_node_id != dest_node_id.as_u64()
                    || meta.active_tx_id != Some(tx_id.as_u64())
                    || meta.peer_node_id != Some(source_node_id.as_u64())
                {
                    return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
                }

                // Recompute both currently staged SQLite digest AND incoming retry bundle digest!
                let (staged_rev, staged_digest) =
                    compute_session_snapshot_from_conn(&tx, session_id, SnapshotVersion::V2)?;
                if staged_digest != meta.snapshot_digest {
                    let (_, v1_digest) =
                        compute_session_snapshot_from_conn(&tx, session_id, SnapshotVersion::V1)?;
                    if v1_digest == meta.snapshot_digest {
                        return Err(SessionMoveError::OutdatedSnapshot(session_id));
                    }
                }
                if expected_digest != meta.snapshot_digest {
                    return Err(SessionMoveError::DigestMismatch {
                        context: format!(
                            "idempotent prepare_dest declared digest mismatch for session {session_id}"
                        ),
                        expected: meta.snapshot_digest_hex,
                        actual: hex::encode(expected_digest.as_bytes()),
                    });
                }
                let incoming_digest = bundle.compute_canonical_digest()?;

                let mut machine = Move2pcMachine {
                    tx_id,
                    expected_rev: SessionRev::new(meta.snapshot_revision),
                    expected_digest: meta.snapshot_digest,
                    decision: CoordinatorDecision::Pending,
                    source: SourceNodeState {
                        node_id: source_node_id,
                        mode: NodeMoveMode::PreparingMove,
                        rev: SessionRev::new(meta.snapshot_revision),
                        snapshot_digest: meta.snapshot_digest,
                        lease_holder: WriterId::new(bundle.header.lease_holder.as_u64()),
                        lease_epoch: KernelLeaseEpoch::new(
                            bundle.source_pre_prepare_epoch.saturating_add(1).max(1),
                        ),
                        lease_valid: false,
                        active_tx: Some(tx_id),
                        target_dest: Some(dest_node_id),
                    },
                    dest: DestNodeState {
                        node_id: dest_node_id,
                        mode: NodeMoveMode::PreparedInbound,
                        rev: SessionRev::new(staged_rev),
                        snapshot_digest: staged_digest,
                        lease_holder: WriterId::new(obs_holder),
                        lease_epoch: KernelLeaseEpoch::new(obs_epoch),
                        lease_valid: false,
                        active_tx: Some(tx_id),
                        source_node: Some(source_node_id),
                    },
                };
                ensure_machine_inv(&machine)?;
                let idemp_dest_epoch = machine
                    .prepare_dest(SessionRev::new(bundle.header.revision), incoming_digest)
                    .map_err(|error| match error {
                        MoveKernelError::DigestMismatch => SessionMoveError::DigestMismatch {
                            context: format!("idempotent prepare_dest for session {session_id}"),
                            expected: meta.snapshot_digest_hex.clone(),
                            actual: hex::encode(incoming_digest.as_bytes()),
                        },
                        MoveKernelError::RevisionMismatch => SessionMoveError::RevisionMismatch {
                            session_id,
                            expected: meta.snapshot_revision,
                            observed: bundle.header.revision,
                        },
                        other => SessionMoveError::from_kernel_err(
                            other,
                            Some(tx_id.as_u64()),
                            Some(session_id),
                            Some(obs_move_state),
                        ),
                    })?;
                ensure_machine_inv(&machine)?;
                assert_eq!(idemp_dest_epoch.as_u64(), obs_epoch);
                assert_eq!(staged_rev, obs_rev);

                tx.commit().map_err(sqlite_err)?;
                return Ok(PreparedDestMove {
                    tx_id: tx_id.as_u64(),
                    session_id,
                    source_node_id: source_node_id.as_u64(),
                    dest_node_id: dest_node_id.as_u64(),
                    staged_revision: staged_rev,
                    dest_lease_epoch: LeaseEpoch::new(idemp_dest_epoch.as_u64()),
                    snapshot_digest_bytes: *staged_digest.as_bytes(),
                    snapshot_digest_hex: hex::encode(staged_digest.as_bytes()),
                });
            }
            MoveState::AbortedInbound => {
                if let Some(meta) = &existing_meta {
                    if meta.active_tx_id == Some(tx_id.as_u64()) {
                        return Err(SessionMoveError::AbortAlreadyDecided {
                            tx_id: tx_id.as_u64(),
                        });
                    }
                }
                initial_dest_epoch = obs_epoch;
                purge_session_rows_tx(&tx, session_id)?;
            }
            MoveState::MovedOut => {
                if let Some(meta) = &existing_meta {
                    if meta.active_tx_id == Some(tx_id.as_u64()) {
                        return Err(SessionMoveError::CommitAlreadyDecided {
                            tx_id: tx_id.as_u64(),
                        });
                    }
                }
                initial_dest_epoch = obs_epoch;
                purge_session_rows_tx(&tx, session_id)?;
            }
            MoveState::Active => {
                if let Some(meta) = &existing_meta {
                    if meta.role == NodeRole::Destination
                        && meta.active_tx_id == Some(tx_id.as_u64())
                    {
                        return Err(SessionMoveError::CommitAlreadyDecided {
                            tx_id: tx_id.as_u64(),
                        });
                    }
                }
                return Err(SessionMoveError::SessionAlreadyExistsOnDest(session_id));
            }
            MoveState::Frozen | MoveState::PreparingMove => {
                return Err(SessionMoveError::SessionAlreadyExistsOnDest(session_id));
            }
        }
    }

    // Build `Move2pcMachine` in verified `p1` (`source = PreparingMove`, `dest = Unallocated`)!
    let pre_src = SourceNodeState::new_active(
        source_node_id,
        SessionRev::new(bundle.header.revision),
        expected_digest,
        WriterId::new(bundle.header.lease_holder.as_u64()),
        KernelLeaseEpoch::new(bundle.source_pre_prepare_epoch.max(1)),
    );
    let mut machine = Move2pcMachine::init_move(
        tx_id,
        pre_src,
        dest_node_id,
        KernelLeaseEpoch::new(initial_dest_epoch),
    )
    .map_err(|error| {
        SessionMoveError::from_kernel_err(error, Some(tx_id.as_u64()), Some(session_id), None)
    })?;
    ensure_machine_inv(&machine)?;
    machine.prepare_source().map_err(|error| {
        SessionMoveError::from_kernel_err(error, Some(tx_id.as_u64()), Some(session_id), None)
    })?;
    ensure_machine_inv(&machine)?;

    // 1. RFC-0001 §4.4 Slot 4: Persist & SHA-256-verify every referenced blob BEFORE staging rows!
    for blob in &bundle.blobs {
        for scope in &blob.scopes {
            persist_verified_blob_tx(&tx, &blob.blob_ref, scope, &blob.bytes, &blob.sha256_hex)?;
        }
        verify_blob_persisted_tx(&tx, &blob.blob_ref, &blob.sha256_hex)?;
    }

    // 2. Stage session header (`move_state = 'PreparedInbound'`, `lease_valid = 0`) + all tables!
    let tentative_dest_epoch = initial_dest_epoch
        .checked_add(1)
        .ok_or(SessionMoveError::Kernel(MoveKernelError::CounterOverflow))?;
    let mut staged_header = bundle.header.clone();
    staged_header.lease_epoch = LeaseEpoch::new(tentative_dest_epoch);
    let staged_header_json = serde_json::to_string(&staged_header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;

    tx.execute(
        "INSERT INTO sessions
            (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state, move_tx_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 'PreparedInbound', ?7)",
        params![
            session_id_i64,
            staged_header_json,
            bundle.title.as_deref(),
            u64_to_i64(bundle.header.revision, "revision")?,
            u64_to_i64(bundle.header.lease_holder.as_u64(), "lease_holder")?,
            u64_to_i64(tentative_dest_epoch, "lease_epoch")?,
            u64_to_i64(tx_id.as_u64(), "move_tx_id")?
        ],
    )
    .map_err(sqlite_err)?;

    stage_transcript_arena_tx(&tx, session_id, &bundle.transcript_arena)?;
    stage_execution_journal_tx(&tx, session_id, &bundle.execution_journal)?;
    stage_injection_receipts_tx(&tx, session_id, &bundle.injection_receipts)?;
    stage_retention_outbox_tx(&tx, session_id, &bundle.retention_outbox)?;

    // 3. Recompute `(staged_rev, staged_digest)` directly from the staged SQLite rows on `dest`
    //    and drive `Move2pcMachine::prepare_dest`! Any 1-byte mismatch aborts & rolls back `tx`!
    let (staged_rev, staged_digest) =
        compute_session_snapshot_from_conn(&tx, session_id, SnapshotVersion::V2)?;
    let dest_epoch = machine
        .prepare_dest(SessionRev::new(staged_rev), staged_digest)
        .map_err(|error| match error {
            MoveKernelError::DigestMismatch
                if bundle
                    .compute_digest(SnapshotVersion::V1)
                    .is_ok_and(|v1_digest| v1_digest == expected_digest) =>
            {
                SessionMoveError::OutdatedSnapshot(session_id)
            }
            MoveKernelError::DigestMismatch => SessionMoveError::DigestMismatch {
                context: format!("staged destination snapshot for session {session_id}"),
                expected: hex::encode(expected_digest.as_bytes()),
                actual: hex::encode(staged_digest.as_bytes()),
            },
            MoveKernelError::RevisionMismatch => SessionMoveError::RevisionMismatch {
                session_id,
                expected: bundle.header.revision,
                observed: staged_rev,
            },
            other => SessionMoveError::from_kernel_err(
                other,
                Some(tx_id.as_u64()),
                Some(session_id),
                Some(MoveState::PreparedInbound),
            ),
        })?;
    ensure_machine_inv(&machine)?;
    assert_eq!(dest_epoch.as_u64(), tentative_dest_epoch);

    let staged_digest_hex = hex::encode(staged_digest.as_bytes());
    upsert_node_move_meta_tx(
        &tx,
        session_id_i64,
        dest_node_id.as_u64(),
        NodeRole::Destination,
        Some(tx_id.as_u64()),
        Some(source_node_id.as_u64()),
        staged_rev,
        &staged_digest_hex,
    )?;

    tx.commit().map_err(sqlite_err)?;

    Ok(PreparedDestMove {
        tx_id: tx_id.as_u64(),
        session_id,
        source_node_id: source_node_id.as_u64(),
        dest_node_id: dest_node_id.as_u64(),
        staged_revision: staged_rev,
        dest_lease_epoch: LeaseEpoch::new(dest_epoch.as_u64()),
        snapshot_digest_bytes: *staged_digest.as_bytes(),
        snapshot_digest_hex: staged_digest_hex,
    })
}

// ============================================================================
// Phase 2b: `commit_dest_move_in`
// ============================================================================

/// Phase 2b (`Commit Destination`): verify coordinator `Commit`, drive
/// [`Move2pcMachine::commit_dest`], assert `check_inv()`, and atomically flip destination
/// `sessions.move_state = 'Active'`, `lease_valid = 1`, `lease_holder = new_dest_writer`, and
/// monotonically bumped `lease_epoch`.
///
/// Idempotent on retry when `dest` is already `Active` under `tx_id`.
pub fn commit_dest_move_in(
    coordinator: &TwoPhaseMoveCoordinator,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
    new_dest_writer: EngineId,
) -> Result<SessionHeader, SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    if new_dest_writer.as_u64() == 0 {
        return Err(SessionMoveError::Storage(SdkError::Contract(
            ContractError::ZeroIdentifier("new_dest_writer"),
        )));
    }

    let coord_rec = coordinator
        .load_transaction(tx_id)?
        .ok_or(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ))?;
    if coord_rec.session_id != session_id {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    match coord_rec.decision {
        CoordinatorDecision::Abort => {
            return Err(SessionMoveError::AbortAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
        CoordinatorDecision::Pending => {
            return Err(SessionMoveError::Kernel(
                MoveKernelError::InvalidPhaseTransition,
            ));
        }
        CoordinatorDecision::Commit => {
            if coord_rec.new_dest_writer != Some(new_dest_writer) {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
        }
    }

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut conn = dest.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row: Option<(String, i64, i64, i64, i64, String)> = tx
        .query_row(
            "SELECT header_json, revision, lease_holder, lease_epoch, lease_valid, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((header_json, rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str)) = row
    else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };

    let obs_rev = i64_to_u64(rev_i64, "revision")?;
    let obs_holder = i64_to_u64(holder_i64, "lease_holder")?;
    let obs_epoch = i64_to_u64(epoch_i64, "lease_epoch")?;
    let move_state = MoveState::from_db_str(&move_state_str)?;

    let meta = load_node_move_meta_conn(&tx, session_id_i64)?
        .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
    if meta.role != NodeRole::Destination
        || meta.local_node_id != coord_rec.dest_node_id
        || meta.active_tx_id != Some(tx_id.as_u64())
        || meta.peer_node_id != Some(coord_rec.source_node_id)
    {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    let source_node_id = NodeId::new(coord_rec.source_node_id);
    let dest_node_id = NodeId::new(coord_rec.dest_node_id);

    // Idempotent retry branch: destination is already `Active` under `tx_id`.
    if move_state == MoveState::Active {
        if lease_valid != 1 {
            return Err(SessionMoveError::StaleLeaseFence {
                session_id,
                reason: "destination Active session has invalidated lease".to_owned(),
            });
        }
        let mut machine = Move2pcMachine {
            tx_id,
            expected_rev: SessionRev::new(coord_rec.expected_revision),
            expected_digest: coord_rec.snapshot_digest,
            decision: CoordinatorDecision::Commit,
            source: SourceNodeState {
                node_id: source_node_id,
                mode: NodeMoveMode::PreparingMove,
                rev: SessionRev::new(coord_rec.expected_revision),
                snapshot_digest: coord_rec.snapshot_digest,
                lease_holder: WriterId::new(1),
                lease_epoch: KernelLeaseEpoch::new(coord_rec.source_lease_epoch.max(1)),
                lease_valid: false,
                active_tx: Some(tx_id),
                target_dest: Some(dest_node_id),
            },
            dest: DestNodeState {
                node_id: dest_node_id,
                mode: NodeMoveMode::Active,
                rev: SessionRev::new(coord_rec.expected_revision),
                snapshot_digest: coord_rec.snapshot_digest,
                lease_holder: WriterId::new(obs_holder),
                lease_epoch: KernelLeaseEpoch::new(obs_epoch),
                lease_valid: true,
                active_tx: Some(tx_id),
                source_node: Some(source_node_id),
            },
        };
        ensure_machine_inv(&machine)?;
        let idemp_epoch = machine
            .commit_dest(WriterId::new(new_dest_writer.as_u64()))
            .map_err(|error| {
                SessionMoveError::from_kernel_err(
                    error,
                    Some(tx_id.as_u64()),
                    Some(session_id),
                    Some(move_state),
                )
            })?;
        ensure_machine_inv(&machine)?;
        assert_eq!(idemp_epoch.as_u64(), obs_epoch);

        let mut current_header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        current_header.revision = obs_rev;
        tx.commit().map_err(sqlite_err)?;
        return Ok(current_header);
    }

    if move_state != MoveState::PreparedInbound {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ));
    }

    let (staged_rev, staged_digest) =
        compute_session_snapshot_from_conn(&tx, session_id, SnapshotVersion::V2)?;
    if staged_rev != coord_rec.expected_revision {
        return Err(SessionMoveError::RevisionMismatch {
            session_id,
            expected: coord_rec.expected_revision,
            observed: staged_rev,
        });
    }
    if staged_digest != coord_rec.snapshot_digest {
        // A commit decided by an older build cannot be aborted, so refusing its version 1 digest
        // would leave the session without a writable copy. Verify the staged rows against it.
        let (_, v1_digest) =
            compute_session_snapshot_from_conn(&tx, session_id, SnapshotVersion::V1)?;
        if v1_digest != coord_rec.snapshot_digest {
            return Err(SessionMoveError::DigestMismatch {
                context: format!("commit_dest verification for session {session_id}"),
                expected: coord_rec.snapshot_digest_hex.clone(),
                actual: hex::encode(staged_digest.as_bytes()),
            });
        }
    }

    let mut machine = Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(coord_rec.expected_revision),
        expected_digest: coord_rec.snapshot_digest,
        decision: CoordinatorDecision::Commit,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: NodeMoveMode::PreparingMove,
            rev: SessionRev::new(coord_rec.expected_revision),
            snapshot_digest: coord_rec.snapshot_digest,
            lease_holder: WriterId::new(1),
            lease_epoch: KernelLeaseEpoch::new(coord_rec.source_lease_epoch.max(1)),
            lease_valid: false,
            active_tx: Some(tx_id),
            target_dest: Some(dest_node_id),
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: NodeMoveMode::PreparedInbound,
            rev: SessionRev::new(staged_rev),
            snapshot_digest: coord_rec.snapshot_digest,
            lease_holder: WriterId::new(new_dest_writer.as_u64()),
            lease_epoch: KernelLeaseEpoch::new(obs_epoch),
            lease_valid: false,
            active_tx: Some(tx_id),
            source_node: Some(source_node_id),
        },
    };
    ensure_machine_inv(&machine)?;
    let committed_epoch = machine
        .commit_dest(WriterId::new(new_dest_writer.as_u64()))
        .map_err(|error| {
            SessionMoveError::from_kernel_err(
                error,
                Some(tx_id.as_u64()),
                Some(session_id),
                Some(move_state),
            )
        })?;
    ensure_machine_inv(&machine)?;

    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = staged_rev;
    header.lease_holder = new_dest_writer;
    header.lease_epoch = LeaseEpoch::new(committed_epoch.as_u64());
    header.updated_at_unix_ms = now_unix_ms();
    let updated_header_json = serde_json::to_string(&header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;

    let changed = tx
        .execute(
            "UPDATE sessions
             SET header_json = ?1,
                 lease_holder = ?2,
                 lease_epoch = ?3,
                 lease_valid = 1,
                 move_state = 'Active',
                 move_tx_id = NULL
             WHERE session_id = ?4
               AND move_state = 'PreparedInbound'
               AND (move_tx_id = ?5 OR move_tx_id IS NULL)",
            params![
                updated_header_json,
                u64_to_i64(new_dest_writer.as_u64(), "lease_holder")?,
                u64_to_i64(committed_epoch.as_u64(), "lease_epoch")?,
                session_id_i64,
                u64_to_i64(tx_id.as_u64(), "move_tx_id")?
            ],
        )
        .map_err(sqlite_err)?;
    if changed != 1 {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ));
    }

    tx.commit().map_err(sqlite_err)?;
    drop(conn);

    coordinator.update_dest_epoch_best_effort(tx_id.as_u64(), committed_epoch.as_u64())?;
    Ok(header)
}

// ============================================================================
// Phase 2c: `finalize_source_moved_out`
// ============================================================================

/// Phase 2c (`Finalize Source MovedOut`): verify coordinator `Commit` and active `dest`, drive
/// [`Move2pcMachine::finalize_source_moved_out`], assert `check_inv()`, and atomically flip
/// `source` `sessions.move_state = 'MovedOut'` (`lease_valid = 0` permanently).
///
/// Idempotent on retry when `source` is already `MovedOut` for `tx_id`.
pub fn finalize_source_moved_out(
    coordinator: &TwoPhaseMoveCoordinator,
    source: &SqliteSessionStore,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
) -> Result<(), SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    let coord_rec = coordinator
        .load_transaction(tx_id)?
        .ok_or(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ))?;
    if coord_rec.session_id != session_id {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    match coord_rec.decision {
        CoordinatorDecision::Abort => {
            return Err(SessionMoveError::AbortAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
        CoordinatorDecision::Pending => {
            return Err(SessionMoveError::Kernel(
                MoveKernelError::InvalidPhaseTransition,
            ));
        }
        CoordinatorDecision::Commit => {}
    }

    let dst_obs = inspect_node_session_state(dest, session_id, false)?.ok_or(
        SessionMoveError::Kernel(MoveKernelError::InvalidPhaseTransition),
    )?;
    let dst_meta = dst_obs
        .move_meta
        .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
    if dst_meta.role != NodeRole::Destination
        || dst_meta.local_node_id != coord_rec.dest_node_id
        || dst_meta.active_tx_id != Some(tx_id.as_u64())
    {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut conn = source.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row: Option<(i64, i64, i64, String)> = tx
        .query_row(
            "SELECT revision, lease_holder, lease_epoch, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let Some((rev_i64, holder_i64, epoch_i64, move_state_str)) = row else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };

    let obs_rev = i64_to_u64(rev_i64, "revision")?;
    let obs_holder = i64_to_u64(holder_i64, "lease_holder")?;
    let obs_epoch = i64_to_u64(epoch_i64, "lease_epoch")?;
    let src_move_state = MoveState::from_db_str(&move_state_str)?;

    let src_meta = load_node_move_meta_conn(&tx, session_id_i64)?
        .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
    if src_meta.role != NodeRole::Source
        || src_meta.local_node_id != coord_rec.source_node_id
        || src_meta.active_tx_id != Some(tx_id.as_u64())
        || src_meta.peer_node_id != Some(coord_rec.dest_node_id)
    {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    if !matches!(
        src_move_state,
        MoveState::PreparingMove | MoveState::MovedOut
    ) {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ));
    }
    if !matches!(
        dst_obs.move_state,
        MoveState::PreparedInbound | MoveState::Active
    ) {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        ));
    }

    let source_node_id = NodeId::new(coord_rec.source_node_id);
    let dest_node_id = NodeId::new(coord_rec.dest_node_id);
    let dst_is_active = dst_obs.move_state == MoveState::Active && dst_obs.lease_valid;

    let mut machine = Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(coord_rec.expected_revision),
        expected_digest: coord_rec.snapshot_digest,
        decision: CoordinatorDecision::Commit,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: src_move_state.to_kernel_node_mode(),
            rev: SessionRev::new(obs_rev),
            snapshot_digest: coord_rec.snapshot_digest,
            lease_holder: WriterId::new(obs_holder),
            lease_epoch: KernelLeaseEpoch::new(obs_epoch),
            lease_valid: false,
            active_tx: Some(tx_id),
            target_dest: Some(dest_node_id),
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: if dst_is_active {
                NodeMoveMode::Active
            } else {
                NodeMoveMode::PreparedInbound
            },
            rev: SessionRev::new(coord_rec.expected_revision),
            snapshot_digest: coord_rec.snapshot_digest,
            lease_holder: WriterId::new(dst_obs.lease_holder),
            lease_epoch: KernelLeaseEpoch::new(dst_obs.lease_epoch),
            lease_valid: dst_is_active,
            active_tx: Some(tx_id),
            source_node: Some(source_node_id),
        },
    };
    ensure_machine_inv(&machine)?;
    machine.finalize_source_moved_out().map_err(|error| {
        SessionMoveError::from_kernel_err(
            error,
            Some(tx_id.as_u64()),
            Some(session_id),
            Some(src_move_state),
        )
    })?;
    ensure_machine_inv(&machine)?;

    if src_move_state == MoveState::PreparingMove {
        let tx_id_i64 = u64_to_i64(tx_id.as_u64(), "move_tx_id")?;
        let changed = tx
            .execute(
                "UPDATE sessions
                 SET move_state = 'MovedOut', lease_valid = 0, move_tx_id = ?2
                 WHERE session_id = ?1
                   AND move_state = 'PreparingMove'
                   AND (move_tx_id = ?2 OR move_tx_id IS NULL)",
                params![session_id_i64, tx_id_i64],
            )
            .map_err(sqlite_err)?;
        if changed != 1 {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
    }

    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

// ============================================================================
// Conservative Abort & Crash Recovery
// ============================================================================

/// Conservative 2PC abort: permitted **only** when `coordinator` has NOT decided `Commit` and
/// `dest` is NOT `Active`.
///
/// Drives [`Move2pcMachine::decide_and_abort`], records `decision = 'Abort'` durably in
/// `coordinator` WAL, cleans staged child rows on `dest` while marking `sessions.move_state = 'AbortedInbound'`
/// (`lease_valid = 0`), and restores `source` `sessions.move_state = 'Active'` with a strictly
/// bumped `lease_epoch` so all pre-move stale writers remain fenced out.
pub fn abort_two_phase_move(
    coordinator: &TwoPhaseMoveCoordinator,
    source: &SqliteSessionStore,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    restored_source_writer: EngineId,
) -> Result<SessionHeader, SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    if restored_source_writer.as_u64() == 0 {
        return Err(SessionMoveError::Storage(SdkError::Contract(
            ContractError::ZeroIdentifier("restored_source_writer"),
        )));
    }

    let coord_pair = {
        let conn = coordinator.lock_conn()?;
        load_coordinator_tx_with_reserved_conn(&conn, tx_id.as_u64())?
    };
    let (coord_existing, coord_is_reserved) = match coord_pair {
        Some((rec, reserved)) => (Some(rec), reserved),
        None => (None, false),
    };

    // Resolve transaction identity from coordinator WAL or participant node metadata.
    let (session_id, source_node_id, dest_node_id, mut expected_rev, mut expected_digest) =
        if let Some(rec) = &coord_existing {
            (
                rec.session_id,
                NodeId::new(rec.source_node_id),
                NodeId::new(rec.dest_node_id),
                rec.expected_revision,
                rec.snapshot_digest,
            )
        } else if let Some((sid, meta)) = find_node_meta_by_active_tx(source, tx_id.as_u64())? {
            let peer = meta
                .peer_node_id
                .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
            (
                sid,
                NodeId::new(meta.local_node_id),
                NodeId::new(peer),
                meta.snapshot_revision,
                meta.snapshot_digest,
            )
        } else if let Some((sid, meta)) = find_node_meta_by_active_tx(dest, tx_id.as_u64())? {
            let peer = meta
                .peer_node_id
                .ok_or(SessionMoveError::Kernel(MoveKernelError::TxMismatch))?;
            (
                sid,
                NodeId::new(peer),
                NodeId::new(meta.local_node_id),
                meta.snapshot_revision,
                meta.snapshot_digest,
            )
        } else {
            return Err(SessionMoveError::TransactionNotFound(tx_id.as_u64()));
        };

    let src_obs = inspect_node_session_state(source, session_id, false)?
        .ok_or(SessionMoveError::SessionNotFound(session_id))?;
    let dst_obs = inspect_node_session_state(dest, session_id, false)?;

    // Astra `H16`: Handle pre-prepare `Reserved` coordinator rows cleanly!
    // - If participant preparation never started for `tx_id`, trivially mark the reservation
    //   `Abort` in coordinator WAL without touching `source` (even if a newer move is active!)
    //   and return the current source header.
    // - If `source` WAS already prepared for THIS `tx_id` before `register_pending_move`, adopt
    //   the real `(snapshot_revision, snapshot_digest)` from `source`'s move metadata and run
    //   normal conservative abort!
    if coord_is_reserved {
        let src_prepared_for_this_tx = src_obs.move_state == MoveState::PreparingMove
            && src_obs.move_tx_id == Some(tx_id.as_u64())
            && src_obs.move_meta.as_ref().is_some_and(|meta| {
                meta.role == NodeRole::Source && meta.active_tx_id == Some(tx_id.as_u64())
            });
        let dst_prepared_for_this_tx = dst_obs.as_ref().is_some_and(|observed| {
            observed.move_state == MoveState::PreparedInbound
                && observed.move_tx_id == Some(tx_id.as_u64())
                && observed.move_meta.as_ref().is_some_and(|meta| {
                    meta.role == NodeRole::Destination && meta.active_tx_id == Some(tx_id.as_u64())
                })
        });

        if !src_prepared_for_this_tx && !dst_prepared_for_this_tx {
            record_abort_in_coordinator(
                coordinator,
                tx_id.as_u64(),
                session_id,
                source_node_id.as_u64(),
                dest_node_id.as_u64(),
                src_obs.revision,
                &hex::encode(expected_digest.as_bytes()),
                restored_source_writer,
                src_obs.lease_epoch.max(1),
                dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
            )?;
            let header = load_session_header_sync(source, session_id)?;
            return Ok(header);
        }

        if let Some(meta) = &src_obs.move_meta {
            if meta.role == NodeRole::Source && meta.active_tx_id == Some(tx_id.as_u64()) {
                expected_rev = meta.snapshot_revision;
                expected_digest = meta.snapshot_digest;
            }
        }
    }

    // Refuse unconditionally if coordinator already recorded `Commit`, driving `Move2pcMachine`!
    if let Some(rec) = &coord_existing {
        if rec.decision == CoordinatorDecision::Commit {
            let committed_writer = rec.new_dest_writer.unwrap_or(restored_source_writer);
            let mut machine = build_committed_machine_view(
                rec,
                Some(&src_obs),
                dst_obs.as_ref(),
                committed_writer,
            );
            ensure_machine_inv(&machine)?;
            let Err(err) = machine.decide_and_abort(WriterId::new(restored_source_writer.as_u64()))
            else {
                return Err(SessionMoveError::Storage(SdkError::Internal(
                    "decide_and_abort after Commit must be rejected by kernel".to_owned(),
                )));
            };
            assert_eq!(err, MoveKernelError::CommitAlreadyDecided);
            return Err(SessionMoveError::CommitAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
    }

    // Also refuse if destination is already `Active` under `tx_id`!
    if let Some(dst) = &dst_obs {
        if dst.move_state == MoveState::Active
            && dst
                .move_meta
                .as_ref()
                .is_some_and(|meta| meta.active_tx_id == Some(tx_id.as_u64()))
        {
            return Err(SessionMoveError::CommitAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
    }

    // Determine target restored epoch & writer (idempotent if coordinator already recorded `Abort`!).
    let (target_restored_epoch, effective_writer) = match &coord_existing {
        Some(rec) if rec.decision == CoordinatorDecision::Abort => {
            let writer = rec.restored_writer.unwrap_or(restored_source_writer);
            if writer != restored_source_writer {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            (rec.source_lease_epoch, writer)
        }
        _ => {
            // Fresh conservative abort from `CoordinatorDecision::Pending`!
            let dst_staged_for_tx = dst_obs.as_ref().filter(|observed| {
                observed.move_state == MoveState::PreparedInbound
                    && (observed.move_tx_id.is_none()
                        || observed.move_tx_id == Some(tx_id.as_u64()))
                    && observed
                        .move_meta
                        .as_ref()
                        .is_some_and(|meta| meta.active_tx_id == Some(tx_id.as_u64()))
            });

            let mut machine = if src_obs.move_state == MoveState::PreparingMove {
                // Astra `C3`: NEVER abort/restore a `PreparingMove` owned by a DIFFERENT `tx_id`!
                let src_matches_tx = src_obs.move_tx_id == Some(tx_id.as_u64())
                    && src_obs.move_meta.as_ref().is_some_and(|meta| {
                        meta.role == NodeRole::Source && meta.active_tx_id == Some(tx_id.as_u64())
                    });
                if !src_matches_tx {
                    return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
                }

                if let Some(dst) = dst_staged_for_tx {
                    Move2pcMachine {
                        tx_id,
                        expected_rev: SessionRev::new(expected_rev),
                        expected_digest,
                        decision: CoordinatorDecision::Pending,
                        source: SourceNodeState {
                            node_id: source_node_id,
                            mode: NodeMoveMode::PreparingMove,
                            rev: SessionRev::new(expected_rev),
                            snapshot_digest: expected_digest,
                            lease_holder: WriterId::new(src_obs.lease_holder),
                            lease_epoch: KernelLeaseEpoch::new(src_obs.lease_epoch),
                            lease_valid: false,
                            active_tx: Some(tx_id),
                            target_dest: Some(dest_node_id),
                        },
                        dest: DestNodeState {
                            node_id: dest_node_id,
                            mode: NodeMoveMode::PreparedInbound,
                            rev: SessionRev::new(expected_rev),
                            snapshot_digest: expected_digest,
                            lease_holder: WriterId::new(dst.lease_holder),
                            lease_epoch: KernelLeaseEpoch::new(dst.lease_epoch),
                            lease_valid: false,
                            active_tx: Some(tx_id),
                            source_node: Some(source_node_id),
                        },
                    }
                } else {
                    build_pending_p1_machine(
                        tx_id,
                        source_node_id,
                        dest_node_id,
                        expected_rev,
                        expected_digest,
                        src_obs.lease_holder,
                        src_obs.lease_epoch,
                        dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
                    )?
                }
            } else if src_obs.move_state == MoveState::Active {
                Move2pcMachine::init_move(
                    tx_id,
                    SourceNodeState {
                        node_id: source_node_id,
                        mode: NodeMoveMode::Active,
                        rev: SessionRev::new(expected_rev),
                        snapshot_digest: expected_digest,
                        lease_holder: WriterId::new(src_obs.lease_holder),
                        lease_epoch: KernelLeaseEpoch::new(src_obs.lease_epoch),
                        lease_valid: src_obs.lease_valid,
                        active_tx: None,
                        target_dest: None,
                    },
                    dest_node_id,
                    KernelLeaseEpoch::new(
                        dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
                    ),
                )
                .map_err(|error| {
                    SessionMoveError::from_kernel_err(
                        error,
                        Some(tx_id.as_u64()),
                        Some(session_id),
                        Some(src_obs.move_state),
                    )
                })?
            } else {
                return Err(SessionMoveError::Kernel(
                    MoveKernelError::InvalidPhaseTransition,
                ));
            };

            ensure_machine_inv(&machine)?;
            let bumped_src_epoch = machine
                .decide_and_abort(WriterId::new(restored_source_writer.as_u64()))
                .map_err(|error| {
                    SessionMoveError::from_kernel_err(
                        error,
                        Some(tx_id.as_u64()),
                        Some(session_id),
                        Some(src_obs.move_state),
                    )
                })?;
            ensure_machine_inv(&machine)?;

            // Step 1: Durably record `Abort` in coordinator SQLite WAL BEFORE unfreezing `source`!
            record_abort_in_coordinator(
                coordinator,
                tx_id.as_u64(),
                session_id,
                source_node_id.as_u64(),
                dest_node_id.as_u64(),
                expected_rev,
                &hex::encode(expected_digest.as_bytes()),
                restored_source_writer,
                bumped_src_epoch.as_u64(),
                dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
            )?;

            (bumped_src_epoch.as_u64(), restored_source_writer)
        }
    };

    // Step 2: Clean staged inbound payload rows on `dest` and mark `AbortedInbound` (`lease_valid = 0`).
    clean_and_mark_dest_aborted_inbound(dest, session_id, tx_id.as_u64())?;

    // Step 3: Restore `source` to `Active` with `lease_valid = 1` and bumped `lease_epoch`!
    let restored_header = restore_source_after_abort(
        source,
        session_id,
        tx_id.as_u64(),
        effective_writer,
        target_restored_epoch,
    )?;

    // Verify idempotent kernel state (`CoordinatorDecision::Abort`) satisfies `check_inv()`!
    let idemp_check = Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(expected_rev),
        expected_digest,
        decision: CoordinatorDecision::Abort,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: NodeMoveMode::Active,
            rev: SessionRev::new(expected_rev),
            snapshot_digest: expected_digest,
            lease_holder: WriterId::new(effective_writer.as_u64()),
            lease_epoch: KernelLeaseEpoch::new(target_restored_epoch),
            lease_valid: true,
            active_tx: None,
            target_dest: None,
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: NodeMoveMode::AbortedInbound,
            rev: SessionRev::new(expected_rev),
            snapshot_digest: expected_digest,
            lease_holder: WriterId::new(0),
            lease_epoch: KernelLeaseEpoch::new(
                dst_obs.as_ref().map_or(0, |observed| observed.lease_epoch),
            ),
            lease_valid: false,
            active_tx: Some(tx_id),
            source_node: Some(source_node_id),
        },
    };
    ensure_machine_inv(&idemp_check)?;

    Ok(restored_header)
}

/// Execute a complete end-to-end distributed 2PC session move from `source` to `dest` across
/// `coordinator` (`prepare_source` -> `register_pending` -> `prepare_dest` -> `record_commit` ->
/// `commit_dest` -> `finalize_source_moved_out`).
#[expect(
    clippy::too_many_arguments,
    reason = "public API; the three stores and the move identities are independent inputs"
)]
pub fn execute_two_phase_session_move(
    coordinator: &TwoPhaseMoveCoordinator,
    source: &SqliteSessionStore,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    session_id: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
    new_dest_writer: EngineId,
) -> Result<CompletedSessionMoveReport, SessionMoveError> {
    let prepared_src =
        prepare_source_move_out(source, tx_id, session_id, source_node_id, dest_node_id)?;
    coordinator.register_pending_move(&prepared_src)?;
    let prepared_dst = prepare_dest_move_in(dest, tx_id, &prepared_src.bundle)?;
    let coord_rec =
        coordinator.record_commit_decision(source, dest, tx_id, session_id, new_dest_writer)?;
    let dest_header = commit_dest_move_in(coordinator, dest, tx_id, session_id, new_dest_writer)?;
    finalize_source_moved_out(coordinator, source, dest, tx_id, session_id)?;

    Ok(CompletedSessionMoveReport {
        tx_id: tx_id.as_u64(),
        session_id,
        source_node_id: source_node_id.as_u64(),
        dest_node_id: dest_node_id.as_u64(),
        committed_revision: dest_header.revision,
        snapshot_digest: prepared_src.snapshot_digest(),
        snapshot_digest_hex: prepared_src.snapshot_digest_hex,
        source_final_epoch: prepared_src.source_lease_epoch,
        staged_dest_prepare_epoch: prepared_dst.dest_lease_epoch,
        dest_active_epoch: dest_header.lease_epoch,
        dest_lease_holder: dest_header.lease_holder,
        dest_header,
        coordinator_decision: coord_rec.decision,
    })
}

/// Reconcile a mid-move crash for `tx_id`:
/// - If `coordinator` durably recorded `CoordinatorDecision::Commit`, idempotently rolls forward
///   `dest -> Active` and `source -> MovedOut` with zero duplicate rows.
/// - If `coordinator` was still `Pending` (or not yet written) or `Abort`, conservatively aborts
///   inbound staging on `dest` (`AbortedInbound` / `lease_valid = 0`) and restores
///   `source -> Active` with a strictly higher `lease_epoch` fencing pre-move writers.
pub fn recover_two_phase_session_move(
    coordinator: &TwoPhaseMoveCoordinator,
    source: &SqliteSessionStore,
    dest: &SqliteSessionStore,
    tx_id: MoveTxId,
    fallback_restored_source_writer: EngineId,
) -> Result<MoveRecoveryOutcome, SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }

    if let Some(coord_rec) = coordinator.load_transaction(tx_id)? {
        if coord_rec.decision == CoordinatorDecision::Commit {
            let new_dest_writer = coord_rec.new_dest_writer.ok_or_else(|| {
                SessionMoveError::InvalidBundle(format!(
                    "committed coordinator tx {} missing new_dest_writer",
                    tx_id.as_u64()
                ))
            })?;
            let dest_pre_obs = inspect_node_session_state(dest, coord_rec.session_id, false)?;
            let staged_prepare_epoch = match &dest_pre_obs {
                Some(observed) if observed.move_state == MoveState::PreparedInbound => {
                    LeaseEpoch::new(observed.lease_epoch)
                }
                Some(observed) => LeaseEpoch::new(observed.lease_epoch.saturating_sub(1).max(1)),
                None => LeaseEpoch::new(coord_rec.dest_lease_epoch.max(1)),
            };

            let dest_header = commit_dest_move_in(
                coordinator,
                dest,
                tx_id,
                coord_rec.session_id,
                new_dest_writer,
            )?;
            finalize_source_moved_out(coordinator, source, dest, tx_id, coord_rec.session_id)?;

            let src_post = inspect_node_session_state(source, coord_rec.session_id, false)?;
            let source_final_epoch = LeaseEpoch::new(
                src_post
                    .map_or(coord_rec.source_lease_epoch, |observed| {
                        observed.lease_epoch
                    })
                    .max(1),
            );

            return Ok(MoveRecoveryOutcome::RolledForwardCommit(
                CompletedSessionMoveReport {
                    tx_id: tx_id.as_u64(),
                    session_id: coord_rec.session_id,
                    source_node_id: coord_rec.source_node_id,
                    dest_node_id: coord_rec.dest_node_id,
                    committed_revision: dest_header.revision,
                    snapshot_digest: coord_rec.snapshot_digest,
                    snapshot_digest_hex: coord_rec.snapshot_digest_hex,
                    source_final_epoch,
                    staged_dest_prepare_epoch: staged_prepare_epoch,
                    dest_active_epoch: dest_header.lease_epoch,
                    dest_lease_holder: dest_header.lease_holder,
                    dest_header,
                    coordinator_decision: CoordinatorDecision::Commit,
                },
            ));
        }
    }

    // Coordinator decision is `Pending` (or not yet logged) or `Abort` -> conservative abort!
    let effective_writer = coordinator
        .load_transaction(tx_id)?
        .and_then(|record| record.restored_writer)
        .unwrap_or(fallback_restored_source_writer);

    let restored_source_header =
        abort_two_phase_move(coordinator, source, dest, tx_id, effective_writer)?;
    let session_id = restored_source_header.session_id;
    let dest_move_state = match dest.move_state(session_id) {
        Ok(ms) => Some(ms),
        Err(SdkError::NotFound(_)) => None,
        Err(error) => return Err(SessionMoveError::Storage(error)),
    };

    Ok(MoveRecoveryOutcome::AbortedBackToSource {
        tx_id: tx_id.as_u64(),
        session_id,
        restored_source_header,
        dest_move_state,
    })
}

// ============================================================================
// Internal SQLite & Canonical Digest Helpers
// ============================================================================

type SourceSessionRow = (
    String,
    Option<String>,
    i64,
    i64,
    i64,
    i64,
    String,
    Option<i64>,
);

type CoordinatorTxRow = (
    i64,
    i64,
    i64,
    i64,
    String,
    String,
    Option<i64>,
    Option<i64>,
    i64,
    i64,
);

type NodeMoveMetaRow = (i64, String, Option<i64>, Option<i64>, i64, String);

type AuthoritativeSessionState = (
    SessionHeader,
    Option<String>,
    Vec<TranscriptArenaRow>,
    Vec<JournalEntry>,
    Vec<SessionMoveReceiptRecord>,
    Vec<RetentionRecord>,
    Vec<SessionMoveBlob>,
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeRole {
    Source,
    Destination,
}

impl NodeRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "Source",
            Self::Destination => "Destination",
        }
    }

    fn from_db_str(raw: &str) -> Result<Self, SdkError> {
        match raw {
            "Source" => Ok(Self::Source),
            "Destination" => Ok(Self::Destination),
            other => Err(SdkError::Internal(format!(
                "corrupt role in session_move_node_state: `{other}`"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
struct NodeMoveMeta {
    local_node_id: u64,
    role: NodeRole,
    active_tx_id: Option<u64>,
    peer_node_id: Option<u64>,
    snapshot_revision: u64,
    snapshot_digest: PayloadDigest256,
    snapshot_digest_hex: String,
}

#[derive(Debug, Clone)]
struct ObservedNodeSession {
    revision: u64,
    lease_holder: u64,
    lease_epoch: u64,
    lease_valid: bool,
    move_state: MoveState,
    move_tx_id: Option<u64>,
    move_meta: Option<NodeMoveMeta>,
    live_digest: Option<PayloadDigest256>,
}

fn initialize_coordinator_schema(conn: &Connection) -> Result<(), SdkError> {
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         CREATE TABLE IF NOT EXISTS move_2pc_transactions (
             tx_id               INTEGER PRIMARY KEY CHECK (tx_id >= 1),
             session_id          INTEGER NOT NULL CHECK (session_id >= 1),
             source_node_id      INTEGER NOT NULL CHECK (source_node_id >= 1),
             dest_node_id        INTEGER NOT NULL CHECK (dest_node_id >= 1),
             expected_revision   INTEGER NOT NULL CHECK (expected_revision >= 0),
             snapshot_digest_hex TEXT NOT NULL CHECK (length(snapshot_digest_hex) = 64),
             decision            TEXT NOT NULL CHECK (decision IN ('Reserved', 'Pending', 'Commit', 'Abort')),
             new_dest_writer     INTEGER CHECK (new_dest_writer IS NULL OR new_dest_writer >= 1),
             restored_writer     INTEGER CHECK (restored_writer IS NULL OR restored_writer >= 1),
             source_lease_epoch  INTEGER NOT NULL CHECK (source_lease_epoch >= 1),
             dest_lease_epoch    INTEGER NOT NULL CHECK (dest_lease_epoch >= 0),
             created_at          INTEGER NOT NULL,
             updated_at          INTEGER NOT NULL,
             CHECK (source_node_id != dest_node_id)
         );
         COMMIT;",
    )
    .map_err(sqlite_err)?;

    // Idempotently upgrade legacy coordinator DBs created before `'Reserved'` was added to the CHECK.
    let ddl: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'move_2pc_transactions'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    if ddl
        .as_deref()
        .is_some_and(|sql| !sql.contains("'Reserved'"))
    {
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE move_2pc_transactions_v2 (
                 tx_id               INTEGER PRIMARY KEY CHECK (tx_id >= 1),
                 session_id          INTEGER NOT NULL CHECK (session_id >= 1),
                 source_node_id      INTEGER NOT NULL CHECK (source_node_id >= 1),
                 dest_node_id        INTEGER NOT NULL CHECK (dest_node_id >= 1),
                 expected_revision   INTEGER NOT NULL CHECK (expected_revision >= 0),
                 snapshot_digest_hex TEXT NOT NULL CHECK (length(snapshot_digest_hex) = 64),
                 decision            TEXT NOT NULL CHECK (decision IN ('Reserved', 'Pending', 'Commit', 'Abort')),
                 new_dest_writer     INTEGER CHECK (new_dest_writer IS NULL OR new_dest_writer >= 1),
                 restored_writer     INTEGER CHECK (restored_writer IS NULL OR restored_writer >= 1),
                 source_lease_epoch  INTEGER NOT NULL CHECK (source_lease_epoch >= 1),
                 dest_lease_epoch    INTEGER NOT NULL CHECK (dest_lease_epoch >= 0),
                 created_at          INTEGER NOT NULL,
                 updated_at          INTEGER NOT NULL,
                 CHECK (source_node_id != dest_node_id)
             );
             INSERT INTO move_2pc_transactions_v2
                 SELECT tx_id, session_id, source_node_id, dest_node_id, expected_revision,
                        snapshot_digest_hex, decision, new_dest_writer, restored_writer,
                        source_lease_epoch, dest_lease_epoch, created_at, updated_at
                 FROM move_2pc_transactions;
             DROP TABLE move_2pc_transactions;
             ALTER TABLE move_2pc_transactions_v2 RENAME TO move_2pc_transactions;
             COMMIT;",
        )
        .map_err(sqlite_err)?;
    }

    Ok(())
}

fn load_coordinator_tx_conn(
    conn: &Connection,
    tx_id: u64,
) -> Result<Option<CoordinatorTxRecord>, SessionMoveError> {
    Ok(load_coordinator_tx_with_reserved_conn(conn, tx_id)?.map(|(rec, _)| rec))
}

fn load_coordinator_tx_with_reserved_conn(
    conn: &Connection,
    tx_id: u64,
) -> Result<Option<(CoordinatorTxRecord, bool)>, SessionMoveError> {
    let tx_id_i64 = u64_to_i64(tx_id, "tx_id")?;
    let row: Option<CoordinatorTxRow> = conn
        .query_row(
            "SELECT session_id, source_node_id, dest_node_id, expected_revision,
                    snapshot_digest_hex, decision, new_dest_writer, restored_writer,
                    source_lease_epoch, dest_lease_epoch
             FROM move_2pc_transactions WHERE tx_id = ?1",
            params![tx_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((
        sid_i64,
        src_i64,
        dst_i64,
        rev_i64,
        digest_hex,
        decision_str,
        new_writer_opt,
        restored_writer_opt,
        src_ep_i64,
        dst_ep_i64,
    )) = row
    else {
        return Ok(None);
    };

    let (decision, is_reserved) = match decision_str.as_str() {
        "Reserved" => (CoordinatorDecision::Pending, true),
        "Pending" => (CoordinatorDecision::Pending, false),
        "Commit" => (CoordinatorDecision::Commit, false),
        "Abort" => (CoordinatorDecision::Abort, false),
        other => {
            return Err(SessionMoveError::Storage(SdkError::Internal(format!(
                "corrupt coordinator decision `{other}`"
            ))));
        }
    };
    let digest_bytes = decode_digest_hex_32(&digest_hex)?;
    let new_dest_writer = match new_writer_opt {
        Some(w) => Some(EngineId::new(i64_to_u64(w, "new_dest_writer")?)),
        None => None,
    };
    let restored_writer = match restored_writer_opt {
        Some(w) => Some(EngineId::new(i64_to_u64(w, "restored_writer")?)),
        None => None,
    };

    Ok(Some((
        CoordinatorTxRecord {
            tx_id,
            session_id: SessionId::new(i64_to_u64(sid_i64, "session_id")?),
            source_node_id: i64_to_u64(src_i64, "source_node_id")?,
            dest_node_id: i64_to_u64(dst_i64, "dest_node_id")?,
            expected_revision: i64_to_u64(rev_i64, "expected_revision")?,
            snapshot_digest: PayloadDigest256::new(digest_bytes),
            snapshot_digest_hex: digest_hex,
            decision,
            new_dest_writer,
            restored_writer,
            source_lease_epoch: i64_to_u64(src_ep_i64, "source_lease_epoch")?,
            dest_lease_epoch: i64_to_u64(dst_ep_i64, "dest_lease_epoch")?,
        },
        is_reserved,
    )))
}

fn load_session_header_sync(
    store: &SqliteSessionStore,
    session_id: SessionId,
) -> Result<SessionHeader, SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let conn = store.lock_conn()?;
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT header_json, revision FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let Some((header_json, rev_i64)) = row else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };
    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = i64_to_u64(rev_i64, "revision")?;
    Ok(header)
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one column of the coordinator abort record"
)]
fn record_abort_in_coordinator(
    coordinator: &TwoPhaseMoveCoordinator,
    tx_id: u64,
    session_id: SessionId,
    source_node_id: u64,
    dest_node_id: u64,
    expected_revision: u64,
    snapshot_digest_hex: &str,
    restored_writer: EngineId,
    restored_source_epoch: u64,
    dest_epoch: u64,
) -> Result<(), SessionMoveError> {
    let mut conn = coordinator.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    if let Some(existing) = load_coordinator_tx_conn(&tx, tx_id)? {
        if existing.decision == CoordinatorDecision::Commit {
            return Err(SessionMoveError::CommitAlreadyDecided { tx_id });
        }
    }

    let now_i64 = u64_to_i64(now_unix_ms(), "updated_at")?;
    tx.execute(
        "INSERT INTO move_2pc_transactions (
            tx_id, session_id, source_node_id, dest_node_id, expected_revision,
            snapshot_digest_hex, decision, new_dest_writer, restored_writer,
            source_lease_epoch, dest_lease_epoch, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'Abort', NULL, ?7, ?8, ?9, ?10, ?10)
         ON CONFLICT(tx_id) DO UPDATE SET
            expected_revision = excluded.expected_revision,
            snapshot_digest_hex = excluded.snapshot_digest_hex,
            decision = 'Abort',
            restored_writer = excluded.restored_writer,
            source_lease_epoch = excluded.source_lease_epoch,
            dest_lease_epoch = excluded.dest_lease_epoch,
            updated_at = excluded.updated_at",
        params![
            u64_to_i64(tx_id, "tx_id")?,
            u64_to_i64(session_id.as_u64(), "session_id")?,
            u64_to_i64(source_node_id, "source_node_id")?,
            u64_to_i64(dest_node_id, "dest_node_id")?,
            u64_to_i64(expected_revision, "expected_revision")?,
            snapshot_digest_hex,
            u64_to_i64(restored_writer.as_u64(), "restored_writer")?,
            u64_to_i64(restored_source_epoch, "source_lease_epoch")?,
            u64_to_i64(dest_epoch, "dest_lease_epoch")?,
            now_i64
        ],
    )
    .map_err(sqlite_err)?;

    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

fn load_node_move_meta_conn(
    conn: &Connection,
    session_id_i64: i64,
) -> Result<Option<NodeMoveMeta>, SessionMoveError> {
    let row: Option<NodeMoveMetaRow> = conn
        .query_row(
            "SELECT local_node_id, role, active_tx_id, peer_node_id, snapshot_revision, snapshot_digest_hex
             FROM session_move_node_state WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((local_i64, role_str, active_tx_opt, peer_opt, rev_i64, digest_hex)) = row else {
        return Ok(None);
    };

    let digest_bytes = decode_digest_hex_32(&digest_hex)?;
    let active_tx_id = match active_tx_opt {
        Some(active_id) => Some(i64_to_u64(active_id, "active_tx_id")?),
        None => None,
    };
    let peer_node_id = match peer_opt {
        Some(peer_id) => Some(i64_to_u64(peer_id, "peer_node_id")?),
        None => None,
    };

    Ok(Some(NodeMoveMeta {
        local_node_id: i64_to_u64(local_i64, "local_node_id")?,
        role: NodeRole::from_db_str(&role_str)?,
        active_tx_id,
        peer_node_id,
        snapshot_revision: i64_to_u64(rev_i64, "snapshot_revision")?,
        snapshot_digest: PayloadDigest256::new(digest_bytes),
        snapshot_digest_hex: digest_hex,
    }))
}

fn find_node_meta_by_active_tx(
    store: &SqliteSessionStore,
    tx_id: u64,
) -> Result<Option<(SessionId, NodeMoveMeta)>, SessionMoveError> {
    let tx_id_i64 = u64_to_i64(tx_id, "tx_id")?;
    let conn = store.lock_conn()?;
    let sid_opt: Option<i64> = conn
        .query_row(
            "SELECT session_id FROM session_move_node_state
             WHERE active_tx_id = ?1
             ORDER BY session_id ASC LIMIT 1",
            params![tx_id_i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some(sid_i64) = sid_opt else {
        return Ok(None);
    };
    let session_id = SessionId::new(i64_to_u64(sid_i64, "session_id")?);
    let Some(meta) = load_node_move_meta_conn(&conn, sid_i64)? else {
        return Ok(None);
    };
    Ok(Some((session_id, meta)))
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument after the transaction is one column of session_move_node_state"
)]
fn upsert_node_move_meta_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    local_node_id: u64,
    role: NodeRole,
    active_tx_id: Option<u64>,
    peer_node_id: Option<u64>,
    snapshot_revision: u64,
    snapshot_digest_hex: &str,
) -> Result<(), SdkError> {
    let local_i64 = u64_to_i64(local_node_id, "local_node_id")?;
    let active_tx_i64 = match active_tx_id {
        Some(active_id) => Some(u64_to_i64(active_id, "active_tx_id")?),
        None => None,
    };
    let peer_i64 = match peer_node_id {
        Some(peer_id) => Some(u64_to_i64(peer_id, "peer_node_id")?),
        None => None,
    };
    let rev_i64 = u64_to_i64(snapshot_revision, "snapshot_revision")?;
    let now_i64 = u64_to_i64(now_unix_ms(), "updated_at")?;

    tx.execute(
        "INSERT INTO session_move_node_state (
            session_id, local_node_id, role, active_tx_id, peer_node_id,
            snapshot_revision, snapshot_digest_hex, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(session_id) DO UPDATE SET
            local_node_id = excluded.local_node_id,
            role = excluded.role,
            active_tx_id = excluded.active_tx_id,
            peer_node_id = excluded.peer_node_id,
            snapshot_revision = excluded.snapshot_revision,
            snapshot_digest_hex = excluded.snapshot_digest_hex,
            updated_at = excluded.updated_at",
        params![
            session_id_i64,
            local_i64,
            role.as_str(),
            active_tx_i64,
            peer_i64,
            rev_i64,
            snapshot_digest_hex,
            now_i64
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn inspect_node_session_state(
    store: &SqliteSessionStore,
    session_id: SessionId,
    compute_live_digest: bool,
) -> Result<Option<ObservedNodeSession>, SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let conn = store.lock_conn()?;
    let row: Option<(i64, i64, i64, i64, String, Option<i64>)> = conn
        .query_row(
            "SELECT revision, lease_holder, lease_epoch, lease_valid, move_state, move_tx_id
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((rev_i64, holder_i64, epoch_i64, lease_valid, move_state_str, move_tx_id_opt)) = row
    else {
        return Ok(None);
    };

    let move_state = MoveState::from_db_str(&move_state_str)?;
    let move_tx_id = match move_tx_id_opt {
        Some(stored_tx_id) => Some(i64_to_u64(stored_tx_id, "move_tx_id")?),
        None => None,
    };
    let move_meta = load_node_move_meta_conn(&conn, session_id_i64)?;
    let live_digest = if compute_live_digest
        && matches!(
            move_state,
            MoveState::PreparingMove | MoveState::PreparedInbound
        ) {
        Some(compute_session_snapshot_from_conn(&conn, session_id, SnapshotVersion::V2)?.1)
    } else {
        None
    };

    Ok(Some(ObservedNodeSession {
        revision: i64_to_u64(rev_i64, "revision")?,
        lease_holder: i64_to_u64(holder_i64, "lease_holder")?,
        lease_epoch: i64_to_u64(epoch_i64, "lease_epoch")?,
        lease_valid: lease_valid == 1,
        move_state,
        move_tx_id,
        move_meta,
        live_digest,
    }))
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument seeds one independent field of the kernel machine state"
)]
fn build_pending_p1_machine(
    tx_id: MoveTxId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
    expected_rev: u64,
    expected_digest: PayloadDigest256,
    src_holder: u64,
    src_epoch: u64,
    dst_epoch: u64,
) -> Result<Move2pcMachine, SessionMoveError> {
    if tx_id.as_u64() == 0 {
        return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
    }
    if source_node_id == dest_node_id {
        return Err(SessionMoveError::Kernel(
            MoveKernelError::DistinctNodesRequired,
        ));
    }
    Ok(Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(expected_rev),
        expected_digest,
        decision: CoordinatorDecision::Pending,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: NodeMoveMode::PreparingMove,
            rev: SessionRev::new(expected_rev),
            snapshot_digest: expected_digest,
            lease_holder: WriterId::new(src_holder),
            lease_epoch: KernelLeaseEpoch::new(src_epoch),
            lease_valid: false,
            active_tx: Some(tx_id),
            target_dest: Some(dest_node_id),
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: NodeMoveMode::Unallocated,
            rev: SessionRev::new(0),
            snapshot_digest: PayloadDigest256::zero(),
            lease_holder: WriterId::new(0),
            lease_epoch: KernelLeaseEpoch::new(dst_epoch),
            lease_valid: false,
            active_tx: None,
            source_node: Some(source_node_id),
        },
    })
}

fn build_committed_machine_view(
    rec: &CoordinatorTxRecord,
    src_obs: Option<&ObservedNodeSession>,
    dst_obs: Option<&ObservedNodeSession>,
    committed_writer: EngineId,
) -> Move2pcMachine {
    let tx_id = MoveTxId::new(rec.tx_id);
    let source_node_id = NodeId::new(rec.source_node_id);
    let dest_node_id = NodeId::new(rec.dest_node_id);

    let src_mode = match src_obs.map(|observed| observed.move_state) {
        Some(MoveState::MovedOut) => NodeMoveMode::MovedOut,
        _ => NodeMoveMode::PreparingMove,
    };
    let dst_active = dst_obs
        .is_some_and(|observed| observed.move_state == MoveState::Active && observed.lease_valid);
    let dst_mode = if dst_active || src_mode == NodeMoveMode::MovedOut {
        NodeMoveMode::Active
    } else {
        NodeMoveMode::PreparedInbound
    };

    Move2pcMachine {
        tx_id,
        expected_rev: SessionRev::new(rec.expected_revision),
        expected_digest: rec.snapshot_digest,
        decision: CoordinatorDecision::Commit,
        source: SourceNodeState {
            node_id: source_node_id,
            mode: src_mode,
            rev: SessionRev::new(rec.expected_revision),
            snapshot_digest: rec.snapshot_digest,
            lease_holder: WriterId::new(src_obs.map_or(1, |observed| observed.lease_holder)),
            lease_epoch: KernelLeaseEpoch::new(
                src_obs.map_or(rec.source_lease_epoch, |observed| observed.lease_epoch),
            ),
            lease_valid: false,
            active_tx: Some(tx_id),
            target_dest: Some(dest_node_id),
        },
        dest: DestNodeState {
            node_id: dest_node_id,
            mode: dst_mode,
            rev: SessionRev::new(rec.expected_revision),
            snapshot_digest: rec.snapshot_digest,
            lease_holder: WriterId::new(committed_writer.as_u64()),
            lease_epoch: KernelLeaseEpoch::new(
                dst_obs.map_or(rec.dest_lease_epoch, |observed| observed.lease_epoch),
            ),
            lease_valid: dst_mode == NodeMoveMode::Active,
            active_tx: Some(tx_id),
            source_node: Some(source_node_id),
        },
    }
}

fn clean_and_mark_dest_aborted_inbound(
    dest: &SqliteSessionStore,
    session_id: SessionId,
    tx_id: u64,
) -> Result<(), SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let tx_id_i64 = u64_to_i64(tx_id, "move_tx_id")?;
    let mut conn = dest.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row_opt: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT move_state, move_tx_id FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((move_state_str, move_tx_id_opt)) = row_opt else {
        tx.commit().map_err(sqlite_err)?;
        return Ok(());
    };
    let move_state = MoveState::from_db_str(&move_state_str)?;
    let obs_move_tx_id = match move_tx_id_opt {
        Some(stored_tx_id) => Some(i64_to_u64(stored_tx_id, "move_tx_id")?),
        None => None,
    };
    let meta = load_node_move_meta_conn(&tx, session_id_i64)?;

    let owned_by_tx = meta.as_ref().is_some_and(|node_meta| {
        node_meta.role == NodeRole::Destination && node_meta.active_tx_id == Some(tx_id)
    }) && (obs_move_tx_id.is_none() || obs_move_tx_id == Some(tx_id));

    if owned_by_tx {
        if move_state == MoveState::Active {
            return Err(SessionMoveError::CommitAlreadyDecided { tx_id });
        }
        if matches!(
            move_state,
            MoveState::PreparedInbound | MoveState::AbortedInbound
        ) {
            purge_session_child_rows_and_blobs_tx(&tx, session_id)?;
            let changed = tx
                .execute(
                    "UPDATE sessions
                     SET move_state = 'AbortedInbound', lease_valid = 0, move_tx_id = ?2
                     WHERE session_id = ?1
                       AND move_state IN ('PreparedInbound', 'AbortedInbound')
                       AND (move_tx_id = ?2 OR move_tx_id IS NULL)",
                    params![session_id_i64, tx_id_i64],
                )
                .map_err(sqlite_err)?;
            if changed != 1 {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
        }
    }

    tx.commit().map_err(sqlite_err)?;
    Ok(())
}

fn restore_source_after_abort(
    source: &SqliteSessionStore,
    session_id: SessionId,
    tx_id: u64,
    restored_writer: EngineId,
    restored_epoch: u64,
) -> Result<SessionHeader, SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let tx_id_i64 = u64_to_i64(tx_id, "move_tx_id")?;
    let mut conn = source.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_err)?;

    let row: Option<(String, i64, i64, i64, String, Option<i64>)> = tx
        .query_row(
            "SELECT header_json, revision, lease_epoch, lease_valid, move_state, move_tx_id
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((header_json, rev_i64, obs_epoch_i64, lease_valid, move_state_str, move_tx_id_opt)) =
        row
    else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };

    let obs_rev = i64_to_u64(rev_i64, "revision")?;
    let obs_epoch = i64_to_u64(obs_epoch_i64, "lease_epoch")?;
    let move_state = MoveState::from_db_str(&move_state_str)?;
    let obs_move_tx_id = match move_tx_id_opt {
        Some(stored_tx_id) => Some(i64_to_u64(stored_tx_id, "move_tx_id")?),
        None => None,
    };
    let meta_opt = load_node_move_meta_conn(&tx, session_id_i64)?;

    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = obs_rev;

    match move_state {
        MoveState::PreparingMove => {
            // Astra `C3`: Verify BOTH `sessions.move_tx_id` AND `session_move_node_state.active_tx_id`
            // match the exact `tx_id` being restored — NEVER clobber a newer prepared move!
            let meta_matches = meta_opt.as_ref().is_some_and(|meta| {
                meta.role == NodeRole::Source && meta.active_tx_id == Some(tx_id)
            });
            if obs_move_tx_id != Some(tx_id) || !meta_matches {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            if restored_epoch <= obs_epoch {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }

            header.lease_holder = restored_writer;
            header.lease_epoch = LeaseEpoch::new(restored_epoch);
            header.updated_at_unix_ms = now_unix_ms();
            let updated_header_json = serde_json::to_string(&header).map_err(|error| {
                SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
            })?;

            let changed = tx
                .execute(
                    "UPDATE sessions
                     SET header_json = ?1,
                         lease_holder = ?2,
                         lease_epoch = ?3,
                         lease_valid = 1,
                         move_state = 'Active',
                         move_tx_id = NULL
                     WHERE session_id = ?4
                       AND move_state = 'PreparingMove'
                       AND move_tx_id = ?5
                       AND lease_epoch = ?6",
                    params![
                        updated_header_json,
                        u64_to_i64(restored_writer.as_u64(), "lease_holder")?,
                        u64_to_i64(restored_epoch, "lease_epoch")?,
                        session_id_i64,
                        tx_id_i64,
                        obs_epoch_i64
                    ],
                )
                .map_err(sqlite_err)?;

            if changed != 1 {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }

            if let Some(meta) = meta_opt {
                upsert_node_move_meta_tx(
                    &tx,
                    session_id_i64,
                    meta.local_node_id,
                    NodeRole::Source,
                    None,
                    None,
                    meta.snapshot_revision,
                    &meta.snapshot_digest_hex,
                )?;
            }

            tx.commit().map_err(sqlite_err)?;
            Ok(header)
        }
        MoveState::Active => {
            if obs_move_tx_id.is_some() && obs_move_tx_id != Some(tx_id) {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            // Idempotent retry: `source` was already restored to `Active` with `lease_valid == 1`
            // and `obs_epoch >= restored_epoch`.
            if lease_valid == 1 && obs_epoch >= restored_epoch {
                if let Some(meta) = meta_opt {
                    if meta.active_tx_id == Some(tx_id) {
                        upsert_node_move_meta_tx(
                            &tx,
                            session_id_i64,
                            meta.local_node_id,
                            NodeRole::Source,
                            None,
                            None,
                            meta.snapshot_revision,
                            &meta.snapshot_digest_hex,
                        )?;
                    }
                }
                tx.commit().map_err(sqlite_err)?;
                return Ok(header);
            }

            if let Some(ref meta) = meta_opt {
                if meta.active_tx_id.is_some() && meta.active_tx_id != Some(tx_id) {
                    return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
                }
            }

            header.lease_holder = restored_writer;
            header.lease_epoch = LeaseEpoch::new(restored_epoch);
            header.updated_at_unix_ms = now_unix_ms();
            let updated_header_json = serde_json::to_string(&header).map_err(|error| {
                SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
            })?;

            let changed = tx
                .execute(
                    "UPDATE sessions
                     SET header_json = ?1,
                         lease_holder = ?2,
                         lease_epoch = ?3,
                         lease_valid = 1,
                         move_state = 'Active',
                         move_tx_id = NULL
                     WHERE session_id = ?4
                       AND move_state = 'Active'
                       AND move_tx_id IS NULL
                       AND lease_epoch = ?5",
                    params![
                        updated_header_json,
                        u64_to_i64(restored_writer.as_u64(), "lease_holder")?,
                        u64_to_i64(restored_epoch, "lease_epoch")?,
                        session_id_i64,
                        obs_epoch_i64
                    ],
                )
                .map_err(sqlite_err)?;
            if changed != 1 {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }

            if let Some(meta) = meta_opt {
                upsert_node_move_meta_tx(
                    &tx,
                    session_id_i64,
                    meta.local_node_id,
                    NodeRole::Source,
                    None,
                    None,
                    meta.snapshot_revision,
                    &meta.snapshot_digest_hex,
                )?;
            }

            tx.commit().map_err(sqlite_err)?;
            Ok(header)
        }
        _ => Err(SessionMoveError::Kernel(
            MoveKernelError::InvalidPhaseTransition,
        )),
    }
}

fn purge_session_child_rows_and_blobs_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let sess_scope = session_blob_scope(session_id);

    let mut scoped_refs: Vec<String> = Vec::new();
    {
        let mut stmt = tx
            .prepare("SELECT blob_ref FROM blob_scopes WHERE session_scope = ?1")
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sess_scope], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        for row in rows {
            scoped_refs.push(row.map_err(sqlite_err)?);
        }
    }

    tx.execute(
        "DELETE FROM canonical_transcript WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM execution_journal WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM injection_receipts WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM retention_outbox WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;

    tx.execute(
        "DELETE FROM blob_scopes WHERE session_scope = ?1",
        params![sess_scope],
    )
    .map_err(sqlite_err)?;

    for blob_ref in scoped_refs {
        let remaining: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM blob_scopes WHERE blob_ref = ?1",
                params![blob_ref],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        if remaining == 0 {
            tx.execute("DELETE FROM blobs WHERE blob_ref = ?1", params![blob_ref])
                .map_err(sqlite_err)?;
        }
    }

    Ok(())
}

fn purge_session_rows_tx(tx: &Transaction<'_>, session_id: SessionId) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    purge_session_child_rows_and_blobs_tx(tx, session_id)?;
    tx.execute(
        "DELETE FROM sessions WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

// ============================================================================
// Snapshot Export, Staging & Deterministic Canonical SHA-256 Digest
// ============================================================================

fn export_session_move_bundle_conn(
    conn: &Connection,
    session_id: SessionId,
    tx_id: u64,
    source_node_id: u64,
    dest_node_id: u64,
    source_pre_prepare_epoch: u64,
) -> Result<SessionMoveBundle, SessionMoveError> {
    let (
        header,
        title,
        transcript_arena,
        execution_journal,
        injection_receipts,
        retention_outbox,
        blobs,
    ) = read_authoritative_session_state_conn(conn, session_id)?;

    let digest = compute_canonical_snapshot_digest(
        SnapshotVersion::V2,
        &header,
        title.as_deref(),
        &transcript_arena,
        &execution_journal,
        &injection_receipts,
        &retention_outbox,
        &blobs,
    )?;
    let snapshot_digest_bytes = *digest.as_bytes();
    let snapshot_digest_hex = hex::encode(snapshot_digest_bytes);

    Ok(SessionMoveBundle {
        tx_id,
        source_node_id,
        dest_node_id,
        source_pre_prepare_epoch,
        header,
        title,
        transcript_arena,
        execution_journal,
        injection_receipts,
        retention_outbox,
        blobs,
        snapshot_digest_bytes,
        snapshot_digest_hex,
    })
}

fn compute_session_snapshot_from_conn(
    conn: &Connection,
    session_id: SessionId,
    version: SnapshotVersion,
) -> Result<(u64, PayloadDigest256), SessionMoveError> {
    let (
        header,
        title,
        transcript_arena,
        execution_journal,
        injection_receipts,
        retention_outbox,
        blobs,
    ) = read_authoritative_session_state_conn(conn, session_id)?;

    let digest = compute_canonical_snapshot_digest(
        version,
        &header,
        title.as_deref(),
        &transcript_arena,
        &execution_journal,
        &injection_receipts,
        &retention_outbox,
        &blobs,
    )?;
    Ok((header.revision, digest))
}

fn read_authoritative_session_state_conn(
    conn: &Connection,
    session_id: SessionId,
) -> Result<AuthoritativeSessionState, SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let session_row: Option<(String, Option<String>, i64)> = conn
        .query_row(
            "SELECT header_json, title, revision
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((header_json, title, revision_i64)) = session_row else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };
    let mut header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    header.revision = i64_to_u64(revision_i64, "revision")?;

    // 1. Canonical transcript arena rows.
    let transcript_arena = load_transcript_arena_conn(conn, session_id_i64)?;

    // 2. Complete execution journal rows ordered by `journal_seq ASC`.
    let mut execution_journal: Vec<JournalEntry> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT entry_json FROM execution_journal
                 WHERE session_id = ?1
                 ORDER BY journal_seq ASC, seq ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let entry: JournalEntry = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;
            execution_journal.push(entry);
        }
    }

    // 3. Complete injection receipts (ALL delivery states + erasure status) ordered deterministically.
    let mut injection_receipts: Vec<SessionMoveReceiptRecord> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT branch_id, receipt_json, erased, erased_at, provider_effect_id
                 FROM injection_receipts
                 WHERE session_id = ?1
                 ORDER BY branch_id ASC, ordering_key ASC, injection_id ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let (branch_i64, json, erased_int, erased_at_opt, effect_id_opt) =
                row.map_err(sqlite_err)?;
            let branch_id = BranchId::new(i64_to_u64(branch_i64, "branch_id")?);
            let receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            let erased_at_unix_ms = match erased_at_opt {
                Some(ts) => Some(i64_to_u64(ts, "erased_at")?),
                None => None,
            };
            let provider_effect_id = match effect_id_opt {
                Some(id) => Some(EffectId::new(i64_to_u64(id, "provider_effect_id")?)),
                None => None,
            };
            injection_receipts.push(SessionMoveReceiptRecord {
                branch_id,
                receipt,
                erased: erased_int != 0,
                erased_at_unix_ms,
                provider_effect_id,
            });
        }
    }

    // 4. Complete retention outbox rows ordered deterministically by `idempotency_key ASC`.
    let mut retention_outbox: Vec<RetentionRecord> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT record_json FROM retention_outbox
                 WHERE session_id = ?1
                 ORDER BY idempotency_key ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let record: RetentionRecord = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?;
            retention_outbox.push(record);
        }
    }

    // 5. Authorized content-addressed blobs for this session, verified against SHA-256!
    let sess_scope = session_blob_scope(session_id);
    let ctx_scope = context_blob_scope(&header.context_scope);
    let mut allowed_scopes: BTreeSet<String> = BTreeSet::new();
    allowed_scopes.insert(sess_scope.clone());
    allowed_scopes.insert(ctx_scope.clone());
    allowed_scopes.insert(UNSCOPED_BLOB_SCOPE.to_owned());

    let mut candidate_blob_refs: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT blob_ref FROM blob_scopes
                 WHERE session_scope = ?1
                 ORDER BY blob_ref ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sess_scope], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        for row in rows {
            candidate_blob_refs.insert(row.map_err(sqlite_err)?);
        }
    }
    if matches!(
        &header.context_scope,
        ExecutionContextScope::Session {
            session_id: sid,
            ..
        } if *sid == session_id
    ) {
        let mut stmt = conn
            .prepare(
                "SELECT blob_ref FROM blob_scopes
                 WHERE session_scope = ?1
                 ORDER BY blob_ref ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![ctx_scope], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        for row in rows {
            candidate_blob_refs.insert(row.map_err(sqlite_err)?);
        }
    }
    for rec in &injection_receipts {
        if !rec.erased {
            candidate_blob_refs.insert(rec.receipt.rendered_content_ref.as_str().to_owned());
        }
    }
    for row in &transcript_arena {
        collect_message_blob_refs(&row.message, &mut candidate_blob_refs);
    }
    for ret in &retention_outbox {
        candidate_blob_refs.insert(ret.payload_ref.as_str().to_owned());
    }

    let mut blobs: Vec<SessionMoveBlob> = Vec::new();
    for blob_ref_str in candidate_blob_refs {
        let blob_row: Option<(String, Vec<u8>)> = conn
            .query_row(
                "SELECT sha256_hex, bytes FROM blobs WHERE blob_ref = ?1",
                params![blob_ref_str],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let Some((sha256_hex, bytes)) = blob_row else {
            continue;
        };

        let mut matched_scopes: Vec<String> = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT session_scope FROM blob_scopes
                     WHERE blob_ref = ?1
                     ORDER BY session_scope ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![blob_ref_str], |row| row.get::<_, String>(0))
                .map_err(sqlite_err)?;
            for row in rows {
                let scope = row.map_err(sqlite_err)?;
                if allowed_scopes.contains(&scope) {
                    matched_scopes.push(scope);
                }
            }
        }
        if matched_scopes.is_empty() {
            continue;
        }

        let digest = ContentDigest::from_hex(&sha256_hex).map_err(SdkError::from)?;
        let Ok((canonical_ref, computed_hex)) = verify_digest_and_blob_ref(&digest, &bytes) else {
            let actual = hex::encode(Sha256::digest(&bytes));
            return Err(SessionMoveError::DigestMismatch {
                context: format!("stored blob `{blob_ref_str}`"),
                expected: sha256_hex,
                actual,
            });
        };
        if canonical_ref.as_str() != blob_ref_str {
            return Err(SessionMoveError::DigestMismatch {
                context: format!("blob_ref `{blob_ref_str}`"),
                expected: blob_ref_str,
                actual: canonical_ref.as_str().to_owned(),
            });
        }

        blobs.push(SessionMoveBlob {
            blob_ref: canonical_ref,
            sha256_hex: computed_hex,
            scopes: matched_scopes,
            bytes,
        });
    }

    // Confirm every non-erased injection receipt's frozen content blob is present & verified.
    let exported_set: HashSet<&str> = blobs.iter().map(|blob| blob.blob_ref.as_str()).collect();
    for rec in &injection_receipts {
        if !rec.erased && !exported_set.contains(rec.receipt.rendered_content_ref.as_str()) {
            return Err(SessionMoveError::InvalidBundle(format!(
                "missing or unauthorized frozen content blob `{}` for receipt `{}`",
                rec.receipt.rendered_content_ref, rec.receipt.injection_id
            )));
        }
    }
    // Confirm every non-deleted retention outbox record's payload blob is present & verified (Astra `H13`).
    for ret in &retention_outbox {
        if ret.status != RetentionStatus::Deleted
            && !exported_set.contains(ret.payload_ref.as_str())
        {
            return Err(SessionMoveError::InvalidBundle(format!(
                "missing or unauthorized retention payload blob `{}` for retention record `{}`",
                ret.payload_ref, ret.idempotency_key
            )));
        }
    }

    Ok((
        header,
        title,
        transcript_arena,
        execution_journal,
        injection_receipts,
        retention_outbox,
        blobs,
    ))
}

fn stage_transcript_arena_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    arena_rows: &[TranscriptArenaRow],
) -> Result<(), SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let max_existing_seq: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM canonical_transcript",
            [],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;

    let preserve_exact_seq = match arena_rows.first() {
        Some(first) => u64_to_i64(first.seq, "seq")? > max_existing_seq,
        None => true,
    };

    let mut prev_seq: Option<u64> = None;
    let mut seq_remap: HashMap<u64, i64> = HashMap::with_capacity(arena_rows.len());

    for row in arena_rows {
        if row.seq == 0 || row.entry_id == 0 || row.branch_id.as_u64() == 0 {
            return Err(SessionMoveError::InvalidBundle(
                "transcript arena seq, entry_id, and branch_id must be >= 1".to_owned(),
            ));
        }
        if let Some(prev) = prev_seq {
            if row.seq <= prev {
                return Err(SessionMoveError::InvalidBundle(format!(
                    "transcript arena rows must have strictly increasing seq ({prev} >= {})",
                    row.seq
                )));
            }
        }
        prev_seq = Some(row.seq);

        if let Some(ps) = row.parent_seq {
            if ps >= row.seq || !seq_remap.contains_key(&ps) {
                return Err(SessionMoveError::InvalidBundle(format!(
                    "invalid parent_seq {ps} for transcript seq {}",
                    row.seq
                )));
            }
        }
        if let Some(pe) = row.parent_entry_id {
            if pe >= row.entry_id {
                return Err(SessionMoveError::InvalidBundle(format!(
                    "invalid parent_entry_id {pe} >= entry_id {}",
                    row.entry_id
                )));
            }
        }

        let branch_i64 = u64_to_i64(row.branch_id.as_u64(), "branch_id")?;
        let entry_i64 = u64_to_i64(row.entry_id, "entry_id")?;
        let parent_entry_i64 = match row.parent_entry_id {
            Some(pe) => Some(u64_to_i64(pe, "parent_entry_id")?),
            None => None,
        };
        let created_i64 = u64_to_i64(row.created_at_unix_ms, "created_at_unix_ms")?;
        let msg_json = serde_json::to_string(&row.message).map_err(|error| {
            SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
        })?;

        if preserve_exact_seq {
            let seq_i64 = u64_to_i64(row.seq, "seq")?;
            let parent_seq_i64 = match row.parent_seq {
                Some(ps) => Some(u64_to_i64(ps, "parent_seq")?),
                None => None,
            };
            tx.execute(
                "INSERT INTO canonical_transcript
                    (seq, session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    seq_i64,
                    session_id_i64,
                    branch_i64,
                    entry_i64,
                    parent_seq_i64,
                    parent_entry_i64,
                    msg_json,
                    created_i64
                ],
            )
            .map_err(sqlite_err)?;
            seq_remap.insert(row.seq, seq_i64);
        } else {
            let parent_seq_i64 = match row.parent_seq {
                Some(ps) => Some(*seq_remap.get(&ps).ok_or_else(|| {
                    SessionMoveError::InvalidBundle(format!("missing remapped parent_seq {ps}"))
                })?),
                None => None,
            };
            tx.execute(
                "INSERT INTO canonical_transcript
                    (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    session_id_i64,
                    branch_i64,
                    entry_i64,
                    parent_seq_i64,
                    parent_entry_i64,
                    msg_json,
                    created_i64
                ],
            )
            .map_err(sqlite_err)?;
            let assigned = tx.last_insert_rowid();
            seq_remap.insert(row.seq, assigned);
        }
    }

    Ok(())
}

fn stage_execution_journal_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    entries: &[JournalEntry],
) -> Result<(), SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    for entry in entries {
        if entry.session_id != session_id || entry.journal_seq == 0 {
            return Err(SessionMoveError::InvalidBundle(format!(
                "invalid journal entry for session {session_id} (seq={})",
                entry.journal_seq
            )));
        }
        let branch_i64 = u64_to_i64(entry.branch_id.as_u64(), "branch_id")?;
        let jseq_i64 = u64_to_i64(entry.journal_seq, "journal_seq")?;
        let effect_i64 = match entry.effect_id {
            Some(eid) => Some(u64_to_i64(eid.as_u64(), "effect_id")?),
            None => None,
        };
        let lcid_i64 = match entry.logical_call_id {
            Some(lcid) => Some(u64_to_i64(lcid.as_u64(), "logical_call_id")?),
            None => None,
        };
        let created_i64 = u64_to_i64(entry.recorded_at_unix_ms, "recorded_at_unix_ms")?;
        let entry_json = serde_json::to_string(entry).map_err(|error| {
            SdkError::Internal(format!("failed to serialize JournalEntry: {error}"))
        })?;

        tx.execute(
            "INSERT INTO execution_journal
                (session_id, branch_id, journal_seq, entry_json, effect_id, logical_call_id, lifecycle_state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                session_id_i64,
                branch_i64,
                jseq_i64,
                entry_json,
                effect_i64,
                lcid_i64,
                lifecycle_state_to_db(entry.state),
                created_i64
            ],
        )
        .map_err(sqlite_err)?;
    }
    Ok(())
}

fn stage_injection_receipts_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    receipts: &[SessionMoveReceiptRecord],
) -> Result<(), SessionMoveError> {
    for rec in receipts {
        rec.receipt
            .validate_delivery_invariants()
            .map_err(SdkError::from)?;
        if !rec.erased {
            verify_blob_persisted_tx(
                tx,
                &rec.receipt.rendered_content_ref,
                rec.receipt.rendered_content_digest.as_hex(),
            )?;
        }
        let receipt_json = serde_json::to_string(&rec.receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;
        insert_injection_receipt_for_effect_tx(
            tx,
            session_id,
            rec.branch_id,
            &rec.receipt,
            &receipt_json,
            rec.provider_effect_id,
        )?;
        if rec.erased {
            let erased_at_i64 = match rec.erased_at_unix_ms {
                Some(ts) => Some(u64_to_i64(ts, "erased_at_unix_ms")?),
                None => None,
            };
            tx.execute(
                "UPDATE injection_receipts
                 SET erased = 1, erased_at = ?1
                 WHERE injection_id = ?2",
                params![erased_at_i64, rec.receipt.injection_id],
            )
            .map_err(sqlite_err)?;
        }
    }
    Ok(())
}

fn stage_retention_outbox_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    records: &[RetentionRecord],
) -> Result<(), SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    for record in records {
        if record.session_id != session_id {
            return Err(SessionMoveError::InvalidBundle(format!(
                "retention record `{}` session_id {} does not match bundle session {session_id}",
                record.idempotency_key, record.session_id
            )));
        }
        if record.status == RetentionStatus::BackendAcknowledged
            && record.acknowledged_at_unix_ms.is_none()
        {
            return Err(SessionMoveError::InvalidBundle(format!(
                "retention record `{}` is BackendAcknowledged without acknowledged_at_unix_ms",
                record.idempotency_key
            )));
        }
        if record.status != RetentionStatus::Deleted {
            let expected_hex = sha256_hex_from_blob_ref(&record.payload_ref)?;
            verify_blob_persisted_tx(tx, &record.payload_ref, &expected_hex)?;
        }
        let branch_i64 = u64_to_i64(record.branch_id.as_u64(), "branch_id")?;
        let created_i64 = u64_to_i64(record.created_at_unix_ms, "created_at_unix_ms")?;
        let acked_i64 = match record.acknowledged_at_unix_ms {
            Some(ts) => Some(u64_to_i64(ts, "acknowledged_at_unix_ms")?),
            None => None,
        };
        let record_json = serde_json::to_string(record).map_err(|error| {
            SdkError::Internal(format!("failed to serialize RetentionRecord: {error}"))
        })?;

        tx.execute(
            "INSERT INTO retention_outbox
                (idempotency_key, session_id, branch_id, module_id, record_json, status, created_at, acked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                record.idempotency_key.as_str(),
                session_id_i64,
                branch_i64,
                record.module_id.as_str(),
                record_json,
                retention_status_to_db(record.status),
                created_i64,
                acked_i64
            ],
        )
        .map_err(sqlite_err)?;
    }
    Ok(())
}

fn verify_bundle_blob_integrity(
    blob: &SessionMoveBlob,
    sess_scope: &str,
    ctx_scope: &str,
) -> Result<(), SessionMoveError> {
    if blob.scopes.is_empty() {
        return Err(SessionMoveError::InvalidBundle(format!(
            "blob `{}` has empty scopes list",
            blob.blob_ref
        )));
    }
    for scope in &blob.scopes {
        if scope != sess_scope && scope != ctx_scope && scope != UNSCOPED_BLOB_SCOPE {
            return Err(SessionMoveError::InvalidBundle(format!(
                "blob `{}` carries unauthorized scope `{scope}`",
                blob.blob_ref
            )));
        }
    }

    let actual_hex = hex::encode(Sha256::digest(&blob.bytes));
    if actual_hex != blob.sha256_hex {
        return Err(SessionMoveError::DigestMismatch {
            context: format!("bundle blob `{}` bytes", blob.blob_ref),
            expected: blob.sha256_hex.clone(),
            actual: actual_hex,
        });
    }
    let digest = ContentDigest::from_hex(&blob.sha256_hex).map_err(|_| {
        SessionMoveError::DigestMismatch {
            context: format!("bundle blob `{}` hex format", blob.blob_ref),
            expected: "64 lowercase hex chars".to_owned(),
            actual: blob.sha256_hex.clone(),
        }
    })?;
    let (canonical_ref, _) = verify_digest_and_blob_ref(&digest, &blob.bytes)?;
    if canonical_ref != blob.blob_ref {
        return Err(SessionMoveError::DigestMismatch {
            context: format!("bundle blob_ref `{}`", blob.blob_ref),
            expected: canonical_ref.as_str().to_owned(),
            actual: blob.blob_ref.as_str().to_owned(),
        });
    }
    Ok(())
}

fn parse_and_verify_declared_bundle_digest(
    bundle: &SessionMoveBundle,
) -> Result<PayloadDigest256, SessionMoveError> {
    let hex_bytes = decode_digest_hex_32(&bundle.snapshot_digest_hex)?;
    if hex_bytes != bundle.snapshot_digest_bytes {
        return Err(SessionMoveError::DigestMismatch {
            context: "bundle snapshot_digest_bytes vs snapshot_digest_hex".to_owned(),
            expected: hex::encode(bundle.snapshot_digest_bytes),
            actual: bundle.snapshot_digest_hex.clone(),
        });
    }
    Ok(PayloadDigest256::new(bundle.snapshot_digest_bytes))
}

fn decode_digest_hex_32(hex_str: &str) -> Result<[u8; 32], SessionMoveError> {
    let raw = hex::decode(hex_str).map_err(|error| {
        SessionMoveError::InvalidBundle(format!("invalid 64-char SHA-256 hex `{hex_str}`: {error}"))
    })?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| {
        SessionMoveError::InvalidBundle(format!(
            "invalid SHA-256 digest length in `{hex_str}`: expected 32 bytes"
        ))
    })?;
    Ok(arr)
}

/// Compute a deterministic, domain-separated 256-bit SHA-256 digest over the complete logical
/// session snapshot (invariant to per-node lease holder/epoch mutations and physical SQLite
/// rowid offsets when importing alongside existing sessions).
#[expect(
    clippy::too_many_arguments,
    reason = "each argument after the version is one part of the session snapshot"
)]
fn compute_canonical_snapshot_digest(
    version: SnapshotVersion,
    header: &SessionHeader,
    title: Option<&str>,
    transcript_arena: &[TranscriptArenaRow],
    execution_journal: &[JournalEntry],
    injection_receipts: &[SessionMoveReceiptRecord],
    retention_outbox: &[RetentionRecord],
    blobs: &[SessionMoveBlob],
) -> Result<PayloadDigest256, SessionMoveError> {
    let mut hasher = Sha256::new();
    hasher.update(match version {
        SnapshotVersion::V1 => SNAPSHOT_DOMAIN_V1,
        SnapshotVersion::V2 => SESSION_MOVE_SNAPSHOT_DOMAIN,
    });

    // 1. Authoritative logical session metadata (excluding volatile per-node lease fields).
    hash_u64(&mut hasher, header.session_id.as_u64());
    hash_u64(&mut hasher, header.active_branch_id.as_u64());
    hash_u64(&mut hasher, header.revision);
    hash_canonical_value(
        &mut hasher,
        &serde_json::to_value(&header.context_scope).map_err(|error| json_err(&error))?,
    );
    hash_bytes(&mut hasher, header.schema_version.to_string().as_bytes());
    hash_u64(&mut hasher, header.created_at_unix_ms);
    match title {
        Some(text) => {
            hasher.update([1u8]);
            hash_bytes(&mut hasher, text.as_bytes());
        }
        None => hasher.update([0u8]),
    }

    // 2. Canonical transcript arena DAG (using session-relative ordinal parent index + full payload).
    let mut seq_to_ordinal: HashMap<u64, u64> = HashMap::with_capacity(transcript_arena.len());
    hash_u64(&mut hasher, transcript_arena.len() as u64);
    for (idx, row) in transcript_arena.iter().enumerate() {
        let ordinal = idx as u64;
        let parent_ordinal = match row.parent_seq {
            Some(ps) => Some(*seq_to_ordinal.get(&ps).ok_or_else(|| {
                SessionMoveError::InvalidBundle(format!(
                    "arena row seq {} references unknown/non-preceding parent_seq {ps}",
                    row.seq
                ))
            })?),
            None => None,
        };
        seq_to_ordinal.insert(row.seq, ordinal);

        hash_u64(&mut hasher, ordinal);
        hash_opt_u64(&mut hasher, parent_ordinal);
        hash_u64(&mut hasher, row.branch_id.as_u64());
        hash_u64(&mut hasher, row.entry_id);
        hash_opt_u64(&mut hasher, row.parent_entry_id);
        hash_u64(&mut hasher, row.created_at_unix_ms);
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(&row.message).map_err(|error| json_err(&error))?,
        );
    }

    // 3. Execution journal rows (sorted by `journal_seq ASC`).
    let mut sorted_journal: Vec<&JournalEntry> = execution_journal.iter().collect();
    sorted_journal.sort_by_key(|entry| entry.journal_seq);
    hash_u64(&mut hasher, sorted_journal.len() as u64);
    for entry in sorted_journal {
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(entry).map_err(|error| json_err(&error))?,
        );
    }

    // 4. Injection receipts (sorted by `(branch_id, ordering_key, injection_id)`).
    let mut sorted_receipts: Vec<&SessionMoveReceiptRecord> = injection_receipts.iter().collect();
    sorted_receipts.sort_by(|left, right| {
        left.branch_id
            .as_u64()
            .cmp(&right.branch_id.as_u64())
            .then_with(|| left.receipt.ordering_key.cmp(&right.receipt.ordering_key))
            .then_with(|| left.receipt.injection_id.cmp(&right.receipt.injection_id))
    });
    hash_u64(&mut hasher, sorted_receipts.len() as u64);
    for rec in sorted_receipts {
        hash_u64(&mut hasher, rec.branch_id.as_u64());
        hasher.update([u8::from(rec.erased)]);
        hash_opt_u64(&mut hasher, rec.erased_at_unix_ms);
        if version == SnapshotVersion::V2 {
            hash_opt_u64(&mut hasher, rec.provider_effect_id.map(EffectId::as_u64));
        }
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(&rec.receipt).map_err(|error| json_err(&error))?,
        );
    }

    // 5. Retention outbox records (sorted by `idempotency_key`).
    let mut sorted_retention: Vec<&RetentionRecord> = retention_outbox.iter().collect();
    sorted_retention.sort_by(|left, right| {
        left.idempotency_key
            .as_str()
            .cmp(right.idempotency_key.as_str())
    });
    hash_u64(&mut hasher, sorted_retention.len() as u64);
    for rec in sorted_retention {
        hash_canonical_value(
            &mut hasher,
            &serde_json::to_value(rec).map_err(|error| json_err(&error))?,
        );
    }

    // 6. Content-addressed scoped blobs (sorted by `blob_ref`, hashing both metadata and raw bytes).
    let mut sorted_blobs: Vec<&SessionMoveBlob> = blobs.iter().collect();
    sorted_blobs.sort_by(|left, right| left.blob_ref.as_str().cmp(right.blob_ref.as_str()));
    hash_u64(&mut hasher, sorted_blobs.len() as u64);
    for blob in sorted_blobs {
        hash_bytes(&mut hasher, blob.blob_ref.as_str().as_bytes());
        hash_bytes(&mut hasher, blob.sha256_hex.as_bytes());
        let mut scopes: Vec<&str> = blob.scopes.iter().map(String::as_str).collect();
        scopes.sort_unstable();
        scopes.dedup();
        hash_u64(&mut hasher, scopes.len() as u64);
        for scope in scopes {
            hash_bytes(&mut hasher, scope.as_bytes());
        }
        hash_bytes(&mut hasher, &blob.bytes);
    }

    let digest_arr: [u8; 32] = hasher.finalize().into();
    Ok(PayloadDigest256::new(digest_arr))
}

fn json_err(err: &serde_json::Error) -> SessionMoveError {
    SessionMoveError::Storage(SdkError::Internal(format!(
        "canonical snapshot JSON serialization failed: {err}"
    )))
}

fn hash_u64(hasher: &mut Sha256, val: u64) {
    hasher.update(val.to_be_bytes());
}

fn hash_opt_u64(hasher: &mut Sha256, val: Option<u64>) {
    match val {
        Some(number) => {
            hasher.update([1u8]);
            hash_u64(hasher, number);
        }
        None => hasher.update([0u8]),
    }
}

fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hash_u64(hasher, bytes.len() as u64);
    hasher.update(bytes);
}

fn hash_canonical_value(hasher: &mut Sha256, val: &Value) {
    match val {
        Value::Null => hasher.update([0x00]),
        Value::Bool(false) => hasher.update([0x01]),
        Value::Bool(true) => hasher.update([0x02]),
        Value::Number(n) => {
            hasher.update([0x03]);
            hash_bytes(hasher, n.to_string().as_bytes());
        }
        Value::String(text) => {
            hasher.update([0x04]);
            hash_bytes(hasher, text.as_bytes());
        }
        Value::Array(arr) => {
            hasher.update([0x05]);
            hash_u64(hasher, arr.len() as u64);
            for item in arr {
                hash_canonical_value(hasher, item);
            }
        }
        Value::Object(map) => {
            hasher.update([0x06]);
            let sorted: BTreeMap<&str, &Value> = map
                .iter()
                .map(|(key, value)| (key.as_str(), value))
                .collect();
            hash_u64(hasher, sorted.len() as u64);
            for (key, value) in sorted {
                hash_bytes(hasher, key.as_bytes());
                hash_canonical_value(hasher, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::{ArtifactDigest, DeliveryState, PromptRegion};
    use semver::Version;

    use super::*;
    use crate::schema::blob_ref_for_digest;

    const TX_ID: MoveTxId = MoveTxId::new(1);
    const SOURCE_NODE: NodeId = NodeId::new(1);
    const DEST_NODE: NodeId = NodeId::new(2);
    const SESSION: SessionId = SessionId::new(7);
    const EFFECT: EffectId = EffectId::new(5);
    const SOURCE_WRITER: EngineId = EngineId::new(11);
    const DEST_WRITER: EngineId = EngineId::new(22);

    struct OldMove {
        coordinator: TwoPhaseMoveCoordinator,
        source: SqliteSessionStore,
        dest: SqliteSessionStore,
        bundle: SessionMoveBundle,
    }

    fn overwrite_recorded_digest(store: &SqliteSessionStore, digest_hex: &str) {
        let changed = store
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE session_move_node_state SET snapshot_digest_hex = ?1",
                params![digest_hex],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    impl OldMove {
        /// A move that a build with version 1 digests prepared on the source and registered as
        /// `Pending`. The session has one receipt that is bound to [`EFFECT`].
        fn prepared_on_source() -> Self {
            let branch_id = BranchId::new(1);
            let epoch = LeaseEpoch::new(1);
            let context_scope = ExecutionContextScope::Session {
                session_id: SESSION,
                branch_id,
            };
            let source = SqliteSessionStore::open_in_memory().unwrap();
            source
                .create_session(
                    SessionHeader {
                        session_id: SESSION,
                        active_branch_id: branch_id,
                        revision: 0,
                        lease_holder: SOURCE_WRITER,
                        lease_epoch: epoch,
                        context_scope: context_scope.clone(),
                        schema_version: Version::new(0, 1, 0),
                        created_at_unix_ms: 1_700_100_000_000,
                        updated_at_unix_ms: 1_700_100_000_000,
                    },
                    SOURCE_WRITER,
                    epoch,
                )
                .unwrap();
            let content = b"remembered";
            let digest = ContentDigest::sha256_of(content);
            source
                .store_frozen_receipt_for_effect(
                    &StorageFence {
                        session_id: SESSION,
                        branch_id,
                        writer_id: SOURCE_WRITER,
                        expected_rev: 0,
                        expected_lease_epoch: epoch,
                    },
                    &InjectionReceipt {
                        injection_id: "inj-old".to_owned(),
                        module_digest: ArtifactDigest::sha256_of(b"module"),
                        config_digest: ContentDigest::sha256_of(b"config"),
                        renderer_version: Version::new(0, 1, 0),
                        placement: PromptRegion::SessionStartMemory,
                        ordering_key: "02:0:oms-memory-local:inj-old".to_owned(),
                        rendered_content_ref: blob_ref_for_digest(&digest).unwrap(),
                        rendered_content_digest: digest,
                        visibility_scope: context_scope,
                        delivery_state: DeliveryState::Frozen,
                        delivered_at_unix_ms: None,
                    },
                    content,
                    Some(EFFECT),
                )
                .unwrap();

            let mut prepared =
                prepare_source_move_out(&source, TX_ID, SESSION, SOURCE_NODE, DEST_NODE).unwrap();
            for record in &mut prepared.bundle.injection_receipts {
                record.provider_effect_id = None;
            }
            let v1_digest = prepared.bundle.compute_digest(SnapshotVersion::V1).unwrap();
            let v1_hex = hex::encode(v1_digest.as_bytes());
            prepared.bundle.snapshot_digest_bytes = *v1_digest.as_bytes();
            prepared.bundle.snapshot_digest_hex.clone_from(&v1_hex);
            prepared.snapshot_digest_bytes = *v1_digest.as_bytes();
            prepared.snapshot_digest_hex.clone_from(&v1_hex);
            overwrite_recorded_digest(&source, &v1_hex);

            let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
            coordinator.register_pending_move(&prepared).unwrap();
            Self {
                coordinator,
                source,
                dest: SqliteSessionStore::open_in_memory().unwrap(),
                bundle: prepared.bundle,
            }
        }

        /// Stage the rows on the destination as the older build did.
        fn stage_on_dest(&self) {
            let mut bundle = self.bundle.clone();
            let digest = bundle.compute_canonical_digest().unwrap();
            bundle.snapshot_digest_bytes = *digest.as_bytes();
            bundle.snapshot_digest_hex = hex::encode(digest.as_bytes());
            prepare_dest_move_in(&self.dest, TX_ID, &bundle).unwrap();
            overwrite_recorded_digest(&self.dest, &self.bundle.snapshot_digest_hex);
        }
    }

    #[test]
    fn move_prepared_by_older_build_fails_closed_and_can_be_aborted() {
        let old = OldMove::prepared_on_source();

        let error = prepare_source_move_out(&old.source, TX_ID, SESSION, SOURCE_NODE, DEST_NODE)
            .unwrap_err();
        assert!(matches!(error, SessionMoveError::OutdatedSnapshot(SESSION)));
        assert!(error.to_string().contains("older version of OMS"));

        assert!(matches!(
            prepare_dest_move_in(&old.dest, TX_ID, &old.bundle),
            Err(SessionMoveError::OutdatedSnapshot(SESSION))
        ));
        assert!(matches!(
            old.dest.move_state(SESSION),
            Err(SdkError::NotFound(_))
        ));

        old.stage_on_dest();
        assert!(matches!(
            prepare_dest_move_in(&old.dest, TX_ID, &old.bundle),
            Err(SessionMoveError::OutdatedSnapshot(SESSION))
        ));
        assert!(matches!(
            old.coordinator.record_commit_decision(
                &old.source,
                &old.dest,
                TX_ID,
                SESSION,
                DEST_WRITER
            ),
            Err(SessionMoveError::OutdatedSnapshot(SESSION))
        ));

        abort_two_phase_move(
            &old.coordinator,
            &old.source,
            &old.dest,
            TX_ID,
            SOURCE_WRITER,
        )
        .unwrap();
        assert_eq!(old.source.move_state(SESSION).unwrap(), MoveState::Active);

        execute_two_phase_session_move(
            &old.coordinator,
            &old.source,
            &old.dest,
            MoveTxId::new(2),
            SESSION,
            SOURCE_NODE,
            DEST_NODE,
            DEST_WRITER,
        )
        .unwrap();
        assert_eq!(
            old.dest
                .load_receipts_for_effect(SESSION, EFFECT)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn commit_decided_by_older_build_rolls_forward() {
        let old = OldMove::prepared_on_source();
        old.stage_on_dest();
        old.coordinator
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE move_2pc_transactions SET decision = 'Commit', new_dest_writer = ?1",
                params![DEST_WRITER.as_u64()],
            )
            .unwrap();

        let outcome = recover_two_phase_session_move(
            &old.coordinator,
            &old.source,
            &old.dest,
            TX_ID,
            SOURCE_WRITER,
        )
        .unwrap();

        assert!(matches!(
            outcome,
            MoveRecoveryOutcome::RolledForwardCommit(_)
        ));
        assert_eq!(old.source.move_state(SESSION).unwrap(), MoveState::MovedOut);
        assert_eq!(old.dest.move_state(SESSION).unwrap(), MoveState::Active);
    }
}
