//! The coordinator database, which records the decision of each move.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use oms_contracts::{ContractError, EngineId, SessionId};
use oms_move_kernel::{
    CoordinatorDecision, DestNodeState, LeaseEpoch as KernelLeaseEpoch, Move2pcMachine,
    MoveKernelError, MoveTxId, NodeId, NodeMoveMode, PayloadDigest256, SessionRev, SourceNodeState,
    WriterId,
};
use oms_sdk::SdkError;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};

use super::{
    bundle::{PreparedSourceMove, decode_digest_hex_32},
    error::SessionMoveError,
    kernel_view::{build_committed_machine_view, build_pending_p1_machine, ensure_machine_inv},
    node_state::{NodeRole, inspect_node_session_state},
    snapshot::has_outdated_snapshot_digest,
};
use crate::{
    schema::{MoveState, configure_pragmas, i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64},
    store::{SqliteSessionStore, harden_sqlite_db_files, prepare_private_sqlite_path},
};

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

    pub(super) fn lock_conn(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Connection>, SessionMoveError> {
        self.conn.lock().map_err(|_| {
            SessionMoveError::Storage(SdkError::Internal(
                "coordinator sqlite connection mutex poisoned".to_owned(),
            ))
        })
    }

    /// Atomically allocate `MAX(tx_id) + 1` and persist a `Reserved` coordinator transaction row
    /// inside a single `BEGIN IMMEDIATE` transaction BEFORE participant preparation.
    ///
    /// Eliminates race conditions between concurrent move callers probing for free transaction IDs.
    /// Crashes after reservation and before participant preparation are cleanly abortable via
    /// [`recover_two_phase_session_move`] or [`abort_two_phase_move`].
    ///
    /// [`recover_two_phase_session_move`]: super::recover_two_phase_session_move
    /// [`abort_two_phase_move`]: super::abort_two_phase_move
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
        insert_reserved_tx(
            &tx,
            allocated_tx_id,
            session_id,
            source_node_id,
            dest_node_id,
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok(MoveTxId::new(allocated_tx_id))
    }

    /// Make sure that `tx_id` stands for this move, and reserve it if it is new.
    ///
    /// Fails if the ID belongs to a move of another session or between other nodes, or if the move
    /// was aborted. `source_is_frozen` tells whether the source is still frozen by this move. If
    /// not, a committed move is over, and its ID cannot move a session that came back.
    pub(super) fn claim_move_tx(
        &self,
        tx_id: MoveTxId,
        session_id: SessionId,
        source_node_id: NodeId,
        dest_node_id: NodeId,
        source_is_frozen: bool,
    ) -> Result<(), SessionMoveError> {
        if tx_id.as_u64() == 0 {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        if source_node_id.as_u64() == 0 || dest_node_id.as_u64() == 0 {
            return Err(SessionMoveError::InvalidBundle(
                "source_node_id and dest_node_id must be >= 1".to_owned(),
            ));
        }
        if source_node_id == dest_node_id {
            return Err(SessionMoveError::Kernel(
                MoveKernelError::DistinctNodesRequired,
            ));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        if let Some(max_committed) = load_max_committed_tx_for_session_conn(&tx, session_id)? {
            if max_committed.as_u64() > tx_id.as_u64() {
                return Err(SessionMoveError::CommitAlreadyDecided {
                    tx_id: tx_id.as_u64(),
                });
            }
        }
        match load_coordinator_tx_conn(&tx, tx_id.as_u64())? {
            Some(existing)
                if existing.session_id != session_id
                    || existing.source_node_id != source_node_id.as_u64()
                    || existing.dest_node_id != dest_node_id.as_u64() =>
            {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            Some(existing) if existing.decision == CoordinatorDecision::Abort => {
                return Err(SessionMoveError::AbortAlreadyDecided {
                    tx_id: tx_id.as_u64(),
                });
            }
            Some(existing)
                if existing.decision == CoordinatorDecision::Commit && !source_is_frozen =>
            {
                return Err(SessionMoveError::CommitAlreadyDecided {
                    tx_id: tx_id.as_u64(),
                });
            }
            Some(_) => {}
            None => insert_reserved_tx(
                &tx,
                tx_id.as_u64(),
                session_id,
                source_node_id,
                dest_node_id,
            )?,
        }
        tx.commit().map_err(sqlite_err)?;
        Ok(())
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

    /// Reject preparing `dest` for `tx_id` if the coordinator already recorded a terminal
    /// decision (`Commit` or `Abort`) for `tx_id` or a committed transaction with `tx >= tx_id`
    /// for `session_id`.
    pub(super) fn validate_tx_for_dest_prepare(
        &self,
        tx_id: MoveTxId,
        session_id: SessionId,
    ) -> Result<(), SessionMoveError> {
        if tx_id.as_u64() == 0 {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }
        let conn = self.lock_conn()?;
        if let Some(existing) = load_coordinator_tx_conn(&conn, tx_id.as_u64())? {
            if existing.session_id != session_id {
                return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
            }
            match existing.decision {
                CoordinatorDecision::Commit => {
                    return Err(SessionMoveError::CommitAlreadyDecided {
                        tx_id: tx_id.as_u64(),
                    });
                }
                CoordinatorDecision::Abort => {
                    return Err(SessionMoveError::AbortAlreadyDecided {
                        tx_id: tx_id.as_u64(),
                    });
                }
                CoordinatorDecision::Pending => {}
            }
        }
        if let Some(max_committed) = load_max_committed_tx_for_session_conn(&conn, session_id)? {
            if tx_id.as_u64() <= max_committed.as_u64() {
                return Err(SessionMoveError::CommitAlreadyDecided {
                    tx_id: tx_id.as_u64(),
                });
            }
        }
        Ok(())
    }

    /// Reject committing or finalizing `tx_id` if a strictly newer transaction has already
    /// committed for `session_id`.
    pub(super) fn ensure_not_superseded_by_newer_commit(
        &self,
        tx_id: MoveTxId,
        session_id: SessionId,
    ) -> Result<(), SessionMoveError> {
        let conn = self.lock_conn()?;
        if let Some(max_committed) = load_max_committed_tx_for_session_conn(&conn, session_id)? {
            if max_committed.as_u64() > tx_id.as_u64() {
                return Err(SessionMoveError::CommitAlreadyDecided {
                    tx_id: tx_id.as_u64(),
                });
            }
        }
        Ok(())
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
    /// `prepare_source_move_out`. Fails if the move was aborted.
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

            if existing.decision == CoordinatorDecision::Abort {
                return Err(SessionMoveError::AbortAlreadyDecided {
                    tx_id: prepared_source.tx_id,
                });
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

        if let Some(max_committed) = load_max_committed_tx_for_session_conn(&tx, session_id)? {
            if max_committed.as_u64() > tx_id.as_u64() {
                return Err(SessionMoveError::CommitAlreadyDecided {
                    tx_id: tx_id.as_u64(),
                });
            }
        }

        let registered_nodes =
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
                        if dst_obs
                            .as_ref()
                            .is_some_and(|observed| observed.move_state == MoveState::MovedOut)
                        {
                            return Err(SessionMoveError::CommitAlreadyDecided {
                                tx_id: tx_id.as_u64(),
                            });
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
                    CoordinatorDecision::Pending => {
                        Some((existing.source_node_id, existing.dest_node_id))
                    }
                }
            } else {
                None
            };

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
        // A decision for other nodes could be neither carried out nor aborted.
        if registered_nodes
            .is_some_and(|nodes| nodes != (source_node_id.as_u64(), dest_node_id.as_u64()))
        {
            return Err(SessionMoveError::Kernel(MoveKernelError::TxMismatch));
        }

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
            if has_outdated_snapshot_digest(
                &src_conn,
                session_id,
                &src_meta.snapshot_digest,
                src_meta.blob_scope_grants.as_ref(),
            )? {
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

    pub(super) fn update_dest_epoch_best_effort(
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

/// Insert the row of a move whose participants are not prepared yet.
fn insert_reserved_tx(
    tx: &Transaction<'_>,
    tx_id: u64,
    session_id: SessionId,
    source_node_id: NodeId,
    dest_node_id: NodeId,
) -> Result<(), SdkError> {
    tx.execute(
        "INSERT INTO move_2pc_transactions (
            tx_id, session_id, source_node_id, dest_node_id, expected_revision,
            snapshot_digest_hex, decision, new_dest_writer, restored_writer,
            source_lease_epoch, dest_lease_epoch, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 0, ?5, 'Reserved', NULL, NULL, 1, 0, ?6, ?6)",
        params![
            u64_to_i64(tx_id, "tx_id")?,
            u64_to_i64(session_id.as_u64(), "session_id")?,
            u64_to_i64(source_node_id.as_u64(), "source_node_id")?,
            u64_to_i64(dest_node_id.as_u64(), "dest_node_id")?,
            "0".repeat(64),
            u64_to_i64(now_unix_ms(), "created_at")?
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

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

fn load_max_committed_tx_for_session_conn(
    conn: &Connection,
    session_id: SessionId,
) -> Result<Option<MoveTxId>, SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let max_opt: Option<i64> = conn
        .query_row(
            "SELECT MAX(tx_id) FROM move_2pc_transactions
             WHERE session_id = ?1 AND decision = 'Commit'",
            params![session_id_i64],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    match max_opt {
        Some(max_i64) => Ok(Some(MoveTxId::new(i64_to_u64(max_i64, "tx_id")?))),
        None => Ok(None),
    }
}

fn load_coordinator_tx_conn(
    conn: &Connection,
    tx_id: u64,
) -> Result<Option<CoordinatorTxRecord>, SessionMoveError> {
    Ok(load_coordinator_tx_with_reserved_conn(conn, tx_id)?.map(|(rec, _)| rec))
}

pub(super) fn load_coordinator_tx_with_reserved_conn(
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

#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one column of the coordinator abort record"
)]
pub(super) fn record_abort_in_coordinator(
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
