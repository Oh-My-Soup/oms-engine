//! SQLite schema, metadata, and transaction log helpers for [`TwoPhaseMoveCoordinator`].

use oms_contracts::{EngineId, SessionId};
use oms_move_kernel::{CoordinatorDecision, MoveTxId, NodeId, PayloadDigest256};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    bundle::decode_digest_hex_32,
    coordinator::{CoordinatorTxRecord, TwoPhaseMoveCoordinator},
    error::SessionMoveError,
};
use crate::schema::{i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64};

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

/// Initialize the coordinator schema idempotently and return this coordinator database's persistent
/// random identifier (`move_2pc_meta['coordinator_id']`).
pub(super) fn initialize_coordinator_schema(conn: &Connection) -> Result<String, SdkError> {
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         CREATE TABLE IF NOT EXISTS move_2pc_meta (
             key   TEXT PRIMARY KEY,
             value TEXT NOT NULL CHECK (length(value) > 0)
         );
         INSERT OR IGNORE INTO move_2pc_meta (key, value)
             VALUES ('coordinator_id', lower(hex(randomblob(16))));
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

    let coordinator_id: String = conn
        .query_row(
            "SELECT value FROM move_2pc_meta WHERE key = 'coordinator_id'",
            [],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    if coordinator_id.is_empty() {
        return Err(SdkError::Internal(
            "corrupt empty coordinator_id in move_2pc_meta".to_owned(),
        ));
    }

    Ok(coordinator_id)
}

/// Insert the row of a move whose participants are not prepared yet.
pub(super) fn insert_reserved_tx(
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

/// Fail if a later committed move of the same session supersedes `tx_id`.
///
/// Session IDs are local to each database, so a later move of the same ID can concern another
/// session. The nodes tell them apart:
/// - After its commit, a move is superseded only once the session left the destination again. Its
///   participants stay locked until it ends, so a refusal for any other move could not be undone.
/// - Before its commit, a move can still be aborted, so any later commit that shares a node refuses
///   it. This also keeps the IDs of the moves of one session ascending, which the rule above needs.
pub(super) fn ensure_not_superseded_conn(
    conn: &Connection,
    tx_id: MoveTxId,
    session_id: SessionId,
    source_node_id: u64,
    dest_node_id: u64,
    decision: CoordinatorDecision,
) -> Result<(), SessionMoveError> {
    let is_superseded: bool = conn
        .query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM move_2pc_transactions
                 WHERE session_id = ?1 AND tx_id > ?2 AND decision = 'Commit'
                   AND (source_node_id = ?4
                        OR (?5 AND (source_node_id = ?3 OR dest_node_id IN (?3, ?4))))
             )",
            params![
                u64_to_i64(session_id.as_u64(), "session_id")?,
                u64_to_i64(tx_id.as_u64(), "tx_id")?,
                u64_to_i64(source_node_id, "source_node_id")?,
                u64_to_i64(dest_node_id, "dest_node_id")?,
                decision != CoordinatorDecision::Commit
            ],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    if is_superseded {
        return Err(SessionMoveError::CommitAlreadyDecided {
            tx_id: tx_id.as_u64(),
        });
    }
    Ok(())
}

pub(super) fn load_coordinator_tx_conn(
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
        Some(writer) => Some(EngineId::new(i64_to_u64(writer, "new_dest_writer")?)),
        None => None,
    };
    let restored_writer = match restored_writer_opt {
        Some(writer) => Some(EngineId::new(i64_to_u64(writer, "restored_writer")?)),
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
