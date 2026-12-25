//! Move metadata that each node stores for a session.

use oms_contracts::SessionId;
use oms_move_kernel::{MoveTxId, PayloadDigest256};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::{
    bundle::{BlobScopeGrants, SnapshotVersion, decode_digest_hex_32},
    error::SessionMoveError,
    snapshot::compute_session_snapshot_from_conn,
};
use crate::{
    schema::{MoveState, i64_to_u64, now_unix_ms, sqlite_err, u64_to_i64},
    store::SqliteSessionStore,
};

type NodeMoveMetaRow = (
    i64,
    String,
    Option<i64>,
    Option<i64>,
    i64,
    String,
    Option<String>,
    Option<String>,
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NodeRole {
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
pub(super) struct NodeMoveMeta {
    pub(super) local_node_id: u64,
    pub(super) role: NodeRole,
    pub(super) active_tx_id: Option<u64>,
    pub(super) peer_node_id: Option<u64>,
    pub(super) snapshot_revision: u64,
    pub(super) snapshot_digest: PayloadDigest256,
    pub(super) snapshot_digest_hex: String,
    pub(super) blob_scope_grants: Option<BlobScopeGrants>,
    pub(super) coordinator_id: Option<String>,
}

pub(super) struct NodeMoveMetaWrite<'a> {
    pub(super) session_id_i64: i64,
    pub(super) local_node_id: u64,
    pub(super) role: NodeRole,
    pub(super) active_tx_id: Option<u64>,
    pub(super) peer_node_id: Option<u64>,
    pub(super) snapshot_revision: u64,
    pub(super) snapshot_digest_hex: &'a str,
    pub(super) blob_scope_grants: Option<&'a BlobScopeGrants>,
    pub(super) coordinator_id: Option<&'a str>,
}

/// Return whether a recorded participant `coordinator_id` is compatible with an expected
/// coordinator identity. Legacy or standalone uncoordinated rows (`None`) match conservatively.
pub(super) fn coordinator_ids_compatible(recorded: Option<&str>, expected: Option<&str>) -> bool {
    match (recorded, expected) {
        (Some(rec), Some(exp)) => rec == exp,
        _ => true,
    }
}

/// Bind `coordinator_id` onto an existing `session_move_node_state` row that was prepared without
/// a coordinator identity (e.g., via standalone `prepare_source_move_out` / `prepare_dest_move_in`).
pub(super) fn bind_node_meta_coordinator_if_missing_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    coordinator_id: &str,
) -> Result<(), SdkError> {
    tx.execute(
        "UPDATE session_move_node_state
         SET coordinator_id = ?1
         WHERE session_id = ?2 AND coordinator_id IS NULL",
        params![coordinator_id, session_id_i64],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

#[derive(Debug, Clone)]
pub(super) struct ObservedNodeSession {
    pub(super) revision: u64,
    pub(super) lease_holder: u64,
    pub(super) lease_epoch: u64,
    pub(super) lease_valid: bool,
    pub(super) move_state: MoveState,
    pub(super) move_tx_id: Option<u64>,
    pub(super) move_meta: Option<NodeMoveMeta>,
    pub(super) live_digest: Option<PayloadDigest256>,
}

pub(super) fn load_node_move_meta_conn(
    conn: &Connection,
    session_id_i64: i64,
) -> Result<Option<NodeMoveMeta>, SessionMoveError> {
    let row: Option<NodeMoveMetaRow> = conn
        .query_row(
            "SELECT local_node_id, role, active_tx_id, peer_node_id, snapshot_revision, snapshot_digest_hex, blob_scopes_json, coordinator_id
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
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_err)?;

    let Some((
        local_i64,
        role_str,
        active_tx_opt,
        peer_opt,
        rev_i64,
        digest_hex,
        blob_scopes_json,
        coordinator_id,
    )) = row
    else {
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
    let blob_scope_grants = blob_scopes_json
        .map(|raw| {
            serde_json::from_str::<BlobScopeGrants>(&raw).map_err(|error| {
                SdkError::Internal(format!(
                    "corrupt blob_scopes_json in session_move_node_state: {error}"
                ))
            })
        })
        .transpose()?;
    let coordinator_id = coordinator_id.filter(|id| !id.is_empty());

    Ok(Some(NodeMoveMeta {
        local_node_id: i64_to_u64(local_i64, "local_node_id")?,
        role: NodeRole::from_db_str(&role_str)?,
        active_tx_id,
        peer_node_id,
        snapshot_revision: i64_to_u64(rev_i64, "snapshot_revision")?,
        snapshot_digest: PayloadDigest256::new(digest_bytes),
        snapshot_digest_hex: digest_hex,
        blob_scope_grants,
        coordinator_id,
    }))
}

pub(super) fn find_node_meta_by_active_tx(
    store: &SqliteSessionStore,
    tx_id: u64,
    coordinator_id: &str,
) -> Result<Option<(SessionId, NodeMoveMeta)>, SessionMoveError> {
    let tx_id_i64 = u64_to_i64(tx_id, "tx_id")?;
    let conn = store.lock_conn()?;
    let sid_opt: Option<i64> = conn
        .query_row(
            "SELECT session_id FROM session_move_node_state
             WHERE active_tx_id = ?1
               AND (coordinator_id = ?2 OR coordinator_id IS NULL)
             ORDER BY session_id ASC LIMIT 1",
            params![tx_id_i64, coordinator_id],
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

pub(super) fn upsert_node_move_meta_tx(
    tx: &Transaction<'_>,
    meta: &NodeMoveMetaWrite<'_>,
) -> Result<(), SdkError> {
    let local_i64 = u64_to_i64(meta.local_node_id, "local_node_id")?;
    let active_tx_i64 = match meta.active_tx_id {
        Some(active_id) => Some(u64_to_i64(active_id, "active_tx_id")?),
        None => None,
    };
    let peer_i64 = match meta.peer_node_id {
        Some(peer_id) => Some(u64_to_i64(peer_id, "peer_node_id")?),
        None => None,
    };
    let rev_i64 = u64_to_i64(meta.snapshot_revision, "snapshot_revision")?;
    let now_i64 = u64_to_i64(now_unix_ms(), "updated_at")?;
    let blob_scopes_json = meta
        .blob_scope_grants
        .map(serde_json::to_string)
        .transpose()
        .map_err(|error| {
            SdkError::Internal(format!("failed to serialize blob_scopes_json: {error}"))
        })?;

    tx.execute(
        "INSERT INTO session_move_node_state (
            session_id, local_node_id, role, active_tx_id, peer_node_id,
            snapshot_revision, snapshot_digest_hex, updated_at, blob_scopes_json, coordinator_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(session_id) DO UPDATE SET
            local_node_id = excluded.local_node_id,
            role = excluded.role,
            active_tx_id = excluded.active_tx_id,
            peer_node_id = excluded.peer_node_id,
            snapshot_revision = excluded.snapshot_revision,
            snapshot_digest_hex = excluded.snapshot_digest_hex,
            updated_at = excluded.updated_at,
            blob_scopes_json = excluded.blob_scopes_json,
            coordinator_id = excluded.coordinator_id",
        params![
            meta.session_id_i64,
            local_i64,
            meta.role.as_str(),
            active_tx_i64,
            peer_i64,
            rev_i64,
            meta.snapshot_digest_hex,
            now_i64,
            blob_scopes_json,
            meta.coordinator_id
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordedTxOutcome {
    Committed,
    Aborted,
    MovedOut,
}

impl RecordedTxOutcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "Committed",
            Self::Aborted => "Aborted",
            Self::MovedOut => "MovedOut",
        }
    }
}

/// Record a terminal 2PC transaction outcome for `(session_id, coordinator_id, tx_id)` on this
/// participant node.
pub(super) fn record_node_tx_outcome_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    coordinator_id: &str,
    tx_id: MoveTxId,
    outcome: RecordedTxOutcome,
) -> Result<(), SdkError> {
    tx.execute(
        "INSERT INTO session_move_tx_history (session_id, coordinator_id, tx_id, outcome, recorded_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(session_id, coordinator_id, tx_id) DO UPDATE SET
            outcome = excluded.outcome,
            recorded_at = excluded.recorded_at",
        params![
            u64_to_i64(session_id.as_u64(), "session_id")?,
            coordinator_id,
            u64_to_i64(tx_id.as_u64(), "tx_id")?,
            outcome.as_str(),
            u64_to_i64(now_unix_ms(), "recorded_at")?,
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Reject `tx_id` on this participant node if it already reached a terminal outcome or was
/// superseded by a committed/moved-out transaction with `max_tx_id >= tx_id` within the same
/// coordinator (or any legacy row with an empty `coordinator_id`).
///
/// When `coordinator_id` is `None` (standalone uncoordinated `prepare_dest_move_in`), checks all
/// recorded history rows for `session_id` to fail closed against delayed replays.
pub(super) fn check_tx_not_completed_or_superseded_conn(
    conn: &Connection,
    session_id: SessionId,
    tx_id: MoveTxId,
    coordinator_id: Option<&str>,
) -> Result<(), SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let tx_id_i64 = u64_to_i64(tx_id.as_u64(), "tx_id")?;

    let (outcomes, max_committed_opt) = if let Some(cid) = coordinator_id {
        let mut stmt = conn
            .prepare(
                "SELECT outcome FROM session_move_tx_history
                 WHERE session_id = ?1 AND tx_id = ?2
                   AND (coordinator_id = ?3 OR coordinator_id = '')",
            )
            .map_err(sqlite_err)?;
        let outcomes: Vec<String> = stmt
            .query_map(params![session_id_i64, tx_id_i64, cid], |row| row.get(0))
            .map_err(sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_err)?;
        let max_committed_opt: Option<i64> = conn
            .query_row(
                "SELECT MAX(tx_id) FROM session_move_tx_history
                 WHERE session_id = ?1
                   AND (coordinator_id = ?2 OR coordinator_id = '')
                   AND outcome IN ('Committed', 'MovedOut')",
                params![session_id_i64, cid],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        (outcomes, max_committed_opt)
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT outcome FROM session_move_tx_history
                 WHERE session_id = ?1 AND tx_id = ?2",
            )
            .map_err(sqlite_err)?;
        let outcomes: Vec<String> = stmt
            .query_map(params![session_id_i64, tx_id_i64], |row| row.get(0))
            .map_err(sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_err)?;
        let max_committed_opt: Option<i64> = conn
            .query_row(
                "SELECT MAX(tx_id) FROM session_move_tx_history
                 WHERE session_id = ?1 AND outcome IN ('Committed', 'MovedOut')",
                params![session_id_i64],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        (outcomes, max_committed_opt)
    };

    classify_recorded_outcomes(&outcomes, tx_id)?;

    if let Some(max_committed_i64) = max_committed_opt {
        let max_committed = MoveTxId::new(i64_to_u64(max_committed_i64, "tx_id")?);
        if tx_id.as_u64() <= max_committed.as_u64() {
            return Err(SessionMoveError::CommitAlreadyDecided {
                tx_id: tx_id.as_u64(),
            });
        }
    }

    Ok(())
}

fn classify_recorded_outcomes(
    outcomes: &[String],
    tx_id: MoveTxId,
) -> Result<(), SessionMoveError> {
    let mut saw_commit = false;
    let mut saw_abort = false;
    for outcome in outcomes {
        match outcome.as_str() {
            "Committed" | "MovedOut" => saw_commit = true,
            "Aborted" => saw_abort = true,
            other => {
                return Err(SessionMoveError::Storage(SdkError::Internal(format!(
                    "corrupt outcome in session_move_tx_history: `{other}`"
                ))));
            }
        }
    }
    if saw_commit {
        return Err(SessionMoveError::CommitAlreadyDecided {
            tx_id: tx_id.as_u64(),
        });
    }
    if saw_abort {
        return Err(SessionMoveError::AbortAlreadyDecided {
            tx_id: tx_id.as_u64(),
        });
    }
    Ok(())
}

pub(super) fn inspect_node_session_state(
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
        Some(
            compute_session_snapshot_from_conn(
                &conn,
                session_id,
                SnapshotVersion::CURRENT,
                move_meta
                    .as_ref()
                    .and_then(|meta| meta.blob_scope_grants.as_ref()),
            )?
            .1,
        )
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
