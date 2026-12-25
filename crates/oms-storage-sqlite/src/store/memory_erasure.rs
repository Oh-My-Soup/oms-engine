//! Deletion of everything that a memory scope left in the session database
//! (RFC-0001 §4.4 Slot 2, deletion overrides cache).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use oms_contracts::{
    ExecutionContextScope, IdempotencyKey, InjectionReceipt, LeaseEpoch, ReplayAttachment,
    RetentionRecord, SessionHeader, SessionId, StorageFence,
};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::de::DeserializeOwned;

use super::{
    SqliteSessionStore,
    blobs::{referenced_blobs_tx, release_blob_scope_tx},
    lease::{check_and_bump_fence_tx, validate_lease_tx},
    receipts::erase_receipt_content_tx,
};
use crate::schema::{
    MoveState, i64_to_u64, now_unix_ms, session_blob_scope, sqlite_err, u64_to_i64,
};

/// Whether an ordering key belongs to a mode instruction of middleware. Older versions did not
/// journal which receipts belong to middleware, so this tells them apart from memory.
///
/// The key is `rank:priority:module:contribution`, and only the contribution ID counts. A memory
/// note can have the same words in its name, which must not protect it from being deleted.
pub fn is_mode_gate_key(ordering_key: &str) -> bool {
    ordering_key
        .splitn(4, ':')
        .nth(3)
        .is_some_and(|contribution_id| contribution_id.starts_with("mode-gate-"))
}

/// What [`SqliteSessionStore::erase_memory_scope`] removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryErasure {
    /// Injection receipts whose content was erased, in the order of their ordering keys.
    pub erased_receipts: Vec<String>,
    pub removed_outbox_records: usize,
    pub removed_replay_attachments: usize,
    /// Payload blobs whose bytes were deleted, without those of the receipts.
    pub removed_blobs: usize,
    pub affected_sessions: usize,
    /// New revision of the session that the caller holds the lease of.
    pub revision: Option<u64>,
    /// `false` if another connection still reads the database, so that deleted bytes can stay in
    /// the write-ahead log until it is done.
    pub wal_truncated: bool,
    /// Maximum timestamp (Unix ms) observed across erased retention outbox records and injection
    /// receipts, allowing coordinators to clamp post-erasure timestamps above future-stamped rows.
    pub max_erased_timestamp_ms: Option<u64>,
}

impl SqliteSessionStore {
    /// Delete what memory of `scope` left in this database, in one transaction: the content of
    /// injection receipts, retention records with their payloads, and provider replay payloads,
    /// which can quote the memory. The conversations themselves stay, and so do contributions of
    /// middleware, which are instructions and not memory.
    ///
    /// A caller that holds the lease of a session passes its `fence`. The lease epoch of every
    /// other session in the scope advances, so a writer that planned with the deleted content
    /// cannot commit and has to reopen its session. Fails without a change if a session of the
    /// scope is being moved.
    pub fn erase_memory_scope(
        &self,
        scope: &ExecutionContextScope,
        fence: Option<&StorageFence>,
    ) -> Result<MemoryErasure, SdkError> {
        let scope_key = scope.scope_key();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let mut erasure = MemoryErasure::default();
        let mut fenced_session = None;
        if let Some(own) = fence {
            erasure.revision = Some(check_and_bump_fence_tx(&tx, own, true)?);
            fenced_session = Some(u64_to_i64(own.session_id.as_u64(), "session_id")?);
        }

        let receipts = receipts_in_scope_tx(&tx, &scope_key)?;
        let records = outbox_in_scope_tx(&tx, &scope_key)?;
        let mut affected = sessions_in_scope_tx(&tx, &scope_key)?;
        affected.extend(receipts.iter().map(|(session_id, _, _)| *session_id));
        affected.extend(records.keys());
        for &session_id in &affected {
            if Some(session_id) != fenced_session {
                invalidate_writer_tx(&tx, session_id)?;
            }
        }
        erasure.affected_sessions = affected.len();

        let erased_at = now_unix_ms();
        for (_, injection_id, delivered_at_unix_ms) in receipts {
            if let Some(ts) = delivered_at_unix_ms {
                record_max_timestamp(&mut erasure.max_erased_timestamp_ms, ts);
            }
            erase_receipt_content_tx(&tx, &injection_id, erased_at)?;
            erasure.erased_receipts.push(injection_id);
        }
        for (session_id, session_records) in &records {
            for record in session_records {
                record_max_timestamp(
                    &mut erasure.max_erased_timestamp_ms,
                    record.created_at_unix_ms,
                );
                if let Some(acked) = record.acknowledged_at_unix_ms {
                    record_max_timestamp(&mut erasure.max_erased_timestamp_ms, acked);
                }
            }
            erase_outbox_tx(&tx, *session_id, session_records, &mut erasure)?;
        }
        for &session_id in &affected {
            erase_replay_payloads_tx(&tx, session_id, &mut erasure)?;
            tx.execute(
                "UPDATE sessions SET continuation_json = NULL WHERE session_id = ?1",
                params![session_id],
            )
            .map_err(sqlite_err)?;
        }

        tx.commit().map_err(sqlite_err)?;
        erasure.wal_truncated = truncate_wal(&conn)?;
        Ok(erasure)
    }
}

impl SqliteSessionStore {
    /// Delete a retention record that its backend refused with [`SdkError::MemoryDeleted`], and
    /// its payload if nothing else refers to it. Returns `false` if the record does not exist.
    ///
    /// Like [`Self::ack_retention`] this needs the lease in `fence`, but not its revision.
    pub fn discard_retention(
        &self,
        fence: &StorageFence,
        idempotency_key: &IdempotencyKey,
    ) -> Result<bool, SdkError> {
        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        validate_lease_tx(&tx, fence)?;
        let record_json: Option<String> = tx
            .query_row(
                "SELECT record_json FROM retention_outbox
                 WHERE idempotency_key = ?1 AND session_id = ?2",
                params![idempotency_key.as_str(), session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        let Some(json) = record_json else {
            return Ok(false);
        };
        let record: RetentionRecord = parse_json(&json, "record_json")?;
        erase_outbox_tx(
            &tx,
            session_id_i64,
            &[record],
            &mut MemoryErasure::default(),
        )?;
        tx.commit().map_err(sqlite_err)?;
        Ok(true)
    }
}

/// Write the whole WAL back and empty it. Returns `false` if a reader prevents that.
fn truncate_wal(conn: &Connection) -> Result<bool, SdkError> {
    let busy: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| row.get(0))
        .map_err(sqlite_err)?;
    Ok(busy == 0)
}

fn record_max_timestamp(slot: &mut Option<u64>, timestamp_ms: u64) {
    *slot = Some(slot.map_or(timestamp_ms, |prev| prev.max(timestamp_ms)));
}

fn receipts_in_scope_tx(
    tx: &Transaction<'_>,
    scope_key: &str,
) -> Result<Vec<(i64, String, Option<u64>)>, SdkError> {
    let middleware_ids = middleware_injection_ids_tx(tx)?;
    let mut stmt = tx
        .prepare(
            "SELECT session_id, injection_id, receipt_json FROM injection_receipts
             WHERE erased = 0
             ORDER BY ordering_key ASC, injection_id ASC",
        )
        .map_err(sqlite_err)?;
    let mut rows = stmt.query([]).map_err(sqlite_err)?;
    let mut found = Vec::new();
    while let Some(row) = rows.next().map_err(sqlite_err)? {
        let json: String = row.get(2).map_err(sqlite_err)?;
        let receipt: InjectionReceipt = parse_json(&json, "receipt_json")?;
        let is_middleware = is_mode_gate_key(&receipt.ordering_key)
            || middleware_ids.contains(&receipt.injection_id);
        if !is_middleware && receipt.visibility_scope.scope_key() == scope_key {
            found.push((
                row.get(0).map_err(sqlite_err)?,
                row.get(1).map_err(sqlite_err)?,
                receipt.delivered_at_unix_ms,
            ));
        }
    }
    Ok(found)
}

/// The receipts that the journal names as contributions of middleware.
fn middleware_injection_ids_tx(tx: &Transaction<'_>) -> Result<HashSet<String>, SdkError> {
    let mut stmt = tx
        .prepare(
            "SELECT ids.value
             FROM execution_journal,
                  json_each(entry_json, '$.payload_json.middleware_injection_ids') ids
             WHERE ids.type = 'text'",
        )
        .map_err(sqlite_err)?;
    let rows = stmt.query_map([], |row| row.get(0)).map_err(sqlite_err)?;
    rows.collect::<Result<_, _>>().map_err(sqlite_err)
}

/// The outbox records of exchanges that belong to the scope, by session. A session that changed
/// its scope has records of both.
fn outbox_in_scope_tx(
    tx: &Transaction<'_>,
    scope_key: &str,
) -> Result<BTreeMap<i64, Vec<RetentionRecord>>, SdkError> {
    let mut stmt = tx
        .prepare(
            "SELECT outbox.session_id, outbox.record_json,
                    COALESCE(outbox.scope_json, json_extract(sessions.header_json, '$.context_scope'))
             FROM retention_outbox outbox
             JOIN sessions ON sessions.session_id = outbox.session_id",
        )
        .map_err(sqlite_err)?;
    let mut rows = stmt.query([]).map_err(sqlite_err)?;
    let mut found: BTreeMap<i64, Vec<RetentionRecord>> = BTreeMap::new();
    while let Some(row) = rows.next().map_err(sqlite_err)? {
        let scope_json: String = row.get(2).map_err(sqlite_err)?;
        let scope: ExecutionContextScope = parse_json(&scope_json, "scope_json")?;
        if scope.scope_key() == scope_key {
            let record_json: String = row.get(1).map_err(sqlite_err)?;
            found
                .entry(row.get(0).map_err(sqlite_err)?)
                .or_default()
                .push(parse_json(&record_json, "record_json")?);
        }
    }
    Ok(found)
}

fn sessions_in_scope_tx(tx: &Transaction<'_>, scope_key: &str) -> Result<BTreeSet<i64>, SdkError> {
    let mut stmt = tx
        .prepare("SELECT session_id, header_json FROM sessions")
        .map_err(sqlite_err)?;
    let mut rows = stmt.query([]).map_err(sqlite_err)?;
    let mut found = BTreeSet::new();
    while let Some(row) = rows.next().map_err(sqlite_err)? {
        let json: String = row.get(1).map_err(sqlite_err)?;
        let header: SessionHeader = parse_json(&json, "header_json")?;
        if header.context_scope.scope_key() == scope_key {
            found.insert(row.get(0).map_err(sqlite_err)?);
        }
    }
    Ok(found)
}

/// Advance the lease epoch of a session, so that its current writer cannot commit any more. The
/// revision alone would not do: a writer catches up with it after a commit whose answer was lost.
fn invalidate_writer_tx(tx: &Transaction<'_>, session_id_i64: i64) -> Result<(), SdkError> {
    let (header_json, epoch, move_state): (String, i64, String) = tx
        .query_row(
            "SELECT header_json, lease_epoch, move_state
             FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(sqlite_err)?;
    match MoveState::from_db_str(&move_state)? {
        MoveState::Active => {}
        // No writer can use these copies again.
        MoveState::MovedOut | MoveState::AbortedInbound => return Ok(()),
        state @ (MoveState::Frozen | MoveState::PreparingMove | MoveState::PreparedInbound) => {
            return Err(SdkError::FenceConflict(format!(
                "cannot delete memory while session {session_id_i64} is being moved (move_state is {}); finish or abort the move first",
                state.as_str()
            )));
        }
    }
    let mut header: SessionHeader = parse_json(&header_json, "header_json")?;
    header.lease_epoch = LeaseEpoch::new(i64_to_u64(epoch, "lease_epoch")?).checked_next()?;
    header.updated_at_unix_ms = now_unix_ms();
    let updated_json = serde_json::to_string(&header).map_err(|error| {
        SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
    })?;
    tx.execute(
        "UPDATE sessions SET lease_epoch = ?1, header_json = ?2 WHERE session_id = ?3",
        params![
            u64_to_i64(header.lease_epoch.as_u64(), "lease_epoch")?,
            updated_json,
            session_id_i64
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn erase_outbox_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    records: &[RetentionRecord],
    erasure: &mut MemoryErasure,
) -> Result<(), SdkError> {
    for record in records {
        tx.execute(
            "DELETE FROM retention_outbox WHERE idempotency_key = ?1",
            params![record.idempotency_key.as_str()],
        )
        .map_err(sqlite_err)?;
    }
    let session_scope = session_scope(session_id_i64)?;
    let referenced = referenced_blobs_tx(tx, session_id_i64, &session_scope)?;
    for record in records {
        let payload_ref = record.payload_ref.as_str();
        if !referenced.contains(payload_ref) {
            release_blob(tx, payload_ref, &session_scope, erasure)?;
        }
    }
    erasure.removed_outbox_records += records.len();
    Ok(())
}

fn erase_replay_payloads_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    erasure: &mut MemoryErasure,
) -> Result<(), SdkError> {
    let mut payload_refs: BTreeSet<String> = BTreeSet::new();
    let removed = query_texts_tx(
        tx,
        "DELETE FROM replay_attachments WHERE session_id = ?1 RETURNING payload_ref",
        session_id_i64,
    )?;
    erasure.removed_replay_attachments += removed.len();
    payload_refs.extend(removed);

    // The response of an interrupted turn names payloads that have no row yet.
    let journaled = query_texts_tx(
        tx,
        "SELECT attachments FROM (
             SELECT json_extract(entry_json, '$.payload_json.turn_result.replay_attachments')
                 AS attachments
             FROM execution_journal
             WHERE session_id = ?1
         )
         WHERE attachments IS NOT NULL",
        session_id_i64,
    )?;
    for json in journaled {
        let attachments: Vec<ReplayAttachment> = parse_json(&json, "entry_json")?;
        payload_refs.extend(
            attachments
                .iter()
                .map(|attachment| attachment.payload_ref.as_str().to_owned()),
        );
    }

    let session_scope = session_scope(session_id_i64)?;
    for payload_ref in &payload_refs {
        release_blob(tx, payload_ref, &session_scope, erasure)?;
    }
    Ok(())
}

fn session_scope(session_id_i64: i64) -> Result<String, SdkError> {
    let session_id = SessionId::new(i64_to_u64(session_id_i64, "session_id")?);
    Ok(session_blob_scope(session_id))
}

fn release_blob(
    tx: &Transaction<'_>,
    blob_ref: &str,
    session_scope: &str,
    erasure: &mut MemoryErasure,
) -> Result<(), SdkError> {
    if release_blob_scope_tx(tx, blob_ref, session_scope)?.is_some() {
        erasure.removed_blobs += 1;
    }
    Ok(())
}

/// Run a statement for one session and return its only column.
fn query_texts_tx(
    tx: &Transaction<'_>,
    sql: &str,
    session_id_i64: i64,
) -> Result<Vec<String>, SdkError> {
    let mut stmt = tx.prepare(sql).map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
        .map_err(sqlite_err)?;
    rows.collect::<Result<_, _>>().map_err(sqlite_err)
}

fn parse_json<Parsed: DeserializeOwned>(json: &str, column: &str) -> Result<Parsed, SdkError> {
    serde_json::from_str(json)
        .map_err(|error| SdkError::Internal(format!("corrupt {column}: {error}")))
}
