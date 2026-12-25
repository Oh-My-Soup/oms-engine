//! Collection of blobs that no record of their session refers to (RFC-0001 §4.4 Slot 4).

use std::collections::BTreeSet;

use oms_contracts::SessionId;
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{
    schema::{MoveState, i64_to_u64, now_unix_ms, session_blob_scope, sqlite_err, u64_to_i64},
    store::SqliteSessionStore,
};

/// How long an unreferenced blob is kept. A blob is stored before the record that refers to it, so
/// it can belong to a turn that is still running.
pub(crate) const COLLECTION_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

const BLOB_REF_PREFIX: &str = "blob:sha256:";
const SHA256_HEX_LEN: usize = 64;

/// Every column of a session (outside `execution_journal`) that can name a blob.
const NON_JOURNAL_REFERENCE_QUERIES: [&str; 5] = [
    "SELECT message_json FROM canonical_transcript WHERE session_id = ?1",
    "SELECT receipt_json FROM injection_receipts WHERE session_id = ?1 AND erased = 0",
    "SELECT record_json FROM retention_outbox WHERE session_id = ?1 AND status != 'Deleted'",
    "SELECT payload_ref FROM replay_attachments WHERE session_id = ?1",
    "SELECT COALESCE(continuation_json, '') FROM sessions WHERE session_id = ?1",
];

const EXECUTION_JOURNAL_QUERY: &str =
    "SELECT entry_json FROM execution_journal WHERE session_id = ?1";

/// What a blob collection removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlobCollection {
    pub removed_blobs: usize,
    pub freed_bytes: u64,
}

impl SqliteSessionStore {
    /// Remove the blobs of every session that nothing in the session refers to, and the
    /// acknowledged retention records that are older than the grace period.
    ///
    /// Only blobs of the session itself are candidates, and only if they were stored more than a
    /// day ago. The references are read in the transaction that removes the blob. Sessions that
    /// are being moved are skipped, because their blobs are part of the frozen snapshot.
    pub fn collect_unreferenced_blobs(&self) -> Result<BlobCollection, SdkError> {
        self.collect_unreferenced_blobs_at(now_unix_ms())
    }

    /// Variant of [`Self::collect_unreferenced_blobs`] with an explicit time.
    pub fn collect_unreferenced_blobs_at(
        &self,
        now_unix_ms: u64,
    ) -> Result<BlobCollection, SdkError> {
        let scopes: Vec<String> = {
            let conn = self.lock_conn()?;
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT session_scope FROM blob_scopes
                     WHERE session_scope LIKE 'session:%'",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };
        let mut total = BlobCollection::default();
        for scope in scopes {
            let Some(session_id) = scope
                .strip_prefix("session:")
                .and_then(|id| id.parse::<u64>().ok())
            else {
                continue;
            };
            let removed = self.collect_session_blobs_at(SessionId::new(session_id), now_unix_ms)?;
            total.removed_blobs += removed.removed_blobs;
            total.freed_bytes += removed.freed_bytes;
        }
        Ok(total)
    }

    /// Variant of [`Self::collect_unreferenced_blobs`] for a single session.
    pub fn collect_session_blobs(&self, session_id: SessionId) -> Result<BlobCollection, SdkError> {
        self.collect_session_blobs_at(session_id, now_unix_ms())
    }

    fn collect_session_blobs_at(
        &self,
        session_id: SessionId,
        now_unix_ms: u64,
    ) -> Result<BlobCollection, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let now_i64 = u64_to_i64(now_unix_ms, "now_unix_ms")?;
        let cutoff = u64_to_i64(
            now_unix_ms.saturating_sub(COLLECTION_GRACE_MS),
            "now_unix_ms",
        )?;
        let scope = session_blob_scope(session_id);

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let move_state: Option<String> = tx
            .query_row(
                "SELECT move_state FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if let Some(raw) = move_state {
            if !MoveState::from_db_str(&raw)?.permits_mutation() {
                return Ok(BlobCollection::default());
            }
        }

        // The age of these blobs is not known, so their grace period starts now.
        tx.execute(
            "UPDATE blob_scopes SET stored_at = ?1 WHERE session_scope = ?2 AND stored_at = 0",
            params![now_i64, scope],
        )
        .map_err(sqlite_err)?;
        // The backend has these exchanges, and the transcript keeps the messages.
        tx.execute(
            "DELETE FROM retention_outbox
             WHERE session_id = ?1 AND status = 'Acknowledged' AND acked_at <= ?2",
            params![session_id_i64, cutoff],
        )
        .map_err(sqlite_err)?;

        let candidates: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT blob_ref FROM blob_scopes
                     WHERE session_scope = ?1 AND stored_at <= ?2",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![scope, cutoff], |row| row.get::<_, String>(0))
                .map_err(sqlite_err)?;
            rows.collect::<Result<_, _>>().map_err(sqlite_err)?
        };
        let mut collected = BlobCollection::default();
        if !candidates.is_empty() {
            let referenced = referenced_blobs_tx(&tx, session_id_i64, &scope)?;
            for blob_ref in candidates {
                if !referenced.contains(&blob_ref) {
                    if let Some(freed) = release_blob_scope_tx(&tx, &blob_ref, &scope)? {
                        collected.removed_blobs += 1;
                        collected.freed_bytes += freed;
                    }
                }
            }
        }
        tx.commit().map_err(sqlite_err)?;
        Ok(collected)
    }
}

/// Every blob that the records of a session name, directly or through another blob of the session.
/// Any text that looks like a blob reference counts, so a reference in a field that this module
/// does not know is still found.
pub(in crate::store) fn referenced_blobs_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    session_scope: &str,
) -> Result<BTreeSet<String>, SdkError> {
    referenced_blobs_inner(tx, session_id_i64, session_scope, false)
}

/// Like [`referenced_blobs_tx`], but excludes `payload_json.turn_result.replay_attachments` inside
/// `execution_journal.entry_json` so explicit replay-payload stripping can reclaim replay blobs
/// that are no longer referenced anywhere else in the session.
pub(in crate::store) fn referenced_blobs_excluding_journal_replays_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    session_scope: &str,
) -> Result<BTreeSet<String>, SdkError> {
    referenced_blobs_inner(tx, session_id_i64, session_scope, true)
}

fn referenced_blobs_inner(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    session_scope: &str,
    exclude_journal_replay_attachments: bool,
) -> Result<BTreeSet<String>, SdkError> {
    let mut referenced = BTreeSet::new();
    for query in NON_JOURNAL_REFERENCE_QUERIES {
        let mut stmt = tx.prepare(query).map_err(sqlite_err)?;
        let mut rows = stmt.query(params![session_id_i64]).map_err(sqlite_err)?;
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let text: String = row.get(0).map_err(sqlite_err)?;
            add_blob_refs(&text, &mut referenced);
        }
    }

    {
        let mut stmt = tx.prepare(EXECUTION_JOURNAL_QUERY).map_err(sqlite_err)?;
        let mut rows = stmt.query(params![session_id_i64]).map_err(sqlite_err)?;
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let text: String = row.get(0).map_err(sqlite_err)?;
            if exclude_journal_replay_attachments {
                match serde_json::from_str::<serde_json::Value>(&text) {
                    Ok(mut value) => {
                        if let Some(turn_result) = value
                            .pointer_mut("/payload_json/turn_result")
                            .and_then(serde_json::Value::as_object_mut)
                        {
                            let _ = turn_result.remove("replay_attachments");
                        }
                        add_blob_refs(&value.to_string(), &mut referenced);
                    }
                    Err(_) => add_blob_refs(&text, &mut referenced),
                }
            } else {
                add_blob_refs(&text, &mut referenced);
            }
        }
    }

    let mut stmt = tx
        .prepare(
            "SELECT b.bytes FROM blobs b
             JOIN blob_scopes s ON s.blob_ref = b.blob_ref
             WHERE b.blob_ref = ?1 AND s.session_scope = ?2",
        )
        .map_err(sqlite_err)?;
    let mut unread: Vec<String> = referenced.iter().cloned().collect();
    while let Some(blob_ref) = unread.pop() {
        let bytes: Option<Vec<u8>> = stmt
            .query_row(params![blob_ref, session_scope], |row| row.get(0))
            .optional()
            .map_err(sqlite_err)?;
        let Some(bytes) = bytes else {
            continue;
        };
        let mut nested = BTreeSet::new();
        add_blob_refs(&String::from_utf8_lossy(&bytes), &mut nested);
        for nested_ref in nested {
            if referenced.insert(nested_ref.clone()) {
                unread.push(nested_ref);
            }
        }
    }
    Ok(referenced)
}

fn add_blob_refs(text: &str, refs: &mut BTreeSet<String>) {
    for (start, _) in text.match_indices(BLOB_REF_PREFIX) {
        let end = start + BLOB_REF_PREFIX.len() + SHA256_HEX_LEN;
        if let Some(candidate) = text.get(start..end) {
            if candidate
                .bytes()
                .skip(BLOB_REF_PREFIX.len())
                .all(|byte| byte.is_ascii_hexdigit())
            {
                refs.insert(candidate.to_ascii_lowercase());
            }
        }
    }
}

/// Withdraw `blob_ref` from `scope`, and delete the bytes if no other scope has the blob. Returns
/// the number of deleted bytes, or `None` if the bytes stay.
pub(in crate::store) fn release_blob_scope_tx(
    tx: &Transaction<'_>,
    blob_ref: &str,
    scope: &str,
) -> Result<Option<u64>, SdkError> {
    tx.execute(
        "DELETE FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2",
        params![blob_ref, scope],
    )
    .map_err(sqlite_err)?;
    let freed: Option<i64> = tx
        .query_row(
            "DELETE FROM blobs
             WHERE blob_ref = ?1
               AND NOT EXISTS (SELECT 1 FROM blob_scopes WHERE blob_ref = ?1)
             RETURNING LENGTH(bytes)",
            params![blob_ref],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    freed
        .map(|bytes| i64_to_u64(bytes, "LENGTH(bytes)"))
        .transpose()
}
