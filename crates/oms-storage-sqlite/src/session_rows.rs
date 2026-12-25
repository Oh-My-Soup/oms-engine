//! Rows of a session that JSONL v4 interchange and two-phase moves both write and collect.

use std::collections::{BTreeSet, HashMap};

use oms_contracts::{
    BranchId, CanonicalMessage, ExecutionContextScope, InjectionReceipt, JournalEntry,
    RetentionRecord, RetentionStatus, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::{
    schema::{
        delivery_state_to_db, i64_to_u64, lifecycle_state_to_db, retention_status_to_db,
        sha256_hex_from_blob_ref, sqlite_err, u64_to_i64,
    },
    store::{
        BranchMetadata, EntryLabel, ResetBoundary, StoredCheckpoint, verify_blob_persisted_tx,
    },
    transcript_arena::{TranscriptArenaRow, collect_message_blob_refs},
};

/// Highest transcript `seq`, session ID and lease holder that an import or a move takes over.
/// SQLite and `oms` give out higher numbers than all existing ones, so a file with a number near
/// `i64::MAX` would leave none for the rest of the database.
pub(crate) const MAX_IMPORTED_ROW_NUMBER: i64 = i64::MAX / 2;

/// Writes the transcript rows of one session into `canonical_transcript`.
///
/// Preserves exact `(seq, parent_seq)` whenever the destination arena has no colliding PKs
/// (guaranteed on a fresh `SqliteSessionStore`), or cleanly remaps `(seq -> new_seq)` when
/// importing alongside existing sessions whose rowids already overlap, or when a `seq` is above
/// [`MAX_IMPORTED_ROW_NUMBER`].
pub(crate) struct TranscriptWriter<'tx, 'conn> {
    tx: &'tx Transaction<'conn>,
    session_id_i64: i64,
    preserve_exact_seq: bool,
    seq_remap: HashMap<u64, i64>,
}

impl<'tx, 'conn> TranscriptWriter<'tx, 'conn> {
    /// Prepare to write `rows`, which must be in ascending `seq` order.
    pub(crate) fn new(
        tx: &'tx Transaction<'conn>,
        session_id_i64: i64,
        rows: &[TranscriptArenaRow],
    ) -> Result<Self, SdkError> {
        let max_existing_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM canonical_transcript",
                [],
                |row| row.get(0),
            )
            .map_err(sqlite_err)?;
        let preserve_exact_seq = match (rows.first(), rows.last()) {
            (Some(first), Some(last)) => {
                i64::try_from(first.seq).is_ok_and(|seq| seq > max_existing_seq)
                    && i64::try_from(last.seq).is_ok_and(|seq| seq <= MAX_IMPORTED_ROW_NUMBER)
            }
            _ => true,
        };

        Ok(Self {
            tx,
            session_id_i64,
            preserve_exact_seq,
            seq_remap: HashMap::with_capacity(rows.len()),
        })
    }

    /// Return `true` if the row with this original `seq` has been written.
    pub(crate) fn has_written(&self, seq: u64) -> bool {
        self.seq_remap.contains_key(&seq)
    }

    pub(crate) fn insert(&mut self, row: &TranscriptArenaRow) -> Result<(), SdkError> {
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

        let stored_seq = if self.preserve_exact_seq {
            let seq_i64 = u64_to_i64(row.seq, "seq")?;
            let parent_seq_i64 = match row.parent_seq {
                Some(ps) => Some(u64_to_i64(ps, "parent_seq")?),
                None => None,
            };
            self.tx
                .execute(
                    "INSERT INTO canonical_transcript
                        (seq, session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        seq_i64,
                        self.session_id_i64,
                        branch_i64,
                        entry_i64,
                        parent_seq_i64,
                        parent_entry_i64,
                        msg_json,
                        created_i64
                    ],
                )
                .map_err(sqlite_err)?;
            seq_i64
        } else {
            let parent_seq_i64 = match row.parent_seq {
                Some(ps) => Some(*self.seq_remap.get(&ps).ok_or_else(|| {
                    SdkError::InvalidArgument(format!("missing remapped parent_seq {ps}"))
                })?),
                None => None,
            };
            self.tx
                .execute(
                    "INSERT INTO canonical_transcript
                        (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        self.session_id_i64,
                        branch_i64,
                        entry_i64,
                        parent_seq_i64,
                        parent_entry_i64,
                        msg_json,
                        created_i64
                    ],
                )
                .map_err(sqlite_err)?;
            self.tx.last_insert_rowid()
        };
        self.seq_remap.insert(row.seq, stored_seq);
        Ok(())
    }
}

/// Insert a journal entry under its existing `journal_seq`.
pub(crate) fn insert_journal_row_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    entry: &JournalEntry,
) -> Result<(), SdkError> {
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
    Ok(())
}

/// Insert a receipt together with its erasure state, and without a provider call.
///
/// JSONL v4 needs this instead of [`insert_injection_receipt_for_effect_tx`]: it stores
/// `erased_at` as the file has it, and reports a duplicate `injection_id` as
/// [`SdkError::Internal`].
///
/// [`insert_injection_receipt_for_effect_tx`]: crate::store::insert_injection_receipt_for_effect_tx
pub(crate) fn insert_receipt_row_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    branch_id: BranchId,
    receipt: &InjectionReceipt,
    erased: bool,
    erased_at_unix_ms: Option<u64>,
) -> Result<(), SdkError> {
    let branch_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
    let delivered_at_i64 = match receipt.delivered_at_unix_ms {
        Some(ts) => Some(u64_to_i64(ts, "delivered_at_unix_ms")?),
        None => None,
    };
    let erased_at_i64 = match erased_at_unix_ms {
        Some(ts) => Some(u64_to_i64(ts, "erased_at_unix_ms")?),
        None => None,
    };
    let receipt_json = serde_json::to_string(receipt).map_err(|error| {
        SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
    })?;

    tx.execute(
        "INSERT INTO injection_receipts
            (injection_id, session_id, branch_id, ordering_key, receipt_json, delivery_state, delivered_at, erased, erased_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            receipt.injection_id,
            session_id_i64,
            branch_i64,
            receipt.ordering_key,
            receipt_json,
            delivery_state_to_db(receipt.delivery_state),
            delivered_at_i64,
            i64::from(erased),
            erased_at_i64
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Insert a retention record. Unless the record is deleted, its payload blob must already be
/// persisted. Without a `scope`, it gets the one of its session.
pub(crate) fn insert_retention_row_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    record: &RetentionRecord,
    scope: Option<&ExecutionContextScope>,
) -> Result<(), SdkError> {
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
    let scope_json = scope
        .map(serde_json::to_string)
        .transpose()
        .map_err(|error| {
            SdkError::Internal(format!("failed to serialize retention scope: {error}"))
        })?;

    tx.execute(
        "INSERT INTO retention_outbox
            (idempotency_key, session_id, branch_id, module_id, record_json, status, created_at, acked_at, scope_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
             COALESCE(?9, (SELECT json_extract(header_json, '$.context_scope') FROM sessions WHERE session_id = ?2)))",
        params![
            record.idempotency_key.as_str(),
            session_id_i64,
            branch_i64,
            record.module_id.as_str(),
            record_json,
            retention_status_to_db(record.status),
            created_i64,
            acked_i64,
            scope_json
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Add every blob that `scope` may read to `blob_refs`.
pub(crate) fn collect_scope_blob_refs(
    conn: &Connection,
    scope: &str,
    blob_refs: &mut BTreeSet<String>,
) -> Result<(), SdkError> {
    let mut stmt = conn
        .prepare(
            "SELECT blob_ref FROM blob_scopes
             WHERE session_scope = ?1
             ORDER BY blob_ref ASC",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![scope], |row| row.get::<_, String>(0))
        .map_err(sqlite_err)?;
    for row in rows {
        blob_refs.insert(row.map_err(sqlite_err)?);
    }
    Ok(())
}

/// Add every blob that these records refer to. The caller leaves out erased receipts.
pub(crate) fn collect_referenced_blob_refs<'row>(
    receipts: impl IntoIterator<Item = &'row InjectionReceipt>,
    messages: impl IntoIterator<Item = &'row CanonicalMessage>,
    retention: impl IntoIterator<Item = &'row RetentionRecord>,
    blob_refs: &mut BTreeSet<String>,
) {
    for receipt in receipts {
        blob_refs.insert(receipt.rendered_content_ref.as_str().to_owned());
    }
    for message in messages {
        collect_message_blob_refs(message, blob_refs);
    }
    for record in retention {
        blob_refs.insert(record.payload_ref.as_str().to_owned());
    }
}

/// A stored blob whose bytes have not been checked against the digest yet.
pub(crate) struct StoredBlob {
    pub(crate) sha256_hex: String,
    /// The allowed scopes that may read the blob, in ascending order.
    pub(crate) scopes: Vec<String>,
    pub(crate) bytes: Vec<u8>,
}

/// Load a blob that at least one of `allowed_scopes` may read. Returns `None` if the blob is
/// missing or belongs only to other scopes.
pub(crate) fn load_blob_in_scopes(
    conn: &Connection,
    blob_ref: &str,
    allowed_scopes: &[&str],
) -> Result<Option<StoredBlob>, SdkError> {
    let blob_row: Option<(String, Vec<u8>)> = conn
        .query_row(
            "SELECT sha256_hex, bytes FROM blobs WHERE blob_ref = ?1",
            params![blob_ref],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;
    let Some((sha256_hex, bytes)) = blob_row else {
        return Ok(None);
    };

    let mut stmt = conn
        .prepare(
            "SELECT session_scope FROM blob_scopes
             WHERE blob_ref = ?1
             ORDER BY session_scope ASC",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![blob_ref], |row| row.get::<_, String>(0))
        .map_err(sqlite_err)?;
    let mut scopes: Vec<String> = Vec::new();
    for row in rows {
        let scope = row.map_err(sqlite_err)?;
        if allowed_scopes.contains(&scope.as_str()) {
            scopes.push(scope);
        }
    }
    if scopes.is_empty() {
        return Ok(None);
    }

    Ok(Some(StoredBlob {
        sha256_hex,
        scopes,
        bytes,
    }))
}

/// Load all `branch_metadata` rows for `session_id` ordered deterministically by `branch_id ASC`.
pub(crate) fn load_branch_metadata_rows_conn(
    conn: &Connection,
    session_id: SessionId,
) -> Result<Vec<BranchMetadata>, SdkError> {
    type RawBranchMeta = (
        i64,
        Option<i64>,
        Option<i64>,
        Option<String>,
        Option<String>,
        i64,
    );
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut stmt = conn
        .prepare(
            "SELECT branch_id, parent_branch_id, branch_of_entry_id, fork_trigger, summary_text, created_at
             FROM branch_metadata
             WHERE session_id = ?1
             ORDER BY branch_id ASC",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![session_id_i64], |row| {
            Ok::<RawBranchMeta, rusqlite::Error>((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (branch_i64, parent_opt, entry_opt, fork_trigger, summary_text, created_i64) =
            row.map_err(sqlite_err)?;
        out.push(BranchMetadata {
            session_id,
            branch_id: BranchId::new(i64_to_u64(branch_i64, "branch_id")?),
            parent_branch_id: parent_opt
                .map(|val| i64_to_u64(val, "parent_branch_id").map(BranchId::new))
                .transpose()?,
            branch_of_entry_id: entry_opt
                .map(|val| i64_to_u64(val, "branch_of_entry_id"))
                .transpose()?,
            fork_trigger,
            summary_text,
            created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
        });
    }
    Ok(out)
}

/// Load all `entry_labels` rows for `session_id` ordered deterministically by
/// `(branch_id ASC, entry_id ASC)`.
pub(crate) fn load_entry_label_rows_conn(
    conn: &Connection,
    session_id: SessionId,
) -> Result<Vec<EntryLabel>, SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut stmt = conn
        .prepare(
            "SELECT branch_id, entry_id, label, updated_at
             FROM entry_labels
             WHERE session_id = ?1
             ORDER BY branch_id ASC, entry_id ASC",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![session_id_i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (branch_i64, entry_i64, label, updated_i64) = row.map_err(sqlite_err)?;
        out.push(EntryLabel {
            session_id,
            branch_id: BranchId::new(i64_to_u64(branch_i64, "branch_id")?),
            entry_id: i64_to_u64(entry_i64, "entry_id")?,
            label,
            updated_at_unix_ms: i64_to_u64(updated_i64, "updated_at")?,
        });
    }
    Ok(out)
}

/// Load all `session_checkpoints` rows for `session_id` ordered deterministically by
/// `(branch_id ASC, entry_id ASC, created_at ASC, name ASC)`.
pub(crate) fn load_checkpoint_rows_conn(
    conn: &Connection,
    session_id: SessionId,
) -> Result<Vec<StoredCheckpoint>, SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut stmt = conn
        .prepare(
            "SELECT branch_id, name, entry_id, created_at
             FROM session_checkpoints
             WHERE session_id = ?1
             ORDER BY branch_id ASC, entry_id ASC, created_at ASC, name ASC",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![session_id_i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (branch_i64, name, entry_i64, created_i64) = row.map_err(sqlite_err)?;
        out.push(StoredCheckpoint {
            session_id,
            branch_id: BranchId::new(i64_to_u64(branch_i64, "branch_id")?),
            name,
            entry_id: i64_to_u64(entry_i64, "entry_id")?,
            created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
        });
    }
    Ok(out)
}

/// Load all `context_reset_boundaries` rows for `session_id` ordered deterministically by
/// `(branch_id ASC, seq ASC)`.
pub(crate) fn load_reset_boundary_rows_conn(
    conn: &Connection,
    session_id: SessionId,
) -> Result<Vec<ResetBoundary>, SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut stmt = conn
        .prepare(
            "SELECT seq, branch_id, after_entry_id, reason, created_at
             FROM context_reset_boundaries
             WHERE session_id = ?1
             ORDER BY branch_id ASC, seq ASC",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![session_id_i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })
        .map_err(sqlite_err)?;

    let mut out = Vec::new();
    for row in rows {
        let (seq_i64, branch_i64, after_i64, reason, created_i64) = row.map_err(sqlite_err)?;
        out.push(ResetBoundary {
            seq: i64_to_u64(seq_i64, "seq")?,
            session_id,
            branch_id: BranchId::new(i64_to_u64(branch_i64, "branch_id")?),
            after_entry_id: i64_to_u64(after_i64, "after_entry_id")?,
            reason,
            created_at_unix_ms: i64_to_u64(created_i64, "created_at")?,
        });
    }
    Ok(out)
}

/// Insert a `branch_metadata` row without silently overwriting duplicates.
pub(crate) fn insert_branch_metadata_row_tx(
    tx: &Transaction<'_>,
    meta: &BranchMetadata,
) -> Result<(), SdkError> {
    let parent_i64 = meta
        .parent_branch_id
        .map(|branch| u64_to_i64(branch.as_u64(), "parent_branch_id"))
        .transpose()?;
    let entry_i64 = meta
        .branch_of_entry_id
        .map(|entry| u64_to_i64(entry, "branch_of_entry_id"))
        .transpose()?;
    tx.execute(
        "INSERT INTO branch_metadata
            (session_id, branch_id, parent_branch_id, branch_of_entry_id, fork_trigger, summary_text, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            u64_to_i64(meta.session_id.as_u64(), "session_id")?,
            u64_to_i64(meta.branch_id.as_u64(), "branch_id")?,
            parent_i64,
            entry_i64,
            meta.fork_trigger.as_deref(),
            meta.summary_text.as_deref(),
            u64_to_i64(meta.created_at_unix_ms, "created_at")?
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Insert an `entry_labels` row without silently overwriting duplicates.
pub(crate) fn insert_entry_label_row_tx(
    tx: &Transaction<'_>,
    label: &EntryLabel,
) -> Result<(), SdkError> {
    tx.execute(
        "INSERT INTO entry_labels
            (session_id, branch_id, entry_id, label, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            u64_to_i64(label.session_id.as_u64(), "session_id")?,
            u64_to_i64(label.branch_id.as_u64(), "branch_id")?,
            u64_to_i64(label.entry_id, "entry_id")?,
            &label.label,
            u64_to_i64(label.updated_at_unix_ms, "updated_at")?
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Insert a `session_checkpoints` row without silently overwriting duplicates.
pub(crate) fn insert_checkpoint_row_tx(
    tx: &Transaction<'_>,
    checkpoint: &StoredCheckpoint,
) -> Result<(), SdkError> {
    tx.execute(
        "INSERT INTO session_checkpoints
            (session_id, branch_id, name, entry_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            u64_to_i64(checkpoint.session_id.as_u64(), "session_id")?,
            u64_to_i64(checkpoint.branch_id.as_u64(), "branch_id")?,
            &checkpoint.name,
            u64_to_i64(checkpoint.entry_id, "entry_id")?,
            u64_to_i64(checkpoint.created_at_unix_ms, "created_at")?
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Insert a `context_reset_boundaries` row, letting SQLite assign a fresh local `seq`.
pub(crate) fn insert_reset_boundary_row_tx(
    tx: &Transaction<'_>,
    boundary: &ResetBoundary,
) -> Result<(), SdkError> {
    tx.execute(
        "INSERT INTO context_reset_boundaries
            (session_id, branch_id, after_entry_id, reason, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            u64_to_i64(boundary.session_id.as_u64(), "session_id")?,
            u64_to_i64(boundary.branch_id.as_u64(), "branch_id")?,
            u64_to_i64(boundary.after_entry_id, "after_entry_id")?,
            &boundary.reason,
            u64_to_i64(boundary.created_at_unix_ms, "created_at")?
        ],
    )
    .map_err(sqlite_err)?;
    Ok(())
}
