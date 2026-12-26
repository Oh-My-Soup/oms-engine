//! Export of a session as JSONL v4.

use std::collections::{BTreeSet, HashSet};

use oms_contracts::{
    BranchId, ContentDigest, InjectionReceipt, JournalEntry, RetentionRecord, RetentionStatus,
    SESSION_SCHEMA_VERSION, SessionHeader, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::v4_format::{
    JSONL_V4_HEADER_TYPE, JSONL_V4_SCHEMA_VERSION, V4_BLOB_TYPE, V4_BRANCH_METADATA_TYPE,
    V4_CHECKPOINT_TYPE, V4_ENTRY_LABEL_TYPE, V4_INJECTION_RECEIPT_TYPE, V4_JOURNAL_ENTRY_TYPE,
    V4_REPLAY_ATTACHMENT_TYPE, V4_RESET_BOUNDARY_TYPE, V4_RETENTION_RECORD_TYPE,
    V4_SESSION_NOTE_TYPE, V4_TRANSCRIPT_ENTRY_TYPE, V4BlobLine, V4BranchMetadataLine,
    V4CheckpointLine, V4EntryLabelLine, V4HeaderEnvelope, V4InjectionReceiptLine,
    V4JournalEntryLine, V4ReplayAttachmentLine, V4ResetBoundaryLine, V4RetentionRecordLine,
    V4SessionNoteLine, V4TranscriptEntryLine,
};
use crate::{
    schema::{
        MoveState, UNSCOPED_BLOB_SCOPE, context_blob_scope, deterministic_session_uuid, i64_to_u64,
        session_blob_scope, sqlite_err, u64_to_i64, verify_digest_and_blob_ref,
    },
    session_rows::{
        collect_referenced_blob_refs, collect_scope_blob_refs, load_blob_in_scopes,
        load_branch_metadata_rows_conn, load_checkpoint_rows_conn, load_entry_label_rows_conn,
        load_reset_boundary_rows_conn,
    },
    store::{
        SqliteSessionStore, load_replay_attachment_rows_conn, load_session_notes_conn,
        load_stored_id_counters_conn,
    },
    transcript_arena::load_transcript_arena_conn,
};

/// Single-transaction JSONL v4 export snapshot plus exact verified blobs for portable packing.
pub(crate) struct ExportedV4Snapshot {
    pub(crate) jsonl_v4: String,
    pub(crate) header: SessionHeader,
    pub(crate) session_uuid: String,
    pub(crate) blobs: Vec<(String, Vec<u8>)>,
}

impl SqliteSessionStore {
    /// Export `session_id` into the versioned OMS v2 **JSONL v4** interchange format
    /// (`{"type":"oms_session_v4","schema_version":4,...}`), cleanly distinct from legacy `v3`
    /// (RFC-0001 §4.4 Slot 4, §8.2).
    ///
    /// Preserves [`SessionHeader`], session title, `canonical_transcript` arena (`seq`, `parent_seq`),
    /// `CanonicallyAdopted` [`InjectionReceipt`]s (with verified frozen content blobs and erasure state),
    /// [`RetentionRecord`] outbox metadata, durable [`JournalEntry`] history, replay attachments
    /// with their payloads, compaction-surviving `session_notes`, and the ID counters.
    ///
    /// Standalone JSONL v4 exports remain self-contained by embedding each blob's lowercase hex
    /// payload (`bytes_hex: Some(...)`).
    pub fn export_jsonl_v4(&self, session_id: SessionId) -> Result<String, SdkError> {
        Ok(self
            .export_jsonl_v4_snapshot_inner(session_id, true)?
            .jsonl_v4)
    }

    /// Export `session_id` in one single consistent read transaction for portable archive packing,
    /// returning the JSONL v4 text (omitting duplicate inline `bytes_hex` so raw blob bytes live
    /// once under `blobs/<sha256>`), header, canonical session UUID, and the exact verified
    /// `(sha256_hex, bytes)` blobs included in the export.
    pub(crate) fn export_jsonl_v4_snapshot(
        &self,
        session_id: SessionId,
    ) -> Result<ExportedV4Snapshot, SdkError> {
        self.export_jsonl_v4_snapshot_inner(session_id, false)
    }

    fn export_jsonl_v4_snapshot_inner(
        &self,
        session_id: SessionId,
        include_inline_blob_hex: bool,
    ) -> Result<ExportedV4Snapshot, SdkError> {
        struct RawExportSessionRow {
            header_json: String,
            title: Option<String>,
            revision_i64: i64,
            move_state_str: String,
            pinned_i64: i64,
            session_uuid_opt: Option<String>,
        }

        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(sqlite_err)?;

        let session_row: Option<RawExportSessionRow> = tx
            .query_row(
                "SELECT header_json, title, revision, move_state, pinned, session_uuid
                 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| {
                    Ok(RawExportSessionRow {
                        header_json: row.get(0)?,
                        title: row.get(1)?,
                        revision_i64: row.get(2)?,
                        move_state_str: row.get(3)?,
                        pinned_i64: row.get(4)?,
                        session_uuid_opt: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(sqlite_err)?;

        let RawExportSessionRow {
            header_json,
            title,
            revision_i64,
            move_state_str,
            pinned_i64,
            session_uuid_opt,
        } = session_row
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        let pinned = pinned_i64 != 0;
        let session_uuid = session_uuid_opt
            .clone()
            .unwrap_or_else(|| deterministic_session_uuid(session_id));
        let move_state = MoveState::from_db_str(&move_state_str)?;
        let mut header: SessionHeader = serde_json::from_str(&header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
        header.revision = i64_to_u64(revision_i64, "revision")?;

        // 1. Canonical transcript arena rows (preserving `seq` and `parent_seq`).
        let arena_rows = load_transcript_arena_conn(&tx, session_id_i64)?;

        // 2. All CanonicallyAdopted injection receipts across all branches of `session_id`.
        let mut adopted_receipts: Vec<V4InjectionReceiptLine> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT branch_id, receipt_json, erased, erased_at
                     FROM injection_receipts
                     WHERE session_id = ?1
                       AND delivery_state = 'CanonicallyAdopted'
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
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (branch_i64, json, erased_int, erased_at_opt) = row.map_err(sqlite_err)?;
                let branch_id = BranchId::new(i64_to_u64(branch_i64, "branch_id")?);
                let receipt: InjectionReceipt = serde_json::from_str(&json).map_err(|error| {
                    SdkError::Internal(format!("corrupt receipt_json: {error}"))
                })?;
                let erased_at_unix_ms = match erased_at_opt {
                    Some(ts) => Some(i64_to_u64(ts, "erased_at")?),
                    None => None,
                };
                adopted_receipts.push(V4InjectionReceiptLine {
                    record_type: V4_INJECTION_RECEIPT_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    branch_id,
                    receipt,
                    erased: erased_int != 0,
                    erased_at_unix_ms,
                });
            }
        }

        // 3. Retention outbox metadata for `session_id`.
        let mut retention_lines: Vec<V4RetentionRecordLine> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT record_json, scope_json FROM retention_outbox
                     WHERE session_id = ?1
                     ORDER BY created_at ASC, idempotency_key ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![session_id_i64], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (json, scope_json) = row.map_err(sqlite_err)?;
                let record: RetentionRecord = serde_json::from_str(&json)
                    .map_err(|error| SdkError::Internal(format!("corrupt record_json: {error}")))?;
                let scope = scope_json
                    .map(|text| serde_json::from_str(&text))
                    .transpose()
                    .map_err(|error| SdkError::Internal(format!("corrupt scope_json: {error}")))?;
                retention_lines.push(V4RetentionRecordLine {
                    record_type: V4_RETENTION_RECORD_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    record,
                    scope,
                });
            }
        }

        // 4. Execution journal entries for `session_id`.
        let mut journal_lines: Vec<V4JournalEntryLine> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT entry_json FROM execution_journal
                     WHERE session_id = ?1
                     ORDER BY seq ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![session_id_i64], |row| row.get::<_, String>(0))
                .map_err(sqlite_err)?;
            for row in rows {
                let json = row.map_err(sqlite_err)?;
                let entry: JournalEntry = serde_json::from_str(&json)
                    .map_err(|error| SdkError::Internal(format!("corrupt entry_json: {error}")))?;
                journal_lines.push(V4JournalEntryLine {
                    record_type: V4_JOURNAL_ENTRY_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    entry,
                });
            }
        }

        // 5. Export authorized blobs (session-scoped blobs + any session-authorized blobs
        //    referenced by receipts, canonical messages, or retention records).
        let sess_scope = session_blob_scope(session_id);
        let ctx_scope = context_blob_scope(&header.context_scope);
        let allowed_scopes = [sess_scope.as_str(), ctx_scope.as_str(), UNSCOPED_BLOB_SCOPE];

        let mut candidate_blob_refs: BTreeSet<String> = BTreeSet::new();
        collect_scope_blob_refs(&tx, &sess_scope, &mut candidate_blob_refs)?;
        collect_referenced_blob_refs(
            adopted_receipts
                .iter()
                .filter(|line| !line.erased)
                .map(|line| &line.receipt),
            arena_rows.iter().map(|row| &row.message),
            retention_lines.iter().map(|line| &line.record),
            &mut candidate_blob_refs,
        );

        let mut blob_lines: Vec<V4BlobLine> = Vec::new();
        let mut raw_blobs: Vec<(String, Vec<u8>)> = Vec::new();
        for blob_ref_str in candidate_blob_refs {
            // Enforce scope authorization: never export bytes belonging exclusively to another session!
            let Some(stored) = load_blob_in_scopes(&tx, &blob_ref_str, &allowed_scopes)? else {
                continue;
            };

            let digest = ContentDigest::from_hex(&stored.sha256_hex)?;
            let (canonical_ref, _) = verify_digest_and_blob_ref(&digest, &stored.bytes)?;
            if canonical_ref.as_str() != blob_ref_str {
                return Err(SdkError::Internal(format!(
                    "stored blob `{blob_ref_str}` does not match canonical digest ref `{canonical_ref}`"
                )));
            }

            let bytes_hex = include_inline_blob_hex.then(|| hex::encode(&stored.bytes));
            raw_blobs.push((stored.sha256_hex.clone(), stored.bytes));
            blob_lines.push(V4BlobLine {
                record_type: V4_BLOB_TYPE.to_owned(),
                schema_version: JSONL_V4_SCHEMA_VERSION,
                blob_ref: canonical_ref,
                sha256_hex: stored.sha256_hex,
                scopes: stored.scopes,
                bytes_hex,
            });
        }

        // Confirm every non-erased adopted receipt's frozen content blob is included.
        let exported_blob_set: HashSet<&str> = blob_lines
            .iter()
            .map(|blob| blob.blob_ref.as_str())
            .collect();
        for rec_line in &adopted_receipts {
            if !rec_line.erased
                && !exported_blob_set.contains(rec_line.receipt.rendered_content_ref.as_str())
            {
                return Err(SdkError::NotFound(format!(
                    "frozen content blob `{}` missing or unauthorized for adopted receipt `{}`",
                    rec_line.receipt.rendered_content_ref, rec_line.receipt.injection_id
                )));
            }
        }
        // Confirm every non-deleted retention outbox record's payload blob is included.
        for ret_line in &retention_lines {
            if ret_line.record.status != RetentionStatus::Deleted
                && !exported_blob_set.contains(ret_line.record.payload_ref.as_str())
            {
                return Err(SdkError::NotFound(format!(
                    "retention payload blob `{}` missing or unauthorized for retention record `{}`",
                    ret_line.record.payload_ref, ret_line.record.idempotency_key
                )));
            }
        }

        let replay_attachments = load_replay_attachment_rows_conn(&tx, session_id_i64)?;
        for stored in &replay_attachments {
            let payload_ref = &stored.attachment.payload_ref;
            if !exported_blob_set.contains(payload_ref.as_str()) {
                return Err(SdkError::NotFound(format!(
                    "replay payload blob `{payload_ref}` missing or unauthorized for transcript entry {}",
                    stored.entry_id
                )));
            }
        }
        let id_counters = load_stored_id_counters_conn(&tx, session_id_i64)?;
        let session_notes = load_session_notes_conn(&tx, session_id_i64)?;
        let branch_metadata = load_branch_metadata_rows_conn(&tx, session_id)?;
        let entry_labels = load_entry_label_rows_conn(&tx, session_id)?;
        let checkpoints = load_checkpoint_rows_conn(&tx, session_id)?;
        let reset_boundaries = load_reset_boundary_rows_conn(&tx, session_id)?;

        tx.commit().map_err(sqlite_err)?;

        // 6. Emit deterministic JSONL v4 lines: envelope header -> blobs -> arena -> receipts -> retention -> journal
        //    -> replay attachments -> session notes -> branch metadata -> entry labels -> checkpoints -> reset boundaries.
        let record_count = [
            blob_lines.len(),
            arena_rows.len(),
            adopted_receipts.len(),
            retention_lines.len(),
            journal_lines.len(),
            replay_attachments.len(),
            session_notes.len(),
            branch_metadata.len(),
            entry_labels.len(),
            checkpoints.len(),
            reset_boundaries.len(),
        ]
        .into_iter()
        .map(|count| count as u64)
        .sum();
        let mut out = String::new();
        let envelope = V4HeaderEnvelope {
            record_type: JSONL_V4_HEADER_TYPE.to_owned(),
            schema_version: JSONL_V4_SCHEMA_VERSION,
            oms_session_schema: SESSION_SCHEMA_VERSION.to_owned(),
            header: header.clone(),
            title,
            move_state,
            pinned,
            session_uuid: session_uuid_opt,
            id_counters,
            record_count: Some(record_count),
        };
        append_jsonl_line(&mut out, &envelope)?;
        for blob in &blob_lines {
            append_jsonl_line(&mut out, blob)?;
        }
        for row in &arena_rows {
            let line = V4TranscriptEntryLine {
                record_type: V4_TRANSCRIPT_ENTRY_TYPE.to_owned(),
                schema_version: JSONL_V4_SCHEMA_VERSION,
                seq: row.seq,
                parent_seq: row.parent_seq,
                branch_id: row.branch_id,
                entry_id: row.entry_id,
                parent_entry_id: row.parent_entry_id,
                created_at_unix_ms: row.created_at_unix_ms,
                message: row.message.clone(),
            };
            append_jsonl_line(&mut out, &line)?;
        }
        for rec in &adopted_receipts {
            append_jsonl_line(&mut out, rec)?;
        }
        for ret in &retention_lines {
            append_jsonl_line(&mut out, ret)?;
        }
        for j in &journal_lines {
            append_jsonl_line(&mut out, j)?;
        }
        for record in replay_attachments {
            append_jsonl_line(
                &mut out,
                &V4ReplayAttachmentLine {
                    record_type: V4_REPLAY_ATTACHMENT_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    record,
                },
            )?;
        }
        for note in session_notes {
            append_jsonl_line(
                &mut out,
                &V4SessionNoteLine {
                    record_type: V4_SESSION_NOTE_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    note,
                },
            )?;
        }
        for record in branch_metadata {
            append_jsonl_line(
                &mut out,
                &V4BranchMetadataLine {
                    record_type: V4_BRANCH_METADATA_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    record,
                },
            )?;
        }
        for record in entry_labels {
            append_jsonl_line(
                &mut out,
                &V4EntryLabelLine {
                    record_type: V4_ENTRY_LABEL_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    record,
                },
            )?;
        }
        for record in checkpoints {
            append_jsonl_line(
                &mut out,
                &V4CheckpointLine {
                    record_type: V4_CHECKPOINT_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    record,
                },
            )?;
        }
        for record in reset_boundaries {
            append_jsonl_line(
                &mut out,
                &V4ResetBoundaryLine {
                    record_type: V4_RESET_BOUNDARY_TYPE.to_owned(),
                    schema_version: JSONL_V4_SCHEMA_VERSION,
                    record,
                },
            )?;
        }

        Ok(ExportedV4Snapshot {
            jsonl_v4: out,
            header,
            session_uuid,
            blobs: raw_blobs,
        })
    }
}

fn append_jsonl_line<T: Serialize>(buf: &mut String, record: &T) -> Result<(), SdkError> {
    let line = serde_json::to_string(record).map_err(|error| {
        SdkError::Internal(format!("failed to serialize JSONL v4 line: {error}"))
    })?;
    buf.push_str(&line);
    buf.push('\n');
    Ok(())
}
