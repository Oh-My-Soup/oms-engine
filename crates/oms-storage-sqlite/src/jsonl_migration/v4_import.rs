//! Import of a JSONL v4 export into the store.

use oms_contracts::{ContractError, EngineId, ExecutionContextScope, LeaseEpoch, SessionHeader};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{
    error::JsonlMigrationError,
    v4_format::{ParsedV4Document, parse_and_validate_v4},
};
use crate::{
    schema::{
        UNSCOPED_BLOB_SCOPE, context_blob_scope, deterministic_session_uuid, session_blob_scope,
        sqlite_err, u64_to_i64, validate_session_uuid,
    },
    session_rows::{
        MAX_IMPORTED_ROW_NUMBER, TranscriptWriter, insert_branch_metadata_row_tx,
        insert_checkpoint_row_tx, insert_entry_label_row_tx, insert_journal_row_tx,
        insert_receipt_row_tx, insert_reset_boundary_row_tx, insert_retention_row_tx,
    },
    store::{
        SqliteSessionStore, advance_id_counters_tx, ensure_session_not_deleted_tx,
        insert_replay_attachment_tx, insert_session_note_strict_tx, persist_verified_blob_tx,
        validate_id_counters, verify_blob_persisted_tx,
    },
};

impl SqliteSessionStore {
    /// Atomically validate and import a versioned OMS v2 **JSONL v4** export into this store
    /// under an active write lease `(writer_id, lease_epoch)` (RFC-0001 §4.4 Slot 4, §8.2).
    ///
    /// Strictly rejects legacy `v3` files, wrong `schema_version`s, corrupt digests, and cyclic or
    /// invalid `(seq, parent_seq)` arena invariants *before* writing any SQLite rows. A file that
    /// was cut off is rejected too, unless an older build without a record count wrote it.
    pub fn import_jsonl_v4(
        &self,
        jsonl_v4: &str,
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<SessionHeader, SdkError> {
        let parsed = parse_and_validate_v4(jsonl_v4)?;
        self.import_parsed_v4(parsed, writer_id, lease_epoch, None, None)
    }

    /// Atomically import an already-validated [`ParsedV4Document`] in a single `BEGIN IMMEDIATE`
    /// transaction, optionally assigning a validated `session_uuid` and remapping ONLY this
    /// imported session's context scope (`header`, imported `blob_scopes`, imported
    /// `injection_receipts`, and imported `retention_outbox`) without touching any other tenant.
    pub(crate) fn import_parsed_v4(
        &self,
        mut parsed: ParsedV4Document,
        writer_id: EngineId,
        lease_epoch: LeaseEpoch,
        session_uuid_override: Option<&str>,
        target_scope_override: Option<ExecutionContextScope>,
    ) -> Result<SessionHeader, SdkError> {
        if writer_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "writer_id",
            )));
        }
        if lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        let mut header = parsed.envelope.header;
        if header.session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "session_id",
            )));
        }
        if header.active_branch_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "active_branch_id",
            )));
        }
        header.lease_holder = writer_id;
        header.lease_epoch = lease_epoch;

        let session_id = header.session_id;
        let session_uuid = match session_uuid_override {
            Some(raw_uuid) => validate_session_uuid(raw_uuid)?,
            None => parsed
                .envelope
                .session_uuid
                .unwrap_or_else(|| deterministic_session_uuid(session_id)),
        };

        let original_context_scope = header.context_scope.clone();
        let original_ctx_blob_scope = context_blob_scope(&original_context_scope);

        if let Some(new_scope) = target_scope_override {
            let new_ctx_blob_scope = context_blob_scope(&new_scope);
            header.context_scope = new_scope.clone();
            // Remap ONLY this imported session's own records in memory before inserting into SQLite.
            for blob in &mut parsed.blobs {
                for scope in &mut blob.scopes {
                    if scope == &original_ctx_blob_scope {
                        new_ctx_blob_scope.clone_into(scope);
                    }
                }
            }
            for rec_line in &mut parsed.adopted_receipts {
                if rec_line.receipt.visibility_scope == original_context_scope {
                    rec_line.receipt.visibility_scope = new_scope.clone();
                }
            }
            for ret_line in &mut parsed.retention_records {
                if ret_line.scope.as_ref() == Some(&original_context_scope) {
                    ret_line.scope = Some(new_scope.clone());
                }
            }
        }

        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        if session_id_i64 > MAX_IMPORTED_ROW_NUMBER {
            return Err(JsonlMigrationError::InvalidFormat {
                line: 1,
                reason: format!(
                    "session ID {session_id} is too large, because new sessions get higher IDs than all existing ones"
                ),
            }
            .into());
        }
        let revision_i64 = u64_to_i64(header.revision, "revision")?;
        let lease_holder_i64 = u64_to_i64(writer_id.as_u64(), "lease_holder")?;
        let lease_epoch_i64 = u64_to_i64(lease_epoch.as_u64(), "lease_epoch")?;
        let header_json = serde_json::to_string(&header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;

        let sess_scope = session_blob_scope(session_id);
        let ctx_scope = context_blob_scope(&header.context_scope);

        // Commit everything atomically inside a single `BEGIN IMMEDIATE` transaction.
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "session {session_id} already exists"
            )));
        }
        ensure_session_not_deleted_tx(&tx, session_id)?;

        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid,
                 move_state, pinned, session_uuid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 'Active', ?7, ?8)",
            params![
                session_id_i64,
                header_json,
                parsed.envelope.title.as_deref(),
                revision_i64,
                lease_holder_i64,
                lease_epoch_i64,
                i64::from(parsed.envelope.pinned),
                session_uuid
            ],
        )
        .map_err(|err| match &err {
            rusqlite::Error::SqliteFailure(code, _)
                if code.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                SdkError::FenceConflict(format!(
                    "imported session {session_id} (UUID `{session_uuid}`) violates uniqueness constraint: {err}"
                ))
            }
            _ => sqlite_err(err),
        })?;

        // Persist & digest-verify all blobs before committing referencing receipts/messages (RFC §8.2).
        for blob in &parsed.blobs {
            for scope in &blob.scopes {
                if scope != &sess_scope && scope != &ctx_scope && scope != UNSCOPED_BLOB_SCOPE {
                    return Err(SdkError::CapabilityDenied(format!(
                        "JSONL v4 blob `{}` carries unauthorized foreign scope `{scope}` for session {session_id}",
                        blob.blob_ref
                    )));
                }
                persist_verified_blob_tx(
                    &tx,
                    &blob.blob_ref,
                    scope,
                    &blob.bytes,
                    &blob.sha256_hex,
                )?;
            }
            verify_blob_persisted_tx(&tx, &blob.blob_ref, &blob.sha256_hex)?;
        }

        let mut transcript =
            TranscriptWriter::new(&tx, session_id_i64, &parsed.transcript_entries)?;
        for row in &parsed.transcript_entries {
            transcript.insert(row)?;
        }

        // Restore CanonicallyAdopted injection receipts (re-verifying persisted blob + session scope).
        for rec_line in &parsed.adopted_receipts {
            if !rec_line.erased {
                verify_blob_persisted_tx(
                    &tx,
                    &rec_line.receipt.rendered_content_ref,
                    rec_line.receipt.rendered_content_digest.as_hex(),
                )?;
                // Ensure the importing session's scope is authorized to read this receipt's blob.
                tx.execute(
                    "INSERT OR IGNORE INTO blob_scopes (blob_ref, session_scope) VALUES (?1, ?2)",
                    params![rec_line.receipt.rendered_content_ref.as_str(), sess_scope],
                )
                .map_err(sqlite_err)?;
            }

            insert_receipt_row_tx(
                &tx,
                session_id_i64,
                rec_line.branch_id,
                &rec_line.receipt,
                rec_line.erased,
                rec_line.erased_at_unix_ms,
            )?;
        }

        // Restore RetentionRecord outbox rows (verifying mandatory payload blobs exist).
        for ret_line in &parsed.retention_records {
            insert_retention_row_tx(
                &tx,
                session_id_i64,
                &ret_line.record,
                ret_line.scope.as_ref(),
            )?;
        }

        // Restore execution_journal entries.
        for j_line in &parsed.journal_entries {
            insert_journal_row_tx(&tx, session_id_i64, &j_line.entry)?;
        }

        for stored in &parsed.replay_attachments {
            insert_replay_attachment_tx(&tx, session_id, stored)?;
        }
        for note in &parsed.session_notes {
            insert_session_note_strict_tx(&tx, session_id_i64, note)?;
        }
        if let Some(counters) = parsed.envelope.id_counters {
            validate_id_counters(counters)?;
            advance_id_counters_tx(&tx, session_id, counters)?;
        }

        for meta in &parsed.branch_metadata {
            insert_branch_metadata_row_tx(&tx, meta)?;
        }
        for label in &parsed.entry_labels {
            insert_entry_label_row_tx(&tx, label)?;
        }
        for checkpoint in &parsed.checkpoints {
            insert_checkpoint_row_tx(&tx, checkpoint)?;
        }
        let mut ordered_boundaries: Vec<_> = parsed.reset_boundaries.iter().collect();
        ordered_boundaries.sort_by_key(|boundary| (boundary.branch_id.as_u64(), boundary.seq));
        for boundary in ordered_boundaries {
            insert_reset_boundary_row_tx(&tx, boundary)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(header)
    }
}
