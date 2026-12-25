//! Reading, staging and removing the rows of a moved session.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use oms_contracts::{
    BranchId, ContentDigest, EffectId, ExecutionContextScope, InjectionReceipt, JournalEntry,
    MAX_SESSION_NOTES, RetentionRecord, RetentionStatus, SessionHeader, SessionId, SessionNote,
};
use oms_move_kernel::{MoveTxId, NodeId, PayloadDigest256};
use oms_sdk::SdkError;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};

use super::{
    bundle::{
        BlobScopeGrants, SessionMoveBlob, SessionMoveBundle, SessionMoveReceiptRecord,
        SnapshotDigestInput, SnapshotVersion, compute_canonical_snapshot_digest,
    },
    error::SessionMoveError,
};
use crate::{
    schema::{
        UNSCOPED_BLOB_SCOPE, context_blob_scope, i64_to_u64, session_blob_scope, sqlite_err,
        u64_to_i64, verify_digest_and_blob_ref,
    },
    session_rows::{
        StoredBlob, TranscriptWriter, collect_referenced_blob_refs, collect_scope_blob_refs,
        insert_branch_metadata_row_tx, insert_checkpoint_row_tx, insert_entry_label_row_tx,
        insert_journal_row_tx, insert_reset_boundary_row_tx, insert_retention_row_tx,
        load_blob_in_scopes, load_branch_metadata_rows_conn, load_checkpoint_rows_conn,
        load_entry_label_rows_conn, load_reset_boundary_rows_conn,
    },
    store::{
        BranchMetadata, EntryLabel, ResetBoundary, SessionIdCounters, StoredCheckpoint,
        StoredReplayAttachment, advance_id_counters_tx, insert_injection_receipt_for_effect_tx,
        insert_replay_attachment_tx, insert_session_note_strict_tx,
        load_replay_attachment_rows_conn, load_session_notes_conn, load_stored_id_counters_conn,
        validate_id_counters, validate_stored_text, verify_blob_persisted_tx,
    },
    transcript_arena::{TranscriptArenaRow, load_transcript_arena_conn},
};

struct AuthoritativeSessionState {
    header: SessionHeader,
    title: Option<String>,
    pinned: bool,
    session_uuid: Option<String>,
    transcript_arena: Vec<TranscriptArenaRow>,
    execution_journal: Vec<JournalEntry>,
    injection_receipts: Vec<SessionMoveReceiptRecord>,
    retention_outbox: Vec<RetentionRecord>,
    blobs: Vec<SessionMoveBlob>,
    replay_attachments: Vec<StoredReplayAttachment>,
    id_counters: Option<SessionIdCounters>,
    retention_scopes: BTreeMap<String, ExecutionContextScope>,
    session_notes: Vec<SessionNote>,
    branch_metadata: Vec<BranchMetadata>,
    entry_labels: Vec<EntryLabel>,
    checkpoints: Vec<StoredCheckpoint>,
    reset_boundaries: Vec<ResetBoundary>,
}

impl AuthoritativeSessionState {
    fn as_digest_input(&self) -> SnapshotDigestInput<'_> {
        SnapshotDigestInput {
            header: &self.header,
            title: self.title.as_deref(),
            pinned: self.pinned,
            session_uuid: self.session_uuid.as_deref(),
            transcript_arena: &self.transcript_arena,
            execution_journal: &self.execution_journal,
            injection_receipts: &self.injection_receipts,
            retention_outbox: &self.retention_outbox,
            blobs: &self.blobs,
            replay_attachments: &self.replay_attachments,
            id_counters: self.id_counters,
            retention_scopes: &self.retention_scopes,
            branch_metadata: &self.branch_metadata,
            entry_labels: &self.entry_labels,
            checkpoints: &self.checkpoints,
            reset_boundaries: &self.reset_boundaries,
            session_notes: &self.session_notes,
        }
    }
}

pub(super) struct BundleExportContext {
    pub(super) tx_id: MoveTxId,
    pub(super) source_node_id: NodeId,
    pub(super) dest_node_id: NodeId,
    pub(super) source_pre_prepare_epoch: u64,
}

pub(super) fn export_session_move_bundle_conn(
    conn: &Connection,
    session_id: SessionId,
    context: &BundleExportContext,
    scope_grants: Option<&BlobScopeGrants>,
) -> Result<SessionMoveBundle, SessionMoveError> {
    let state = read_authoritative_session_state_conn(conn, session_id, scope_grants)?;

    let digest =
        compute_canonical_snapshot_digest(SnapshotVersion::CURRENT, &state.as_digest_input())?;
    let snapshot_digest_bytes = *digest.as_bytes();
    let snapshot_digest_hex = hex::encode(snapshot_digest_bytes);

    Ok(SessionMoveBundle {
        tx_id: context.tx_id.as_u64(),
        source_node_id: context.source_node_id.as_u64(),
        dest_node_id: context.dest_node_id.as_u64(),
        source_pre_prepare_epoch: context.source_pre_prepare_epoch,
        header: state.header,
        title: state.title,
        transcript_arena: state.transcript_arena,
        execution_journal: state.execution_journal,
        injection_receipts: state.injection_receipts,
        retention_outbox: state.retention_outbox,
        blobs: state.blobs,
        replay_attachments: state.replay_attachments,
        id_counters: state.id_counters,
        retention_scopes: state.retention_scopes,
        session_notes: state.session_notes,
        pinned: state.pinned,
        session_uuid: state.session_uuid,
        branch_metadata: state.branch_metadata,
        entry_labels: state.entry_labels,
        checkpoints: state.checkpoints,
        reset_boundaries: state.reset_boundaries,
        snapshot_digest_bytes,
        snapshot_digest_hex,
    })
}

/// Return whether `digest` is what an older build computes for the stored rows of `session_id`.
pub(super) fn has_outdated_snapshot_digest(
    conn: &Connection,
    session_id: SessionId,
    digest: &PayloadDigest256,
    scope_grants: Option<&BlobScopeGrants>,
) -> Result<bool, SessionMoveError> {
    for version in SnapshotVersion::OUTDATED {
        if compute_session_snapshot_from_conn(conn, session_id, version, scope_grants)?.1 == *digest
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn compute_session_snapshot_from_conn(
    conn: &Connection,
    session_id: SessionId,
    version: SnapshotVersion,
    scope_grants: Option<&BlobScopeGrants>,
) -> Result<(u64, PayloadDigest256), SessionMoveError> {
    let state = read_authoritative_session_state_conn(conn, session_id, scope_grants)?;
    let digest = compute_canonical_snapshot_digest(version, &state.as_digest_input())?;
    Ok((state.header.revision, digest))
}

fn read_authoritative_session_state_conn(
    conn: &Connection,
    session_id: SessionId,
    scope_grants: Option<&BlobScopeGrants>,
) -> Result<AuthoritativeSessionState, SessionMoveError> {
    type RawSessionMetaRow = (String, Option<String>, i64, i64, Option<String>);
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let session_row: Option<RawSessionMetaRow> = conn
        .query_row(
            "SELECT header_json, title, revision, pinned, session_uuid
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

    let Some((header_json, title, revision_i64, pinned_i64, session_uuid)) = session_row else {
        return Err(SessionMoveError::SessionNotFound(session_id));
    };
    let pinned = pinned_i64 != 0;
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
    let mut retention_scopes = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT record_json, scope_json FROM retention_outbox
                 WHERE session_id = ?1
                 ORDER BY idempotency_key ASC",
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
            let scope = match scope_json {
                Some(text) => serde_json::from_str(&text)
                    .map_err(|error| SdkError::Internal(format!("corrupt scope_json: {error}")))?,
                None => header.context_scope.clone(),
            };
            retention_scopes.insert(record.idempotency_key.as_str().to_owned(), scope);
            retention_outbox.push(record);
        }
    }

    // 5. Authorized content-addressed blobs for this session, verified against SHA-256!
    let sess_scope = session_blob_scope(session_id);
    let ctx_scope = context_blob_scope(&header.context_scope);
    let allowed_scopes = [sess_scope.as_str(), ctx_scope.as_str(), UNSCOPED_BLOB_SCOPE];

    let mut candidate_blob_refs: BTreeSet<String> = BTreeSet::new();
    collect_scope_blob_refs(conn, &sess_scope, &mut candidate_blob_refs)?;
    if matches!(
        &header.context_scope,
        ExecutionContextScope::Session {
            session_id: sid,
            ..
        } if *sid == session_id
    ) {
        collect_scope_blob_refs(conn, &ctx_scope, &mut candidate_blob_refs)?;
    }
    collect_referenced_blob_refs(
        injection_receipts
            .iter()
            .filter(|rec| !rec.erased)
            .map(|rec| &rec.receipt),
        transcript_arena.iter().map(|row| &row.message),
        &retention_outbox,
        &mut candidate_blob_refs,
    );

    let mut blobs: Vec<SessionMoveBlob> = Vec::new();
    for blob_ref_str in candidate_blob_refs {
        let Some(StoredBlob {
            sha256_hex,
            mut scopes,
            bytes,
        }) = load_blob_in_scopes(conn, &blob_ref_str, &allowed_scopes)?
        else {
            continue;
        };

        if let Some(grants) = scope_grants {
            let granted_for_blob = grants.get(&blob_ref_str);
            scopes.retain(|scope| {
                is_session_owned_blob_scope(
                    session_id,
                    &header.context_scope,
                    scope,
                    &sess_scope,
                    &ctx_scope,
                ) || granted_for_blob.is_some_and(|allowed| allowed.contains(scope))
            });
            if scopes.is_empty() {
                continue;
            }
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
            scopes,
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
    // Confirm every non-deleted retention outbox record's payload blob is present & verified.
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

    // 6. Replay attachments and ID counters. The payloads are blobs in the session scope.
    let replay_attachments = load_replay_attachment_rows_conn(conn, session_id_i64)?;
    for stored in &replay_attachments {
        let payload_ref = &stored.attachment.payload_ref;
        if !exported_set.contains(payload_ref.as_str()) {
            return Err(SessionMoveError::InvalidBundle(format!(
                "missing or unauthorized replay payload blob `{payload_ref}` for transcript entry {}",
                stored.entry_id
            )));
        }
    }
    let id_counters = load_stored_id_counters_conn(conn, session_id_i64)?;
    let session_notes = load_session_notes_conn(conn, session_id_i64)?;

    // 7. Branch provenance metadata, entry labels, checkpoints, and context-reset boundaries.
    let branch_metadata = load_branch_metadata_rows_conn(conn, session_id)?;
    let entry_labels = load_entry_label_rows_conn(conn, session_id)?;
    let checkpoints = load_checkpoint_rows_conn(conn, session_id)?;
    let reset_boundaries = load_reset_boundary_rows_conn(conn, session_id)?;

    Ok(AuthoritativeSessionState {
        header,
        title,
        pinned,
        session_uuid,
        transcript_arena,
        execution_journal,
        injection_receipts,
        retention_outbox,
        blobs,
        replay_attachments,
        id_counters,
        retention_scopes,
        session_notes,
        branch_metadata,
        entry_labels,
        checkpoints,
        reset_boundaries,
    })
}

/// Return whether `scope` belongs exclusively to `session_id` (and is therefore fenced against
/// concurrent writes while `session_id` is frozen or staged).
fn is_session_owned_blob_scope(
    session_id: SessionId,
    context_scope: &ExecutionContextScope,
    scope: &str,
    sess_scope: &str,
    ctx_scope: &str,
) -> bool {
    if scope == sess_scope {
        return true;
    }
    scope == ctx_scope
        && matches!(
            context_scope,
            ExecutionContextScope::Session {
                session_id: sid,
                ..
            } if *sid == session_id
        )
}

pub(super) fn stage_transcript_arena_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    arena_rows: &[TranscriptArenaRow],
) -> Result<(), SessionMoveError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut transcript = TranscriptWriter::new(tx, session_id_i64, arena_rows)?;
    let mut prev_seq: Option<u64> = None;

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
            if ps >= row.seq || !transcript.has_written(ps) {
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

        transcript.insert(row)?;
    }

    Ok(())
}

pub(super) fn stage_execution_journal_tx(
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
        insert_journal_row_tx(tx, session_id_i64, entry)?;
    }
    Ok(())
}

pub(super) fn stage_injection_receipts_tx(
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

pub(super) fn stage_retention_outbox_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    records: &[RetentionRecord],
    scopes: &BTreeMap<String, ExecutionContextScope>,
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
        let scope = scopes.get(record.idempotency_key.as_str());
        insert_retention_row_tx(tx, session_id_i64, record, scope)?;
    }
    Ok(())
}

pub(super) fn stage_replay_state_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    replay_attachments: &[StoredReplayAttachment],
    id_counters: Option<SessionIdCounters>,
) -> Result<(), SessionMoveError> {
    for stored in replay_attachments {
        insert_replay_attachment_tx(tx, session_id, stored)?;
    }
    if let Some(counters) = id_counters {
        validate_id_counters(counters)?;
        advance_id_counters_tx(tx, session_id, counters)?;
    }
    Ok(())
}

pub(super) fn stage_session_notes_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    notes: &[SessionNote],
) -> Result<(), SessionMoveError> {
    if notes.len() > MAX_SESSION_NOTES {
        return Err(SessionMoveError::InvalidBundle(format!(
            "session {session_id} carries {} session notes, exceeding limit {MAX_SESSION_NOTES}",
            notes.len()
        )));
    }
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(notes.len());
    for note in notes {
        note.validate().map_err(SdkError::from)?;
        if !seen_ids.insert(note.id.as_str()) {
            return Err(SessionMoveError::InvalidBundle(format!(
                "duplicate session note `{}` in move bundle for session {session_id}",
                note.id
            )));
        }
        insert_session_note_strict_tx(tx, session_id_i64, note)?;
    }
    Ok(())
}

pub(super) fn stage_session_lifecycle_metadata_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_metadata: &[BranchMetadata],
    entry_labels: &[EntryLabel],
    checkpoints: &[StoredCheckpoint],
    reset_boundaries: &[ResetBoundary],
) -> Result<(), SessionMoveError> {
    for meta in branch_metadata {
        if meta.session_id != session_id
            || meta.branch_id.as_u64() == 0
            || meta
                .parent_branch_id
                .is_some_and(|parent| parent.as_u64() == 0)
            || meta.branch_of_entry_id == Some(0)
        {
            return Err(SessionMoveError::InvalidBundle(format!(
                "invalid branch_metadata row for session {session_id}"
            )));
        }
        insert_branch_metadata_row_tx(tx, meta)?;
    }

    for label in entry_labels {
        if label.session_id != session_id || label.branch_id.as_u64() == 0 || label.entry_id == 0 {
            return Err(SessionMoveError::InvalidBundle(format!(
                "invalid entry_label row for session {session_id}"
            )));
        }
        validate_text("entry label", &label.label)?;
        insert_entry_label_row_tx(tx, label)?;
    }

    for checkpoint in checkpoints {
        if checkpoint.session_id != session_id
            || checkpoint.branch_id.as_u64() == 0
            || checkpoint.entry_id == 0
        {
            return Err(SessionMoveError::InvalidBundle(format!(
                "invalid checkpoint row for session {session_id}"
            )));
        }
        validate_text("checkpoint name", &checkpoint.name)?;
        insert_checkpoint_row_tx(tx, checkpoint)?;
    }

    let mut ordered_boundaries: Vec<&ResetBoundary> = reset_boundaries.iter().collect();
    ordered_boundaries.sort_by_key(|boundary| (boundary.branch_id.as_u64(), boundary.seq));
    for boundary in ordered_boundaries {
        if boundary.session_id != session_id || boundary.branch_id.as_u64() == 0 {
            return Err(SessionMoveError::InvalidBundle(format!(
                "invalid reset_boundary row for session {session_id}"
            )));
        }
        validate_text("reset reason", &boundary.reason)?;
        insert_reset_boundary_row_tx(tx, boundary)?;
    }

    Ok(())
}

fn validate_text(field: &str, text: &str) -> Result<(), SessionMoveError> {
    validate_stored_text(field, text)
        .map_err(|error| SessionMoveError::InvalidBundle(error.to_string()))
}

pub(super) fn purge_session_child_rows_and_blobs_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let sess_scope = session_blob_scope(session_id);
    let sess_branch_scope_pattern = format!("scope:session:{}:branch:%", session_id.as_u64());

    let mut scoped_refs: Vec<String> = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT DISTINCT blob_ref FROM blob_scopes
                 WHERE session_scope = ?1 OR session_scope LIKE ?2",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![sess_scope, sess_branch_scope_pattern], |row| {
                row.get::<_, String>(0)
            })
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
        "DELETE FROM replay_attachments WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM branch_metadata WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM entry_labels WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM session_checkpoints WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM context_reset_boundaries WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    tx.execute(
        "DELETE FROM session_notes WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;

    tx.execute(
        "DELETE FROM blob_scopes WHERE session_scope = ?1 OR session_scope LIKE ?2",
        params![sess_scope, sess_branch_scope_pattern],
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

pub(super) fn purge_session_rows_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    purge_session_child_rows_and_blobs_tx(tx, session_id)?;
    tx.execute(
        "DELETE FROM sessions WHERE session_id = ?1",
        params![session_id_i64],
    )
    .map_err(sqlite_err)?;
    Ok(())
}
