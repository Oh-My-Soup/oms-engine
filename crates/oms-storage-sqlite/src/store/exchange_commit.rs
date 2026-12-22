//! Atomic commits of messages with their journal entries, receipts and retention records.

use std::collections::HashSet;

use oms_contracts::{
    BranchId, CanonicalMessage, ContentDigest, Continuation, ContractError, DeliveryState,
    JournalEntry, MessageRole, ReplayAttachment, RetentionRecord, RetentionStatus, SessionHeader,
    SessionId, StorageFence,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    SqliteSessionStore,
    blobs::{persist_verified_blob_tx, verify_blob_persisted_tx},
    id_counters::{SessionIdCounters, advance_id_counters_tx, validate_id_counters},
    journal::insert_journal_entry_tx,
    lease::check_and_bump_fence_tx,
    receipts::{
        adopt_acknowledged_receipts_tx, promote_inline_receipt_tx, promote_single_receipt_by_id_tx,
    },
    replay_attachments::{StoredReplayAttachment, insert_replay_attachment_tx},
    retention::{insert_retention_record_tx, verify_retention_blob_authorized_tx},
};
use crate::schema::{
    blob_ref_for_digest, context_blob_scope, session_blob_scope, sqlite_err, u64_to_i64,
};

/// Atomic multi-message exchange, journal, targeted receipt adoption, retention outbox,
/// continuation, and ID-counter commit bundle (Astra `C1`, `C2`, `H12`, `H13`).
#[derive(Debug, Clone)]
pub struct GroupedExchangeCommit {
    pub fence: StorageFence,
    pub terminal_journal_entries: Vec<JournalEntry>,
    pub canonical_messages: Vec<CanonicalMessage>,
    pub adopted_injection_ids: Vec<String>,
    pub retention_records: Vec<RetentionRecord>,
    pub continuation_update: Option<Option<Continuation>>,
    pub id_counters: Option<SessionIdCounters>,
    /// Attachments that belong to the assistant message of this commit. Their payloads must
    /// already be stored in the session scope.
    pub replay_attachments: Vec<ReplayAttachment>,
}

impl SqliteSessionStore {
    /// Read the optional persisted provider [`Continuation`] for `session_id` (Astra `C1`/`C2`).
    pub fn load_continuation(
        &self,
        session_id: SessionId,
    ) -> Result<Option<Continuation>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT continuation_json FROM sessions WHERE session_id = ?1",
                params![session_id_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        let opt_json =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        match opt_json {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|error| SdkError::Internal(format!("corrupt continuation_json: {error}"))),
            None => Ok(None),
        }
    }

    /// Atomically commit a grouped exchange — multiple terminal journal entries, multiple
    /// canonical messages (each serialized once with its scoped content-addressed blob persisted
    /// in the same transaction), targeted adoption of ONLY `adopted_injection_ids`, verified
    /// retention outbox records, optional continuation update, monotonic ID counters, and replay
    /// attachments — inside a single `BEGIN IMMEDIATE` transaction (Astra `C1`, `C2`, `H12`, `H13`).
    pub fn commit_grouped_exchange_atomic(
        &self,
        mut commit: GroupedExchangeCommit,
    ) -> Result<u64, SdkError> {
        let fence = commit.fence.clone();

        for entry in &commit.terminal_journal_entries {
            if entry.session_id != fence.session_id || entry.branch_id != fence.branch_id {
                return Err(SdkError::InvalidArgument(format!(
                    "journal entry ({}, {}) does not match storage fence ({}, {})",
                    entry.session_id, entry.branch_id, fence.session_id, fence.branch_id
                )));
            }
        }

        let mut seen_entry_ids: HashSet<u64> =
            HashSet::with_capacity(commit.canonical_messages.len());
        for message in &commit.canonical_messages {
            if message.entry_id == 0 {
                return Err(SdkError::InvalidArgument(
                    "canonical message entry_id must be >= 1".to_owned(),
                ));
            }
            if !seen_entry_ids.insert(message.entry_id) {
                return Err(SdkError::InvalidArgument(format!(
                    "duplicate canonical message entry_id {} in grouped commit",
                    message.entry_id
                )));
            }
            if let Some(parent_id) = message.parent_entry_id {
                if parent_id >= message.entry_id {
                    return Err(SdkError::InvalidArgument(format!(
                        "canonical transcript acyclicity violated: parent_entry_id ({parent_id}) must be < entry_id ({})",
                        message.entry_id
                    )));
                }
            }
            for receipt in &message.injection_receipts {
                receipt.validate_delivery_invariants()?;
                if !matches!(
                    receipt.delivery_state,
                    DeliveryState::Acknowledged | DeliveryState::CanonicallyAdopted
                ) {
                    return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                        format!(
                            "cannot canonically adopt injection receipt `{}` in state {:?}; requires Acknowledged",
                            receipt.injection_id, receipt.delivery_state
                        ),
                    )));
                }
            }
        }

        for record in &commit.retention_records {
            if record.session_id != fence.session_id {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{}` session_id {} does not match fence {}",
                    record.idempotency_key, record.session_id, fence.session_id
                )));
            }
            if record.status == RetentionStatus::BackendAcknowledged
                && record.acknowledged_at_unix_ms.is_none()
            {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{}` is BackendAcknowledged without acknowledged_at_unix_ms",
                    record.idempotency_key
                )));
            }
        }

        if let Some(counters) = commit.id_counters {
            validate_id_counters(counters)?;
        }

        let assistant = commit
            .canonical_messages
            .iter()
            .find(|message| message.role == MessageRole::Assistant)
            .map(|message| (message.entry_id, message.created_at_unix_ms));
        if assistant.is_none() && !commit.replay_attachments.is_empty() {
            return Err(SdkError::InvalidArgument(
                "replay attachments need the assistant message they belong to".to_owned(),
            ));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Validate StorageFence & bump sessions.revision atomically.
        let new_rev = check_and_bump_fence_tx(&tx, &fence, true)?;

        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let sess_scope = session_blob_scope(fence.session_id);
        let ctx_scope = load_session_context_scope_tx(&tx, session_id_i64)?;

        // 2. Promote ONLY the exact `adopted_injection_ids` (NEVER blanket-promoting other branch receipts!).
        let mut seen_adopted: HashSet<String> =
            HashSet::with_capacity(commit.adopted_injection_ids.len());
        for inj_id in &commit.adopted_injection_ids {
            if !seen_adopted.insert(inj_id.clone()) {
                continue;
            }
            promote_single_receipt_by_id_tx(&tx, session_id_i64, branch_id_i64, inj_id)?;
        }

        // 3. Insert ALL terminal journal entries.
        for entry in commit.terminal_journal_entries {
            insert_journal_entry_tx(&tx, entry)?;
        }

        // 4. For EVERY canonical message: promote any explicitly attached inline receipts,
        //    serialize the message ONCE, persist its scoped content-addressed blob matching
        //    `blob:sha256:<sha256(bytes)>`, and insert into `canonical_transcript`.
        for message in &mut commit.canonical_messages {
            for receipt in &mut message.injection_receipts {
                promote_inline_receipt_tx(&tx, fence.session_id, fence.branch_id, receipt)?;
            }

            let message_json = serde_json::to_string(message).map_err(|error| {
                SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
            })?;
            let msg_bytes = message_json.as_bytes();
            let msg_digest = ContentDigest::sha256_of(msg_bytes);
            let msg_blob_ref = blob_ref_for_digest(&msg_digest)?;
            persist_verified_blob_tx(
                &tx,
                &msg_blob_ref,
                &sess_scope,
                msg_bytes,
                msg_digest.as_hex(),
            )?;
            verify_blob_persisted_tx(&tx, &msg_blob_ref, msg_digest.as_hex())?;

            insert_canonical_message_tx(
                &tx,
                fence.session_id,
                fence.branch_id,
                message,
                &message_json,
            )?;
        }

        // 5. Verify EVERY retention record's `payload_ref` matches a persisted & authorized blob,
        //    then insert idempotently into `retention_outbox`.
        for record in commit.retention_records {
            if record.status != RetentionStatus::Deleted {
                verify_retention_blob_authorized_tx(
                    &tx,
                    &record.payload_ref,
                    &sess_scope,
                    &ctx_scope,
                )?;
            }
            insert_retention_record_tx(&tx, &record)?;
        }

        // 6. Optional continuation update.
        if let Some(cont_opt) = commit.continuation_update {
            let cont_json = match cont_opt {
                Some(continuation) => {
                    Some(serde_json::to_string(&continuation).map_err(|error| {
                        SdkError::Internal(format!("failed to serialize Continuation: {error}"))
                    })?)
                }
                None => None,
            };
            tx.execute(
                "UPDATE sessions SET continuation_json = ?1 WHERE session_id = ?2",
                params![cont_json, session_id_i64],
            )
            .map_err(sqlite_err)?;
        }

        // 7. Optional monotonic ID counter update.
        if let Some(counters) = commit.id_counters {
            advance_id_counters_tx(&tx, fence.session_id, counters)?;
        }

        // 8. Replay attachments of the assistant message.
        if let Some((entry_id, created_at_unix_ms)) = assistant {
            for attachment in commit.replay_attachments {
                insert_replay_attachment_tx(
                    &tx,
                    fence.session_id,
                    &StoredReplayAttachment {
                        branch_id: fence.branch_id,
                        entry_id,
                        created_at_unix_ms,
                        attachment,
                    },
                )?;
            }
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    pub(super) fn commit_exchange_atomic_sync(
        &self,
        fence: &StorageFence,
        mut message: CanonicalMessage,
        journal_entry: JournalEntry,
        retention_outbox: Vec<RetentionRecord>,
    ) -> Result<u64, SdkError> {
        if journal_entry.session_id != fence.session_id
            || journal_entry.branch_id != fence.branch_id
        {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                journal_entry.session_id,
                journal_entry.branch_id,
                fence.session_id,
                fence.branch_id
            )));
        }
        if message.entry_id == 0 {
            return Err(SdkError::InvalidArgument(
                "canonical message entry_id must be >= 1".to_owned(),
            ));
        }
        if let Some(parent_id) = message.parent_entry_id {
            if parent_id >= message.entry_id {
                return Err(SdkError::InvalidArgument(format!(
                    "canonical transcript acyclicity violated: parent_entry_id ({parent_id}) must be < entry_id ({})",
                    message.entry_id
                )));
            }
        }

        for receipt in &message.injection_receipts {
            receipt.validate_delivery_invariants()?;
            if !matches!(
                receipt.delivery_state,
                DeliveryState::Acknowledged | DeliveryState::CanonicallyAdopted
            ) {
                return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                    format!(
                        "cannot canonically adopt injection receipt `{}` in state {:?}; requires Acknowledged",
                        receipt.injection_id, receipt.delivery_state
                    ),
                )));
            }
        }

        for record in &retention_outbox {
            if record.session_id != fence.session_id {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{}` session_id {} does not match fence {}",
                    record.idempotency_key, record.session_id, fence.session_id
                )));
            }
            if record.status == RetentionStatus::BackendAcknowledged
                && record.acknowledged_at_unix_ms.is_none()
            {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{}` is BackendAcknowledged without acknowledged_at_unix_ms",
                    record.idempotency_key
                )));
            }
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Atomic fenced CAS check + revision bump.
        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let sess_scope = session_blob_scope(fence.session_id);
        let ctx_scope = load_session_context_scope_tx(&tx, session_id_i64)?;

        // 2. Validate & adopt explicitly referenced injection receipts on the message.
        //    When `message.injection_receipts` is non-empty, promote ONLY those specific receipt
        //    IDs (Astra `H12`). Keep fallback branch promotion ONLY when `injection_receipts` is
        //    empty for backwards compatibility with callers not yet on `commit_grouped_exchange_atomic`.
        let has_explicit_receipts = !message.injection_receipts.is_empty();
        for receipt in &mut message.injection_receipts {
            promote_inline_receipt_tx(&tx, fence.session_id, fence.branch_id, receipt)?;
        }

        // 3. Backwards-compatible adoption only when no explicit receipt list was supplied.
        if !has_explicit_receipts {
            adopt_acknowledged_receipts_tx(&tx, session_id_i64, branch_id_i64)?;
        }

        // 4. Serialize canonical message ONCE, persist its scoped blob when retention records are
        //    enqueued (Astra `H13`), and insert into `canonical_transcript`.
        let message_json = serde_json::to_string(&message).map_err(|error| {
            SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
        })?;

        if !retention_outbox.is_empty() {
            let msg_bytes = message_json.as_bytes();
            let msg_digest = ContentDigest::sha256_of(msg_bytes);
            let msg_blob_ref = blob_ref_for_digest(&msg_digest)?;
            persist_verified_blob_tx(
                &tx,
                &msg_blob_ref,
                &sess_scope,
                msg_bytes,
                msg_digest.as_hex(),
            )?;
            verify_blob_persisted_tx(&tx, &msg_blob_ref, msg_digest.as_hex())?;
        }

        insert_canonical_message_tx(
            &tx,
            fence.session_id,
            fence.branch_id,
            &message,
            &message_json,
        )?;

        // 5. Insert terminal journal entry into `execution_journal`.
        insert_journal_entry_tx(&tx, journal_entry)?;

        // 6. Verify referenced payload blobs and enqueue retention outbox records idempotently.
        for record in retention_outbox {
            if record.status != RetentionStatus::Deleted {
                verify_retention_blob_authorized_tx(
                    &tx,
                    &record.payload_ref,
                    &sess_scope,
                    &ctx_scope,
                )?;
            }
            insert_retention_record_tx(&tx, &record)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }
}

fn load_session_context_scope_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
) -> Result<String, SdkError> {
    let header_json: String = tx
        .query_row(
            "SELECT header_json FROM sessions WHERE session_id = ?1",
            params![session_id_i64],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    let header: SessionHeader = serde_json::from_str(&header_json)
        .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;
    Ok(context_blob_scope(&header.context_scope))
}

fn insert_canonical_message_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    message: &CanonicalMessage,
    message_json: &str,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;

    let parent_seq_i64: Option<i64> = if let Some(parent_entry_id) = message.parent_entry_id {
        let parent_entry_i64 = u64_to_i64(parent_entry_id, "parent_entry_id")?;
        let found: Option<i64> = tx
            .query_row(
                "SELECT seq FROM canonical_transcript
                 WHERE session_id = ?1 AND branch_id = ?2 AND entry_id = ?3",
                params![session_id_i64, branch_id_i64, parent_entry_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        if let Some(seq) = found {
            Some(seq)
        } else {
            // Fallback for cross-branch forks referencing an ancestor entry in the same session.
            let cross_branch: Option<i64> = tx
                .query_row(
                    "SELECT seq FROM canonical_transcript
                     WHERE session_id = ?1 AND entry_id = ?2
                     ORDER BY seq ASC LIMIT 1",
                    params![session_id_i64, parent_entry_i64],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            Some(cross_branch.ok_or_else(|| {
                SdkError::InvalidArgument(format!(
                    "parent_entry_id {parent_entry_id} not found in canonical_transcript for session {session_id}"
                ))
            })?)
        }
    } else {
        None
    };

    let entry_id_i64 = u64_to_i64(message.entry_id, "entry_id")?;
    let parent_entry_i64 = match message.parent_entry_id {
        Some(parent_id) => Some(u64_to_i64(parent_id, "parent_entry_id")?),
        None => None,
    };
    let msg_created_i64 = u64_to_i64(message.created_at_unix_ms, "created_at_unix_ms")?;

    tx.execute(
        "INSERT INTO canonical_transcript
            (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            session_id_i64,
            branch_id_i64,
            entry_id_i64,
            parent_seq_i64,
            parent_entry_i64,
            message_json,
            msg_created_i64
        ],
    )
    .map_err(|error| match &error {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            SdkError::FenceConflict(format!(
                "canonical transcript constraint violation (duplicate entry_id or invalid parent): {error}"
            ))
        }
        _ => sqlite_err(error),
    })?;

    Ok(())
}
