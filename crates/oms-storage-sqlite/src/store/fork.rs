//! Forks of a session branch into a new session.

use std::collections::{BTreeSet, HashMap};

use oms_contracts::{
    BranchId, CanonicalMessage, ContractError, ExecutionContextScope, InjectionReceipt, LeaseEpoch,
    SessionHeader, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    SqliteSessionStore,
    blobs::verify_blob_persisted_tx,
    compaction_epoch::copy_latest_compaction_epoch_tx,
    receipts::insert_injection_receipt_for_effect_tx,
    replay_attachments::{
        has_session_blob, insert_replay_attachment_tx, load_replay_attachment_rows_conn,
    },
};
use crate::{
    schema::{
        UNSCOPED_BLOB_SCOPE, context_blob_scope, i64_to_u64, now_unix_ms, session_blob_scope,
        sqlite_err, u64_to_i64,
    },
    transcript_arena::collect_message_blob_refs,
};

/// Parent fork lineage metadata recorded on a session created via
/// [`SqliteSessionStore::fork_session`] (Astra `H22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkLineage {
    pub parent_session_id: SessionId,
    pub from_branch_id: BranchId,
    pub label: Option<String>,
}

impl SqliteSessionStore {
    /// Fork an existing session/branch into a brand-new independent `new_session_id` inside a
    /// single `BEGIN IMMEDIATE` transaction (Astra `H22`).
    ///
    /// Copies canonical messages from `(parent_session_id, from_branch_id)` in order into
    /// `(new_session_id, BranchId::initial())`, authorizes all referenced scoped blobs for the
    /// child session, and copies `CanonicallyAdopted` injection receipts with fresh child-scoped
    /// `injection_id`s so `H10` PK collisions are impossible. Replay attachments of the branch are
    /// copied with their payloads.
    pub fn fork_session(
        &self,
        parent_session_id: SessionId,
        from_branch_id: BranchId,
        new_session_id: SessionId,
        label: Option<&str>,
    ) -> Result<SessionHeader, SdkError> {
        if parent_session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "parent_session_id",
            )));
        }
        if from_branch_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "from_branch_id",
            )));
        }
        if new_session_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "new_session_id",
            )));
        }

        let parent_sid_i64 = u64_to_i64(parent_session_id.as_u64(), "parent_session_id")?;
        let from_bid_i64 = u64_to_i64(from_branch_id.as_u64(), "from_branch_id")?;
        let new_sid_i64 = u64_to_i64(new_session_id.as_u64(), "new_session_id")?;
        let child_branch = BranchId::initial();
        let child_bid_i64 = u64_to_i64(child_branch.as_u64(), "branch_id")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        // 1. Verify parent_session_id exists.
        let parent_row: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT header_json, title FROM sessions WHERE session_id = ?1",
                params![parent_sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sqlite_err)?;
        let (parent_header_json, parent_title) = parent_row.ok_or_else(|| {
            SdkError::NotFound(format!("parent session {parent_session_id} not found"))
        })?;
        let parent_header: SessionHeader = serde_json::from_str(&parent_header_json)
            .map_err(|error| SdkError::Internal(format!("corrupt header_json: {error}")))?;

        // 2. Verify from_branch_id exists on parent_session_id.
        let branch_exists = if parent_header.active_branch_id == from_branch_id {
            true
        } else {
            let ct_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM canonical_transcript WHERE session_id = ?1 AND branch_id = ?2",
                    params![parent_sid_i64, from_bid_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let ej_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM execution_journal WHERE session_id = ?1 AND branch_id = ?2",
                    params![parent_sid_i64, from_bid_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            let ir_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM injection_receipts WHERE session_id = ?1 AND branch_id = ?2",
                    params![parent_sid_i64, from_bid_i64],
                    |row| row.get(0),
                )
                .map_err(sqlite_err)?;
            ct_count > 0 || ej_count > 0 || ir_count > 0
        };
        if !branch_exists {
            return Err(SdkError::NotFound(format!(
                "branch {from_branch_id} not found in parent session {parent_session_id}"
            )));
        }

        // 3. Ensure new_session_id does not already exist.
        let child_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                params![new_sid_i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if child_exists.is_some() {
            return Err(SdkError::FenceConflict(format!(
                "session {new_session_id} already exists"
            )));
        }

        // 4. Create independent child session header & row.
        let now = now_unix_ms();
        let child_context_scope = match &parent_header.context_scope {
            ExecutionContextScope::Session { .. } => ExecutionContextScope::Session {
                session_id: new_session_id,
                branch_id: child_branch,
            },
            other => other.clone(),
        };
        let child_header = SessionHeader {
            session_id: new_session_id,
            active_branch_id: child_branch,
            revision: 0,
            lease_holder: parent_header.lease_holder,
            lease_epoch: LeaseEpoch::initial(),
            context_scope: child_context_scope,
            schema_version: parent_header.schema_version.clone(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        };
        let child_header_json = serde_json::to_string(&child_header).map_err(|error| {
            SdkError::Internal(format!("failed to serialize SessionHeader: {error}"))
        })?;
        let child_title = label.map(str::to_owned).or(parent_title);

        tx.execute(
            "INSERT INTO sessions
                (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid,
                 move_state, parent_session_id, fork_from_branch_id, fork_label)
             VALUES (?1, ?2, ?3, 0, ?4, 1, 1, 'Active', ?5, ?6, ?7)",
            params![
                new_sid_i64,
                child_header_json,
                child_title.as_deref(),
                u64_to_i64(child_header.lease_holder.as_u64(), "lease_holder")?,
                parent_sid_i64,
                from_bid_i64,
                label
            ],
        )
        .map_err(sqlite_err)?;

        let parent_sess_scope = session_blob_scope(parent_session_id);
        let parent_ctx_scope = context_blob_scope(&parent_header.context_scope);
        let child_sess_scope = session_blob_scope(new_session_id);

        // 5. Copy adopted contribution receipts with fresh child-scoped `injection_id`s & scoped blobs.
        let mut parent_receipts: Vec<(String, i64, Option<i64>)> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT receipt_json, erased, erased_at
                     FROM injection_receipts
                     WHERE session_id = ?1
                       AND branch_id = ?2
                       AND delivery_state = 'CanonicallyAdopted'
                     ORDER BY ordering_key ASC, injection_id ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![parent_sid_i64, from_bid_i64], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                parent_receipts.push(row.map_err(sqlite_err)?);
            }
        }

        let mut receipt_id_remap: HashMap<String, String> =
            HashMap::with_capacity(parent_receipts.len());

        for (json, erased_int, erased_at_opt) in parent_receipts {
            let mut receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            let old_id = receipt.injection_id.clone();
            let child_id =
                compute_forked_injection_id(new_session_id, child_branch, &old_id, &receipt);
            receipt_id_remap.insert(old_id, child_id.clone());

            receipt.injection_id = child_id;
            if matches!(
                &receipt.visibility_scope,
                ExecutionContextScope::Session { session_id, .. } if *session_id == parent_session_id
            ) {
                receipt.visibility_scope = ExecutionContextScope::Session {
                    session_id: new_session_id,
                    branch_id: child_branch,
                };
            }

            if erased_int == 0 {
                verify_blob_persisted_tx(
                    &tx,
                    &receipt.rendered_content_ref,
                    receipt.rendered_content_digest.as_hex(),
                )?;
                authorize_blob_for_child_tx(
                    &tx,
                    receipt.rendered_content_ref.as_str(),
                    &parent_sess_scope,
                    &parent_ctx_scope,
                    &child_sess_scope,
                )?;
            }

            let child_receipt_json = serde_json::to_string(&receipt).map_err(|error| {
                SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
            })?;
            insert_injection_receipt_for_effect_tx(
                &tx,
                new_session_id,
                child_branch,
                &receipt,
                &child_receipt_json,
                None,
            )?;
            if erased_int != 0 {
                tx.execute(
                    "UPDATE injection_receipts SET erased = 1, erased_at = ?1 WHERE injection_id = ?2",
                    params![erased_at_opt, receipt.injection_id],
                )
                .map_err(sqlite_err)?;
            }
        }

        // 6. Copy canonical messages in order and authorize their referenced scoped blobs for child.
        let mut parent_messages: Vec<(i64, Option<i64>, String, i64)> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT entry_id, parent_entry_id, message_json, created_at
                     FROM canonical_transcript
                     WHERE session_id = ?1 AND branch_id = ?2
                     ORDER BY entry_id ASC, seq ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map(params![parent_sid_i64, from_bid_i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                parent_messages.push(row.map_err(sqlite_err)?);
            }
        }

        let mut referenced_blobs: BTreeSet<String> = BTreeSet::new();
        let mut entry_id_to_child_seq: HashMap<u64, i64> =
            HashMap::with_capacity(parent_messages.len());

        for (entry_id_i64, parent_entry_opt, msg_json, created_i64) in parent_messages {
            let mut msg: CanonicalMessage = serde_json::from_str(&msg_json)
                .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;

            collect_message_blob_refs(&msg, &mut referenced_blobs);

            for receipt in &mut msg.injection_receipts {
                if let Some(mapped) = receipt_id_remap.get(&receipt.injection_id) {
                    receipt.injection_id = mapped.clone();
                } else {
                    receipt.injection_id = compute_forked_injection_id(
                        new_session_id,
                        child_branch,
                        &receipt.injection_id,
                        receipt,
                    );
                }
                if matches!(
                    &receipt.visibility_scope,
                    ExecutionContextScope::Session { session_id, .. } if *session_id == parent_session_id
                ) {
                    receipt.visibility_scope = ExecutionContextScope::Session {
                        session_id: new_session_id,
                        branch_id: child_branch,
                    };
                }
            }

            let child_parent_seq = match msg.parent_entry_id {
                Some(pe) => entry_id_to_child_seq.get(&pe).copied(),
                None => None,
            };
            let child_msg_json = serde_json::to_string(&msg).map_err(|error| {
                SdkError::Internal(format!("failed to serialize CanonicalMessage: {error}"))
            })?;

            tx.execute(
                "INSERT INTO canonical_transcript
                    (session_id, branch_id, entry_id, parent_seq, parent_entry_id, message_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    new_sid_i64,
                    child_bid_i64,
                    entry_id_i64,
                    child_parent_seq,
                    parent_entry_opt,
                    child_msg_json,
                    created_i64
                ],
            )
            .map_err(sqlite_err)?;
            entry_id_to_child_seq.insert(msg.entry_id, tx.last_insert_rowid());
        }

        for blob_ref_str in referenced_blobs {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM blobs WHERE blob_ref = ?1",
                    params![blob_ref_str],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?;
            if exists.is_some() {
                authorize_blob_for_child_tx(
                    &tx,
                    &blob_ref_str,
                    &parent_sess_scope,
                    &parent_ctx_scope,
                    &child_sess_scope,
                )?;
            }
        }

        // 7. Copy the replay attachments. The child keeps the entry IDs that they cover.
        for mut stored in load_replay_attachment_rows_conn(&tx, parent_sid_i64)? {
            let payload_ref = &stored.attachment.payload_ref;
            if stored.branch_id != from_branch_id
                || !has_session_blob(&tx, &parent_sess_scope, payload_ref)?
            {
                continue;
            }
            authorize_blob_for_child_tx(
                &tx,
                payload_ref.as_str(),
                &parent_sess_scope,
                &parent_ctx_scope,
                &child_sess_scope,
            )?;
            stored.branch_id = child_branch;
            insert_replay_attachment_tx(&tx, new_session_id, &stored)?;
        }

        copy_latest_compaction_epoch_tx(
            &tx,
            (parent_session_id, from_branch_id),
            (new_session_id, child_branch),
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok(child_header)
    }

    /// Read the optional parent fork lineage metadata for `session_id` (Astra `H22`).
    pub fn load_session_fork_lineage(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionForkLineage>, SdkError> {
        let sid_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let conn = self.lock_conn()?;
        let row: Option<(Option<i64>, Option<i64>, Option<String>)> = conn
            .query_row(
                "SELECT parent_session_id, fork_from_branch_id, fork_label
                 FROM sessions WHERE session_id = ?1",
                params![sid_i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (parent_opt, branch_opt, label) =
            row.ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        match (parent_opt, branch_opt) {
            (Some(parent), Some(branch)) => Ok(Some(SessionForkLineage {
                parent_session_id: SessionId::new(i64_to_u64(parent, "parent_session_id")?),
                from_branch_id: BranchId::new(i64_to_u64(branch, "fork_from_branch_id")?),
                label,
            })),
            _ => Ok(None),
        }
    }
}

fn authorize_blob_for_child_tx(
    tx: &Transaction<'_>,
    blob_ref_str: &str,
    parent_sess_scope: &str,
    parent_ctx_scope: &str,
    child_sess_scope: &str,
) -> Result<(), SdkError> {
    let parent_authorized: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM blob_scopes
             WHERE blob_ref = ?1 AND session_scope IN (?2, ?3, ?4)
             LIMIT 1",
            params![
                blob_ref_str,
                parent_sess_scope,
                parent_ctx_scope,
                UNSCOPED_BLOB_SCOPE
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if parent_authorized.is_none() {
        return Err(SdkError::CapabilityDenied(format!(
            "parent session scope `{parent_sess_scope}` is not authorized to fork blob `{blob_ref_str}`"
        )));
    }
    tx.execute(
        "INSERT OR IGNORE INTO blob_scopes (blob_ref, session_scope) VALUES (?1, ?2)",
        params![blob_ref_str, child_sess_scope],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

fn compute_forked_injection_id(
    child_session_id: SessionId,
    child_branch_id: BranchId,
    parent_injection_id: &str,
    receipt: &InjectionReceipt,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oms-fork-injection-receipt:v1\n");
    hasher.update(child_session_id.as_u64().to_be_bytes());
    hasher.update(child_branch_id.as_u64().to_be_bytes());
    hasher.update((parent_injection_id.len() as u64).to_be_bytes());
    hasher.update(parent_injection_id.as_bytes());
    hasher.update(receipt.ordering_key.as_bytes());
    hasher.update(b"\n");
    hasher.update(receipt.rendered_content_digest.as_hex().as_bytes());
    let hex_str = hex::encode(hasher.finalize());
    format!(
        "inj:s{}:b{}:{hex_str:.32}",
        child_session_id.as_u64(),
        child_branch_id.as_u64()
    )
}
