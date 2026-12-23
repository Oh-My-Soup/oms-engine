//! Copies everything that belongs to a branch into a new branch.

use std::collections::{BTreeSet, HashMap};

use oms_contracts::{
    BranchId, CanonicalMessage, ExecutionContextScope, InjectionReceipt, SessionId,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};

use super::{
    blobs::verify_blob_persisted_tx,
    compaction_epoch::copy_latest_compaction_epoch_tx,
    receipts::insert_injection_receipt_for_effect_tx,
    replay_attachments::{
        has_session_blob, insert_replay_attachment_tx, load_replay_attachment_rows_conn,
    },
};
use crate::{
    schema::{UNSCOPED_BLOB_SCOPE, context_blob_scope, session_blob_scope, sqlite_err, u64_to_i64},
    transcript_arena::collect_blocks_blob_refs,
};

/// Copy the `parent` branch into the `child` branch, which has no rows yet.
///
/// The child gets the canonical messages in order, the scoped blobs that they refer to, the
/// `CanonicallyAdopted` injection receipts under fresh child-scoped `injection_id`s, the replay
/// attachments with their payloads, and the latest compaction epoch. `parent_context` is the scope
/// of the parent session.
pub(super) fn copy_branch_tx(
    tx: &Transaction<'_>,
    parent: (SessionId, BranchId),
    parent_context: &ExecutionContextScope,
    child: (SessionId, BranchId),
) -> Result<(), SdkError> {
    let copy = BranchCopy {
        parent_session_id: parent.0,
        parent_branch_id: parent.1,
        child_session_id: child.0,
        child_branch_id: child.1,
        parent_sess_scope: session_blob_scope(parent.0),
        parent_ctx_scope: context_blob_scope(parent_context),
        child_sess_scope: session_blob_scope(child.0),
    };
    let receipt_id_remap = copy.copy_receipts_tx(tx)?;
    copy.copy_messages_tx(tx, &receipt_id_remap)?;
    copy.copy_replay_attachments_tx(tx)?;
    copy_latest_compaction_epoch_tx(tx, parent, child)
}

struct BranchCopy {
    parent_session_id: SessionId,
    parent_branch_id: BranchId,
    child_session_id: SessionId,
    child_branch_id: BranchId,
    parent_sess_scope: String,
    parent_ctx_scope: String,
    child_sess_scope: String,
}

impl BranchCopy {
    /// Copy adopted contribution receipts with fresh child-scoped `injection_id`s & scoped blobs.
    /// Returns the new ID for each old one.
    fn copy_receipts_tx(&self, tx: &Transaction<'_>) -> Result<HashMap<String, String>, SdkError> {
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
                .query_map(
                    params![
                        u64_to_i64(self.parent_session_id.as_u64(), "session_id")?,
                        u64_to_i64(self.parent_branch_id.as_u64(), "branch_id")?
                    ],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Option<i64>>(2)?,
                        ))
                    },
                )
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
            let child_id = self.child_injection_id(&old_id, &receipt);
            receipt_id_remap.insert(old_id, child_id.clone());

            receipt.injection_id = child_id;
            self.rescope(&mut receipt.visibility_scope);

            if erased_int == 0 {
                verify_blob_persisted_tx(
                    tx,
                    &receipt.rendered_content_ref,
                    receipt.rendered_content_digest.as_hex(),
                )?;
                self.authorize_blob_tx(tx, receipt.rendered_content_ref.as_str())?;
            }

            let child_receipt_json = serde_json::to_string(&receipt).map_err(|error| {
                SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
            })?;
            insert_injection_receipt_for_effect_tx(
                tx,
                self.child_session_id,
                self.child_branch_id,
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
        Ok(receipt_id_remap)
    }

    /// Copy canonical messages in order and authorize their referenced scoped blobs for the child.
    fn copy_messages_tx(
        &self,
        tx: &Transaction<'_>,
        receipt_id_remap: &HashMap<String, String>,
    ) -> Result<(), SdkError> {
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
                .query_map(
                    params![
                        u64_to_i64(self.parent_session_id.as_u64(), "session_id")?,
                        u64_to_i64(self.parent_branch_id.as_u64(), "branch_id")?
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, Option<i64>>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .map_err(sqlite_err)?;
            for row in rows {
                parent_messages.push(row.map_err(sqlite_err)?);
            }
        }

        let new_session_i64 = u64_to_i64(self.child_session_id.as_u64(), "session_id")?;
        let new_branch_i64 = u64_to_i64(self.child_branch_id.as_u64(), "branch_id")?;
        let mut referenced_blobs: BTreeSet<String> = BTreeSet::new();
        let mut entry_id_to_child_seq: HashMap<u64, i64> =
            HashMap::with_capacity(parent_messages.len());

        for (entry_id_i64, parent_entry_opt, msg_json, created_i64) in parent_messages {
            let mut msg: CanonicalMessage = serde_json::from_str(&msg_json)
                .map_err(|error| SdkError::Internal(format!("corrupt message_json: {error}")))?;

            collect_blocks_blob_refs(&msg.content, &mut referenced_blobs);

            for receipt in &mut msg.injection_receipts {
                if let Some(mapped) = receipt_id_remap.get(&receipt.injection_id) {
                    // The child has the blob already, or must not get it because it was erased.
                    receipt.injection_id = mapped.clone();
                } else {
                    referenced_blobs.insert(receipt.rendered_content_ref.as_str().to_owned());
                    receipt.injection_id = self.child_injection_id(&receipt.injection_id, receipt);
                }
                self.rescope(&mut receipt.visibility_scope);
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
                    new_session_i64,
                    new_branch_i64,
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
                self.authorize_blob_tx(tx, &blob_ref_str)?;
            }
        }
        Ok(())
    }

    /// Copy the replay attachments. The child keeps the entry IDs that they cover.
    fn copy_replay_attachments_tx(&self, tx: &Transaction<'_>) -> Result<(), SdkError> {
        let parent_sid_i64 = u64_to_i64(self.parent_session_id.as_u64(), "session_id")?;
        for mut stored in load_replay_attachment_rows_conn(tx, parent_sid_i64)? {
            let payload_ref = &stored.attachment.payload_ref;
            if stored.branch_id != self.parent_branch_id
                || !has_session_blob(tx, &self.parent_sess_scope, payload_ref)?
            {
                continue;
            }
            self.authorize_blob_tx(tx, payload_ref.as_str())?;
            stored.branch_id = self.child_branch_id;
            insert_replay_attachment_tx(tx, self.child_session_id, &stored)?;
        }
        Ok(())
    }

    /// Something that only the parent session could see becomes visible to the child instead.
    fn rescope(&self, scope: &mut ExecutionContextScope) {
        if matches!(
            scope,
            ExecutionContextScope::Session { session_id, .. } if *session_id == self.parent_session_id
        ) {
            *scope = ExecutionContextScope::Session {
                session_id: self.child_session_id,
                branch_id: self.child_branch_id,
            };
        }
    }

    fn authorize_blob_tx(&self, tx: &Transaction<'_>, blob_ref_str: &str) -> Result<(), SdkError> {
        let parent_sess_scope = &self.parent_sess_scope;
        let parent_authorized: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM blob_scopes
                 WHERE blob_ref = ?1 AND session_scope IN (?2, ?3, ?4)
                 LIMIT 1",
                params![
                    blob_ref_str,
                    parent_sess_scope,
                    self.parent_ctx_scope,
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
            params![blob_ref_str, self.child_sess_scope],
        )
        .map_err(sqlite_err)?;
        Ok(())
    }

    /// The ID of a copied receipt, which no other session or branch has.
    fn child_injection_id(&self, parent_injection_id: &str, receipt: &InjectionReceipt) -> String {
        let session_id = self.child_session_id.as_u64();
        let branch_id = self.child_branch_id.as_u64();
        let mut hasher = Sha256::new();
        hasher.update(b"oms-fork-injection-receipt:v1\n");
        hasher.update(session_id.to_be_bytes());
        hasher.update(branch_id.to_be_bytes());
        hasher.update((parent_injection_id.len() as u64).to_be_bytes());
        hasher.update(parent_injection_id.as_bytes());
        hasher.update(receipt.ordering_key.as_bytes());
        hasher.update(b"\n");
        hasher.update(receipt.rendered_content_digest.as_hex().as_bytes());
        let hex_str = hex::encode(hasher.finalize());
        format!("inj:s{session_id}:b{branch_id}:{hex_str:.32}")
    }
}
