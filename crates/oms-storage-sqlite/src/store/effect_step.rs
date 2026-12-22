//! Atomic commit of one step in the lifecycle of an effect (RFC-0001 §2.2).

use oms_contracts::{
    ContentDigest, DeliveryState, EffectId, InjectionReceipt, JournalEntry, StorageFence,
};
use oms_sdk::SdkError;
use rusqlite::{TransactionBehavior, params};

use super::{
    SqliteSessionStore,
    blobs::persist_verified_blob_tx,
    id_counters::{SessionIdCounters, advance_id_counters_tx, validate_id_counters},
    journal::insert_journal_entry_tx,
    lease::check_and_bump_fence_tx,
    receipts::transition_receipt_tx,
};
use crate::schema::{session_blob_scope, sqlite_err, u64_to_i64, verify_digest_and_blob_ref};

/// New delivery state of the contributions that one provider request carries.
#[derive(Debug, Clone)]
pub struct ReceiptDeliveryUpdate {
    pub injection_ids: Vec<String>,
    pub state: DeliveryState,
    pub delivered_at_unix_ms: Option<u64>,
    pub provider_effect_id: EffectId,
}

/// A journal entry and everything that must become durable together with it.
#[derive(Debug, Clone)]
pub struct EffectStepCommit {
    pub fence: StorageFence,
    pub journal_entry: JournalEntry,
    pub receipts: Option<ReceiptDeliveryUpdate>,
    /// Contents that the journal entry names by digest. They are stored in the session scope.
    pub blobs: Vec<Vec<u8>>,
    /// Drop the stored provider continuation.
    pub clear_continuation: bool,
    pub id_counters: Option<SessionIdCounters>,
}

impl SqliteSessionStore {
    /// Commit `step` in one fenced transaction. Returns the new session revision and the updated
    /// receipts in the order of [`ReceiptDeliveryUpdate::injection_ids`].
    pub fn commit_effect_step_atomic(
        &self,
        step: EffectStepCommit,
    ) -> Result<(u64, Vec<InjectionReceipt>), SdkError> {
        let fence = &step.fence;
        if step.journal_entry.session_id != fence.session_id
            || step.journal_entry.branch_id != fence.branch_id
        {
            return Err(SdkError::InvalidArgument(format!(
                "journal entry ({}, {}) does not match storage fence ({}, {})",
                step.journal_entry.session_id,
                step.journal_entry.branch_id,
                fence.session_id,
                fence.branch_id
            )));
        }
        if let Some(counters) = step.id_counters {
            validate_id_counters(counters)?;
        }
        let mut blobs = Vec::with_capacity(step.blobs.len());
        for bytes in &step.blobs {
            let digest = ContentDigest::sha256_of(bytes);
            let (blob_ref, sha256_hex) = verify_digest_and_blob_ref(&digest, bytes)?;
            blobs.push((blob_ref, sha256_hex, bytes));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;
        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        let session_scope = session_blob_scope(fence.session_id);
        for (blob_ref, sha256_hex, bytes) in blobs {
            persist_verified_blob_tx(&tx, &blob_ref, &session_scope, bytes, &sha256_hex)?;
        }
        insert_journal_entry_tx(&tx, step.journal_entry)?;

        let mut updated = Vec::new();
        if let Some(delivery) = &step.receipts {
            for injection_id in &delivery.injection_ids {
                updated.push(transition_receipt_tx(
                    &tx,
                    fence,
                    injection_id,
                    delivery.state,
                    delivery.delivered_at_unix_ms,
                    Some(delivery.provider_effect_id),
                )?);
            }
        }
        if step.clear_continuation {
            tx.execute(
                "UPDATE sessions SET continuation_json = NULL WHERE session_id = ?1",
                params![u64_to_i64(fence.session_id.as_u64(), "session_id")?],
            )
            .map_err(sqlite_err)?;
        }
        if let Some(counters) = step.id_counters {
            advance_id_counters_tx(&tx, fence.session_id, counters)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok((new_rev, updated))
    }
}
