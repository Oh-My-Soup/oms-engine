//! Injection receipts: delivery states, adoption and content erasure.

use oms_contracts::{
    BranchId, ContractError, DeliveryState, EffectId, InjectionReceipt, SessionId, StorageFence,
};
use oms_sdk::SdkError;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    SqliteSessionStore,
    blobs::{load_blob_scoped_conn, persist_verified_blob_tx, verify_blob_persisted_tx},
    lease::check_and_bump_fence_tx,
};
use crate::schema::{
    delivery_state_to_db, i64_to_u64, now_unix_ms, session_blob_scope, sqlite_err, u64_to_i64,
    validate_delivery_transition, verify_digest_and_blob_ref,
};

/// Stored injection receipt metadata including deletion-override erasure status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredInjectionReceipt {
    pub receipt: InjectionReceipt,
    pub erased: bool,
    pub erased_at_unix_ms: Option<u64>,
}

impl SqliteSessionStore {
    /// Atomically persist & verify a frozen rendered contribution blob AND commit its
    /// `DeliveryState::Frozen` [`InjectionReceipt`] under fenced CAS prior to `MayHaveDispatched`.
    pub fn store_frozen_receipt(
        &self,
        fence: &StorageFence,
        receipt: &InjectionReceipt,
        content_bytes: &[u8],
    ) -> Result<u64, SdkError> {
        self.store_frozen_receipt_for_effect(fence, receipt, content_bytes, None)
    }

    /// Variant of [`Self::store_frozen_receipt`] that optionally binds the receipt to a specific
    /// `provider_effect_id` (Astra `C2`, `H12`).
    pub fn store_frozen_receipt_for_effect(
        &self,
        fence: &StorageFence,
        receipt: &InjectionReceipt,
        content_bytes: &[u8],
        provider_effect_id: Option<EffectId>,
    ) -> Result<u64, SdkError> {
        if receipt.delivery_state != DeliveryState::Frozen {
            return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                format!(
                    "store_frozen_receipt requires DeliveryState::Frozen, got {:?}",
                    receipt.delivery_state
                ),
            )));
        }
        receipt.validate_delivery_invariants()?;

        let (expected_blob_ref, sha256_hex) =
            verify_digest_and_blob_ref(&receipt.rendered_content_digest, content_bytes)?;
        if receipt.rendered_content_ref != expected_blob_ref {
            return Err(SdkError::InvalidArgument(format!(
                "receipt rendered_content_ref `{}` does not match canonical digest ref `{}`",
                receipt.rendered_content_ref, expected_blob_ref
            )));
        }

        let scope = session_blob_scope(fence.session_id);
        let receipt_json = serde_json::to_string(receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        // RFC-0001 §4.4 Slot 4: persist blob -> verify digest -> commit referencing entry.
        persist_verified_blob_tx(&tx, &expected_blob_ref, &scope, content_bytes, &sha256_hex)?;
        verify_blob_persisted_tx(&tx, &expected_blob_ref, &sha256_hex)?;

        insert_injection_receipt_for_effect_tx(
            &tx,
            fence.session_id,
            fence.branch_id,
            receipt,
            &receipt_json,
            provider_effect_id,
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Record an [`InjectionReceipt`] whose content blob has already been persisted and verified.
    ///
    /// Enforces fenced CAS, delivery-state invariants (`delivered_at` rules), and pre-persisted
    /// blob digest verification.
    pub fn record_injection_receipt(
        &self,
        fence: &StorageFence,
        receipt: &InjectionReceipt,
    ) -> Result<u64, SdkError> {
        self.record_injection_receipt_for_effect(fence, receipt, None)
    }

    /// Variant of [`Self::record_injection_receipt`] that optionally records the associated
    /// `provider_effect_id` on `injection_receipts` (Astra `C2`, `H12`).
    pub fn record_injection_receipt_for_effect(
        &self,
        fence: &StorageFence,
        receipt: &InjectionReceipt,
        provider_effect_id: Option<EffectId>,
    ) -> Result<u64, SdkError> {
        receipt.validate_delivery_invariants()?;

        let receipt_json = serde_json::to_string(receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;

        // Enforce RFC-0001 §4.4 Slot 4: referenced blob must already exist with matching digest.
        verify_blob_persisted_tx(
            &tx,
            &receipt.rendered_content_ref,
            receipt.rendered_content_digest.as_hex(),
        )?;

        insert_injection_receipt_for_effect_tx(
            &tx,
            fence.session_id,
            fence.branch_id,
            receipt,
            &receipt_json,
            provider_effect_id,
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }

    /// Transition an existing [`InjectionReceipt`] along the legal RFC-0001 §2.2 rule 6 lifecycle
    /// under an atomic fenced CAS:
    /// `Frozen -> Submitted -> { Acknowledged -> CanonicallyAdopted | NotDelivered | DeliveryUnknown }`.
    ///
    /// Rejects illegal state transitions and rejects non-null `delivered_at_unix_ms` on
    /// `Frozen`, `Submitted`, `NotDelivered`, or `DeliveryUnknown`.
    pub fn transition_injection_receipt(
        &self,
        fence: &StorageFence,
        injection_id: &str,
        new_state: DeliveryState,
        delivered_at_unix_ms: Option<u64>,
    ) -> Result<(u64, InjectionReceipt), SdkError> {
        self.transition_injection_receipt_for_effect(
            fence,
            injection_id,
            new_state,
            delivered_at_unix_ms,
            None,
        )
    }

    /// Variant of [`Self::transition_injection_receipt`] that optionally records or updates
    /// `provider_effect_id` on the receipt row in the same atomic transaction (Astra `C2`, `H12`).
    pub fn transition_injection_receipt_for_effect(
        &self,
        fence: &StorageFence,
        injection_id: &str,
        new_state: DeliveryState,
        delivered_at_unix_ms: Option<u64>,
        provider_effect_id: Option<EffectId>,
    ) -> Result<(u64, InjectionReceipt), SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        let receipt = transition_receipt_tx(
            &tx,
            fence,
            injection_id,
            new_state,
            delivered_at_unix_ms,
            provider_effect_id,
        )?;

        tx.commit().map_err(sqlite_err)?;
        Ok((new_rev, receipt))
    }

    /// Load the receipts of a branch that were sent to a provider but never adopted: their
    /// request failed, or a crash hid its outcome. Erased receipts are left out.
    ///
    /// The oldest attempt of a contribution comes first.
    pub fn load_undelivered_receipts(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<InjectionReceipt>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT receipt_json
                 FROM injection_receipts
                 WHERE session_id = ?1
                   AND branch_id = ?2
                   AND erased = 0
                   AND delivery_state IN ('Acknowledged', 'NotDelivered', 'DeliveryUnknown')
                 ORDER BY ordering_key ASC, rowid ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64, branch_id_i64], |row| {
                row.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            out.push(receipt);
        }
        Ok(out)
    }

    /// Load all [`InjectionReceipt`]s bound to `(session_id, provider_effect_id)`,
    /// ordered deterministically by `(ordering_key, injection_id)`.
    pub fn load_receipts_for_effect(
        &self,
        session_id: SessionId,
        provider_effect_id: EffectId,
    ) -> Result<Vec<InjectionReceipt>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let effect_id_i64 = u64_to_i64(provider_effect_id.as_u64(), "provider_effect_id")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT receipt_json
                 FROM injection_receipts
                 WHERE session_id = ?1 AND provider_effect_id = ?2
                 ORDER BY ordering_key ASC, injection_id ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64, effect_id_i64], |row| {
                row.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(sqlite_err)?;
            let receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            out.push(receipt);
        }
        Ok(out)
    }

    /// Load a single [`InjectionReceipt`] by ID.
    pub fn load_injection_receipt(
        &self,
        injection_id: &str,
    ) -> Result<Option<InjectionReceipt>, SdkError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT receipt_json FROM injection_receipts WHERE injection_id = ?1",
                params![injection_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;

        match json {
            Some(j) => serde_json::from_str(&j)
                .map(Some)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}"))),
            None => Ok(None),
        }
    }

    /// Return whether the content of a receipt was erased. An unknown receipt was not.
    pub fn is_receipt_erased(&self, injection_id: &str) -> Result<bool, SdkError> {
        let conn = self.lock_conn()?;
        let erased: Option<bool> = conn
            .query_row(
                "SELECT erased FROM injection_receipts WHERE injection_id = ?1",
                params![injection_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        Ok(erased.unwrap_or(false))
    }

    /// Load all `CanonicallyAdopted` [`InjectionReceipt`]s for `(session_id, branch_id)`,
    /// ordered deterministically by `(ordering_key, injection_id)`.
    pub fn load_adopted_receipts(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<InjectionReceipt>, SdkError> {
        let records = self.load_adopted_receipt_records(session_id, branch_id)?;
        Ok(records.into_iter().map(|record| record.receipt).collect())
    }

    /// Load all `CanonicallyAdopted` receipts along with their deletion-override erasure metadata.
    pub fn load_adopted_receipt_records(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<StoredInjectionReceipt>, SdkError> {
        let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
        let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;

        let conn = self.lock_conn()?;
        let mut stmt = conn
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
            .query_map(params![session_id_i64, branch_id_i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (json, erased_int, erased_at_opt) = row.map_err(sqlite_err)?;
            let receipt: InjectionReceipt = serde_json::from_str(&json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            let erased_at_unix_ms = match erased_at_opt {
                Some(ts) => Some(i64_to_u64(ts, "erased_at")?),
                None => None,
            };
            out.push(StoredInjectionReceipt {
                receipt,
                erased: erased_int != 0,
                erased_at_unix_ms,
            });
        }
        Ok(out)
    }

    /// Load the frozen rendered content bytes for an [`InjectionReceipt`], enforcing session scope,
    /// erasure status, and SHA-256 digest verification.
    pub fn load_receipt_content(
        &self,
        injection_id: &str,
        session_id: SessionId,
    ) -> Result<Vec<u8>, SdkError> {
        let conn = self.lock_conn()?;
        let row: Option<(i64, String, i64)> = conn
            .query_row(
                "SELECT session_id, receipt_json, erased
                 FROM injection_receipts
                 WHERE injection_id = ?1",
                params![injection_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;

        let (owner_session_i64, receipt_json, erased) = row.ok_or_else(|| {
            SdkError::NotFound(format!("injection receipt `{injection_id}` not found"))
        })?;

        let owner_session = SessionId::new(i64_to_u64(owner_session_i64, "session_id")?);
        if owner_session != session_id {
            return Err(SdkError::CapabilityDenied(format!(
                "session {session_id} is not authorized to read receipt `{injection_id}` belonging to session {owner_session}"
            )));
        }

        if erased != 0 {
            return Err(SdkError::NotFound(format!(
                "content for injection receipt `{injection_id}` was erased by deletion override"
            )));
        }

        let receipt: InjectionReceipt = serde_json::from_str(&receipt_json)
            .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;

        let scope = session_blob_scope(session_id);
        let bytes = load_blob_scoped_conn(&conn, &receipt.rendered_content_ref, &scope)?;
        verify_digest_and_blob_ref(&receipt.rendered_content_digest, &bytes)?;
        Ok(bytes)
    }

    /// Erase a receipt's retained content bytes and revoke its session blob scope for
    /// user-requested deletion override (RFC-0001 §4.4 Slot 2).
    ///
    /// Returns the new session revision. Fails if the receipt belongs to another session.
    pub fn erase_receipt_content(
        &self,
        fence: &StorageFence,
        injection_id: &str,
    ) -> Result<u64, SdkError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let new_rev = check_and_bump_fence_tx(&tx, fence, true)?;
        let owned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM injection_receipts WHERE injection_id = ?1 AND session_id = ?2",
                params![
                    injection_id,
                    u64_to_i64(fence.session_id.as_u64(), "session_id")?
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        if owned.is_none() {
            return Err(SdkError::NotFound(format!(
                "injection receipt `{injection_id}` not found for session {}",
                fence.session_id
            )));
        }
        erase_receipt_content_tx(&tx, injection_id, now_unix_ms())?;

        tx.commit().map_err(sqlite_err)?;
        Ok(new_rev)
    }
}

/// Move one receipt along the delivery lifecycle. The caller has checked `fence` in `tx`.
pub(super) fn transition_receipt_tx(
    tx: &Transaction<'_>,
    fence: &StorageFence,
    injection_id: &str,
    new_state: DeliveryState,
    delivered_at_unix_ms: Option<u64>,
    provider_effect_id: Option<EffectId>,
) -> Result<InjectionReceipt, SdkError> {
    let session_id_i64 = u64_to_i64(fence.session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
    let effect_id_i64 = match provider_effect_id {
        Some(eid) => Some(u64_to_i64(eid.as_u64(), "provider_effect_id")?),
        None => None,
    };

    let row: Option<String> = tx
        .query_row(
            "SELECT receipt_json FROM injection_receipts
             WHERE injection_id = ?1 AND session_id = ?2 AND branch_id = ?3",
            params![injection_id, session_id_i64, branch_id_i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;

    let current_json = row.ok_or_else(|| {
        SdkError::NotFound(format!(
            "injection receipt `{injection_id}` not found for session {} branch {}",
            fence.session_id, fence.branch_id
        ))
    })?;

    let mut receipt: InjectionReceipt = serde_json::from_str(&current_json)
        .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;

    validate_delivery_transition(receipt.delivery_state, new_state)?;

    let effective_delivered_at = match (receipt.delivery_state, new_state, delivered_at_unix_ms) {
        (DeliveryState::Acknowledged, DeliveryState::CanonicallyAdopted, None) => {
            receipt.delivered_at_unix_ms
        }
        (_, _, ts) => ts,
    };

    receipt.delivery_state = new_state;
    receipt.delivered_at_unix_ms = effective_delivered_at;
    receipt.validate_delivery_invariants()?;

    let updated_json = serde_json::to_string(&receipt).map_err(|error| {
        SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
    })?;
    let delivered_at_i64 = match receipt.delivered_at_unix_ms {
        Some(ts) => Some(u64_to_i64(ts, "delivered_at_unix_ms")?),
        None => None,
    };

    tx.execute(
        "UPDATE injection_receipts
         SET receipt_json = ?1,
             delivery_state = ?2,
             delivered_at = ?3,
             provider_effect_id = COALESCE(?4, provider_effect_id)
         WHERE injection_id = ?5 AND session_id = ?6 AND branch_id = ?7",
        params![
            updated_json,
            delivery_state_to_db(new_state),
            delivered_at_i64,
            effect_id_i64,
            injection_id,
            session_id_i64,
            branch_id_i64
        ],
    )
    .map_err(sqlite_err)?;

    Ok(receipt)
}

fn insert_injection_receipt_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    receipt: &InjectionReceipt,
    receipt_json: &str,
) -> Result<(), SdkError> {
    insert_injection_receipt_for_effect_tx(tx, session_id, branch_id, receipt, receipt_json, None)
}

pub(crate) fn insert_injection_receipt_for_effect_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    receipt: &InjectionReceipt,
    receipt_json: &str,
    provider_effect_id: Option<EffectId>,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;
    let delivered_at_i64 = match receipt.delivered_at_unix_ms {
        Some(ts) => Some(u64_to_i64(ts, "delivered_at_unix_ms")?),
        None => None,
    };
    let effect_id_i64 = match provider_effect_id {
        Some(eid) => Some(u64_to_i64(eid.as_u64(), "provider_effect_id")?),
        None => None,
    };

    tx.execute(
        "INSERT INTO injection_receipts
            (injection_id, session_id, branch_id, ordering_key, receipt_json, delivery_state, delivered_at, erased, erased_at, provider_effect_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, ?8)",
        params![
            receipt.injection_id,
            session_id_i64,
            branch_id_i64,
            receipt.ordering_key,
            receipt_json,
            delivery_state_to_db(receipt.delivery_state),
            delivered_at_i64,
            effect_id_i64
        ],
    )
    .map_err(|error| match &error {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            SdkError::FenceConflict(format!(
                "injection receipt `{}` constraint violation: {error}",
                receipt.injection_id
            ))
        }
        _ => sqlite_err(error),
    })?;

    Ok(())
}

pub(super) fn promote_single_receipt_by_id_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    branch_id_i64: i64,
    injection_id: &str,
) -> Result<(), SdkError> {
    let row: Option<(String, String, i64)> = tx
        .query_row(
            "SELECT delivery_state, receipt_json, erased
             FROM injection_receipts
             WHERE injection_id = ?1 AND session_id = ?2 AND branch_id = ?3",
            params![injection_id, session_id_i64, branch_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (state_str, json, erased) = row.ok_or_else(|| {
        SdkError::NotFound(format!(
            "injection receipt `{injection_id}` not found for session {session_id_i64} branch {branch_id_i64}"
        ))
    })?;

    if !matches!(state_str.as_str(), "Acknowledged" | "CanonicallyAdopted") {
        return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
            format!(
                "stored injection receipt `{injection_id}` is in state `{state_str}`, cannot transition to CanonicallyAdopted"
            ),
        )));
    }

    let mut receipt: InjectionReceipt = serde_json::from_str(&json)
        .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
    if erased == 0 {
        verify_blob_persisted_tx(
            tx,
            &receipt.rendered_content_ref,
            receipt.rendered_content_digest.as_hex(),
        )?;
    }

    if state_str == "Acknowledged" {
        receipt.delivery_state = DeliveryState::CanonicallyAdopted;
        receipt.validate_delivery_invariants()?;
        let updated_json = serde_json::to_string(&receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;
        let delivered_at_i64 = u64_to_i64(
            receipt.delivered_at_unix_ms.unwrap_or(0),
            "delivered_at_unix_ms",
        )?;
        tx.execute(
            "UPDATE injection_receipts
             SET delivery_state = 'CanonicallyAdopted',
                 delivered_at = ?1,
                 receipt_json = ?2
             WHERE injection_id = ?3 AND session_id = ?4 AND branch_id = ?5",
            params![
                delivered_at_i64,
                updated_json,
                injection_id,
                session_id_i64,
                branch_id_i64
            ],
        )
        .map_err(sqlite_err)?;
    }

    Ok(())
}

pub(super) fn promote_inline_receipt_tx(
    tx: &Transaction<'_>,
    session_id: SessionId,
    branch_id: BranchId,
    receipt: &mut InjectionReceipt,
) -> Result<(), SdkError> {
    let session_id_i64 = u64_to_i64(session_id.as_u64(), "session_id")?;
    let branch_id_i64 = u64_to_i64(branch_id.as_u64(), "branch_id")?;

    let existing: Option<(String, bool)> = tx
        .query_row(
            "SELECT delivery_state, erased FROM injection_receipts
             WHERE injection_id = ?1 AND session_id = ?2 AND branch_id = ?3",
            params![receipt.injection_id, session_id_i64, branch_id_i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    // The content of an erased receipt is gone on purpose. That it was delivered stays true.
    let is_erased = existing.as_ref().is_some_and(|(_, erased)| *erased);
    if !is_erased {
        verify_blob_persisted_tx(
            tx,
            &receipt.rendered_content_ref,
            receipt.rendered_content_digest.as_hex(),
        )?;
    }

    match existing.as_ref().map(|(state, _)| state.as_str()) {
        Some("Acknowledged" | "CanonicallyAdopted") => {
            receipt.delivery_state = DeliveryState::CanonicallyAdopted;
            receipt.validate_delivery_invariants()?;
            let updated_json = serde_json::to_string(receipt).map_err(|error| {
                SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
            })?;
            let delivered_at_i64 = u64_to_i64(
                receipt.delivered_at_unix_ms.unwrap_or(0),
                "delivered_at_unix_ms",
            )?;
            tx.execute(
                "UPDATE injection_receipts
                 SET delivery_state = 'CanonicallyAdopted',
                     delivered_at = ?1,
                     receipt_json = ?2
                 WHERE injection_id = ?3 AND session_id = ?4 AND branch_id = ?5",
                params![
                    delivered_at_i64,
                    updated_json,
                    receipt.injection_id,
                    session_id_i64,
                    branch_id_i64
                ],
            )
            .map_err(sqlite_err)?;
        }
        Some(other) => {
            return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                format!(
                    "stored injection receipt `{}` is in state `{other}`, cannot transition to CanonicallyAdopted",
                    receipt.injection_id
                ),
            )));
        }
        None => {
            receipt.delivery_state = DeliveryState::CanonicallyAdopted;
            receipt.validate_delivery_invariants()?;
            let receipt_json = serde_json::to_string(receipt).map_err(|error| {
                SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
            })?;
            insert_injection_receipt_tx(tx, session_id, branch_id, receipt, &receipt_json)?;
        }
    }
    Ok(())
}

pub(super) fn adopt_acknowledged_receipts_tx(
    tx: &Transaction<'_>,
    session_id_i64: i64,
    branch_id_i64: i64,
) -> Result<(), SdkError> {
    let mut to_adopt: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT injection_id, receipt_json FROM injection_receipts
                 WHERE session_id = ?1 AND branch_id = ?2 AND delivery_state = 'Acknowledged'",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64, branch_id_i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            to_adopt.push(row.map_err(sqlite_err)?);
        }
    }

    for (injection_id, json) in to_adopt {
        let mut receipt: InjectionReceipt = serde_json::from_str(&json)
            .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
        receipt.delivery_state = DeliveryState::CanonicallyAdopted;
        receipt.validate_delivery_invariants()?;
        let updated_json = serde_json::to_string(&receipt).map_err(|error| {
            SdkError::Internal(format!("failed to serialize InjectionReceipt: {error}"))
        })?;
        tx.execute(
            "UPDATE injection_receipts
             SET delivery_state = 'CanonicallyAdopted', receipt_json = ?1
             WHERE injection_id = ?2 AND session_id = ?3 AND branch_id = ?4 AND delivery_state = 'Acknowledged'",
            params![updated_json, injection_id, session_id_i64, branch_id_i64],
        )
        .map_err(sqlite_err)?;
    }

    Ok(())
}

pub(super) fn erase_receipt_content_tx(
    tx: &Transaction<'_>,
    injection_id: &str,
    erased_at_unix_ms: u64,
) -> Result<(), SdkError> {
    let row: Option<(i64, String)> = tx
        .query_row(
            "SELECT session_id, receipt_json FROM injection_receipts WHERE injection_id = ?1",
            params![injection_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sqlite_err)?;

    let (session_id_i64, receipt_json) = row.ok_or_else(|| {
        SdkError::NotFound(format!("injection receipt `{injection_id}` not found"))
    })?;

    let receipt: InjectionReceipt = serde_json::from_str(&receipt_json)
        .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;

    let erased_at_i64 = u64_to_i64(erased_at_unix_ms, "erased_at_unix_ms")?;
    tx.execute(
        "UPDATE injection_receipts SET erased = 1, erased_at = ?1 WHERE injection_id = ?2",
        params![erased_at_i64, injection_id],
    )
    .map_err(sqlite_err)?;

    // Check if any OTHER non-erased receipt in the same session still references this blob.
    let mut still_referenced_in_session = false;
    {
        let mut stmt = tx
            .prepare(
                "SELECT receipt_json FROM injection_receipts
                 WHERE session_id = ?1 AND erased = 0 AND injection_id != ?2",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id_i64, injection_id], |columns| {
                columns.get::<_, String>(0)
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let other_json = row.map_err(sqlite_err)?;
            let other: InjectionReceipt = serde_json::from_str(&other_json)
                .map_err(|error| SdkError::Internal(format!("corrupt receipt_json: {error}")))?;
            if other.rendered_content_ref == receipt.rendered_content_ref {
                still_referenced_in_session = true;
                break;
            }
        }
    }

    let session_id = SessionId::new(i64_to_u64(session_id_i64, "session_id")?);
    let scope = session_blob_scope(session_id);

    if !still_referenced_in_session {
        tx.execute(
            "DELETE FROM blob_scopes WHERE blob_ref = ?1 AND session_scope = ?2",
            params![receipt.rendered_content_ref.as_str(), scope],
        )
        .map_err(sqlite_err)?;
    }

    // If no authorized scopes remain for this blob, physically delete the payload bytes.
    let remaining_scopes: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM blob_scopes WHERE blob_ref = ?1",
            params![receipt.rendered_content_ref.as_str()],
            |columns| columns.get(0),
        )
        .map_err(sqlite_err)?;

    if remaining_scopes == 0 {
        tx.execute(
            "DELETE FROM blobs WHERE blob_ref = ?1",
            params![receipt.rendered_content_ref.as_str()],
        )
        .map_err(sqlite_err)?;
    }

    Ok(())
}
