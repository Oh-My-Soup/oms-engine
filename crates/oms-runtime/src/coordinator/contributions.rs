//! Prompt contributions: planning and receipts.

use std::collections::BTreeSet;

use oms_contracts::{ContentDigest, DeliveryState, EffectId, InjectionReceipt, PromptRegion};
use oms_kernel::ContributionRecord;
use oms_storage_sqlite::{
    UNSCOPED_BLOB_SCOPE, context_blob_scope, is_mode_gate_key, session_blob_scope,
};

use super::session::SessionCoordinator;
use crate::{error::RuntimeError, kernel_bridge::digest256_from_content_digest};

impl SessionCoordinator {
    pub(super) fn is_middleware_receipt(&self, receipt: &InjectionReceipt) -> bool {
        if self
            .historical_middleware_injection_ids
            .contains(&receipt.injection_id)
        {
            return true;
        }
        // A session database may hold receipts without a journaled middleware injection ID. Their
        // ordering key still names the mode gate.
        is_mode_gate_key(&receipt.ordering_key)
    }

    pub(super) fn plan_contributions_for_session(
        &self,
        contributions: Vec<oms_contracts::PromptContribution>,
    ) -> Result<oms_memory_local::FrozenPromptPlan, RuntimeError> {
        let tool_defs = self.provider_tool_descriptors();
        let loader = self.contribution_loader.clone();
        let store_clone = self.store.clone();
        let sid = self.session_id;
        let ctx_scope = context_blob_scope(&self.context_scope);
        let redactor = self.redactor.as_ref();
        let frozen_plan = self.planner.plan_for_session(
            self.session_id,
            self.branch_id,
            &self.system_instructions,
            &tool_defs,
            contributions,
            &self.transcript,
            self.prompt_budget_bytes,
            |blob_ref| {
                let bytes = if let Some(custom_loader) = &loader {
                    match custom_loader.load_bytes(blob_ref) {
                        Ok(bytes) => bytes,
                        Err(oms_sdk::SdkError::NotFound(_)) => store_clone
                            .load_blob_scoped(blob_ref, &session_blob_scope(sid))
                            .or_else(|_| store_clone.load_blob_scoped(blob_ref, &ctx_scope))
                            .or_else(|_| {
                                store_clone.load_blob_scoped(blob_ref, UNSCOPED_BLOB_SCOPE)
                            })?,
                        Err(err) => return Err(err),
                    }
                } else {
                    store_clone
                        .load_blob_scoped(blob_ref, &session_blob_scope(sid))
                        .or_else(|_| store_clone.load_blob_scoped(blob_ref, &ctx_scope))
                        .or_else(|_| store_clone.load_blob_scoped(blob_ref, UNSCOPED_BLOB_SCOPE))?
                };
                // The planner digests, stores and sends these bytes, so redact them first.
                Ok(match redactor {
                    Some(active) => active.redact_bytes(&bytes),
                    None => bytes,
                })
            },
        )?;
        Ok(frozen_plan)
    }

    pub(super) fn stage_frozen_receipt(
        &mut self,
        mut receipt: InjectionReceipt,
        rendered_bytes: &[u8],
        provider_effect_id: Option<EffectId>,
        active_frozen_contributions: &mut Vec<(InjectionReceipt, ContributionRecord)>,
        reused_receipts: &mut Vec<InjectionReceipt>,
    ) -> Result<String, RuntimeError> {
        if let Some(existing) = self.store.load_injection_receipt(&receipt.injection_id)? {
            let existing_id = existing.injection_id.clone();
            let is_erased = self.store.is_receipt_erased(&existing_id)?;
            match existing.delivery_state {
                DeliveryState::CanonicallyAdopted if !is_erased => {
                    if !reused_receipts
                        .iter()
                        .any(|reused| reused.injection_id == existing_id)
                    {
                        reused_receipts.push(existing);
                    }
                    return Ok(existing_id);
                }
                DeliveryState::Frozen if !is_erased => {
                    let cid = self.contribution_id_alloc.allocate()?;
                    let k_rec = ContributionRecord::freeze(
                        cid,
                        digest256_from_content_digest(&existing.rendered_content_digest),
                    );
                    active_frozen_contributions.push((existing, k_rec));
                    return Ok(existing_id);
                }
                DeliveryState::Frozen
                | DeliveryState::Submitted
                | DeliveryState::Acknowledged
                | DeliveryState::CanonicallyAdopted
                | DeliveryState::NotDelivered
                | DeliveryState::DeliveryUnknown => {
                    // The earlier attempt failed, or its content was erased. Preserve its
                    // immutable audit row and mint a distinct attempt-scoped ID for this one!
                    let suffix = provider_effect_id.map_or(0, EffectId::as_u64);
                    receipt.injection_id = format!("{}:e{suffix}", receipt.injection_id);
                }
            }
        }

        let staged_id = receipt.injection_id.clone();
        let cid = self.contribution_id_alloc.allocate()?;
        let k_rec = ContributionRecord::freeze(
            cid,
            digest256_from_content_digest(&receipt.rendered_content_digest),
        );
        let fence = self.storage_fence();
        let new_rev = self.store.store_frozen_receipt_for_effect(
            &fence,
            &receipt,
            rendered_bytes,
            provider_effect_id,
        )?;
        self.observed_rev = new_rev;
        active_frozen_contributions.push((receipt, k_rec));
        Ok(staged_id)
    }

    /// Load the adopted memory receipts that a request repeats: session memory always, and recall
    /// for one turn only if the current run added it (`run_injection_ids`).
    pub(super) fn repeated_memory_receipts(
        &self,
        run_injection_ids: &BTreeSet<String>,
    ) -> Result<Vec<InjectionReceipt>, RuntimeError> {
        let mut receipts = self
            .store
            .load_adopted_receipts(self.session_id, self.branch_id)?;
        receipts.retain(|receipt| {
            !self.is_middleware_receipt(receipt)
                && (!is_turn_local(receipt.placement)
                    || run_injection_ids.contains(&receipt.injection_id))
        });
        Ok(receipts)
    }

    /// Load the session memory that was sent before but never adopted, because its request failed
    /// or a crash hid the outcome. A resend uses the same frozen bytes under a new ID.
    pub(super) fn undelivered_session_memory(&self) -> Result<Vec<InjectionReceipt>, RuntimeError> {
        let mut known: BTreeSet<(String, ContentDigest)> = self
            .repeated_memory_receipts(&BTreeSet::new())?
            .into_iter()
            .map(|receipt| (receipt.ordering_key, receipt.rendered_content_digest))
            .collect();
        let mut receipts = self
            .store
            .load_undelivered_receipts(self.session_id, self.branch_id)?;
        receipts.retain(|receipt| {
            !is_turn_local(receipt.placement)
                && !self.is_middleware_receipt(receipt)
                && !self.revoked_scopes.contains(&receipt.visibility_scope)
                && known.insert((
                    receipt.ordering_key.clone(),
                    receipt.rendered_content_digest.clone(),
                ))
        });
        Ok(receipts)
    }
}

/// Recall that belongs to the turn that asked for it, and not to later ones.
pub(super) const fn is_turn_local(placement: PromptRegion) -> bool {
    matches!(
        placement,
        PromptRegion::TurnLocalRecall | PromptRegion::VolatileTail
    )
}
