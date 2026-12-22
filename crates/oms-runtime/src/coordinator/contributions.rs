//! Prompt contributions: planning, receipts and erasure of a memory scope.

use oms_contracts::{
    DeliveryState, EffectId, EffectLifecycleState, ExecutionContextScope, InjectionReceipt,
};
use oms_kernel::{ContributionRecord, KernelError};
use oms_memory_local::PromptPlanner;
use oms_storage_sqlite::{
    GroupedExchangeCommit, UNSCOPED_BLOB_SCOPE, context_blob_scope, session_blob_scope,
};
use serde_json::json;

use super::session::SessionCoordinator;
use crate::{error::RuntimeError, kernel_bridge::digest256_from_content_digest};

impl SessionCoordinator {
    /// Honor a user deletion override for `scope`: deletes from the memory backend, erases
    /// frozen receipt blobs in SQLite, invalidates any cached continuation, and bumps the
    /// prompt cache epoch (RFC-0001 §4.4 Slot 2).
    pub async fn erase_memory_scope(
        &mut self,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<String>, RuntimeError> {
        if let Some(ref mem) = self.memory {
            mem.delete_scope(scope).await?;
        }
        let erased = self.store.erase_receipts_for_scope(scope)?;
        if !self.revoked_scopes.contains(scope) {
            self.revoked_scopes.push(scope.clone());
        }
        self.continuation = None;
        let mut cfg = self.planner.config().clone();
        cfg.cache_epoch = cfg
            .cache_epoch
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        self.planner = PromptPlanner::new(cfg);

        // Best-effort persist continuation invalidation in SQLite.
        if let Ok(erase_journal) = self.make_journal_entry(
            self.next_turn_id,
            None,
            None,
            EffectLifecycleState::Recorded,
            json!({
                "kind": "memory_scope_erased",
                "erased_count": erased.len(),
            }),
        ) {
            let commit = GroupedExchangeCommit {
                fence: self.storage_fence(),
                terminal_journal_entries: vec![erase_journal],
                canonical_messages: Vec::new(),
                adopted_injection_ids: Vec::new(),
                retention_records: Vec::new(),
                continuation_update: Some(None),
                id_counters: Some(self.current_id_counters()),
            };
            if let Ok(new_rev) = self.commit_grouped_exchange_atomic_async(commit).await {
                self.observed_rev = new_rev;
            }
        }
        Ok(erased)
    }

    pub(super) fn is_middleware_receipt(&self, receipt: &InjectionReceipt) -> bool {
        if self
            .historical_middleware_injection_ids
            .contains(&receipt.injection_id)
        {
            return true;
        }
        // Backwards compatibility for legacy DBs created before `middleware_injection_ids`
        // journal tracking: identify `ModeGateMiddleware` receipts by ordering key suffix.
        receipt.ordering_key.contains(":mode-gate-")
    }

    pub(super) fn plan_contributions_for_session(
        &self,
        contributions: Vec<oms_contracts::PromptContribution>,
    ) -> Result<oms_memory_local::FrozenPromptPlan, RuntimeError> {
        let tool_defs = self.tools.descriptors();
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
                    custom_loader.load_bytes(blob_ref)?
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
            match existing.delivery_state {
                DeliveryState::CanonicallyAdopted => {
                    if !reused_receipts
                        .iter()
                        .any(|reused| reused.injection_id == existing_id)
                    {
                        reused_receipts.push(existing);
                    }
                    return Ok(existing_id);
                }
                DeliveryState::Frozen => {
                    let cid = self.contribution_id_alloc.allocate()?;
                    let k_rec = ContributionRecord::freeze(
                        cid,
                        digest256_from_content_digest(&existing.rendered_content_digest),
                    );
                    active_frozen_contributions.push((existing, k_rec));
                    return Ok(existing_id);
                }
                DeliveryState::Acknowledged => {
                    // Prior failed attempt left this exact receipt `Acknowledged` (`H11`);
                    // reuse its content cleanly in the request plan without re-inserting or
                    // mutating the prior attempt's audit record.
                    if !reused_receipts
                        .iter()
                        .any(|reused| reused.injection_id == existing_id)
                    {
                        reused_receipts.push(existing);
                    }
                    return Ok(existing_id);
                }
                DeliveryState::Submitted
                | DeliveryState::NotDelivered
                | DeliveryState::DeliveryUnknown => {
                    // Preserve the prior failed/cancelled attempt's immutable audit row and
                    // mint a distinct attempt-scoped ID for this retry!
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

    pub(super) fn cancel_frozen_contributions_before_dispatch(
        &mut self,
        active_frozen_contributions: &mut [(InjectionReceipt, ContributionRecord)],
        provider_effect_id: Option<EffectId>,
    ) {
        for (receipt, _k_rec) in active_frozen_contributions.iter_mut() {
            if receipt.delivery_state == DeliveryState::Frozen {
                let fence = self.storage_fence();
                if let Ok((new_rev, updated)) = self.store.transition_injection_receipt_for_effect(
                    &fence,
                    &receipt.injection_id,
                    DeliveryState::NotDelivered,
                    None,
                    provider_effect_id,
                ) {
                    self.observed_rev = new_rev;
                    *receipt = updated;
                }
            }
        }
    }
}
