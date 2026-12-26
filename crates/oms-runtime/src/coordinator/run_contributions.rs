//! The prompt contributions of one run: replayed memory, fresh recall and middleware
//! (RFC-0001 §4.4 Slot 2).

use std::collections::BTreeSet;

use oms_contracts::{DeliveryState, EffectId, InjectionReceipt, PromptContribution};
use oms_kernel::ContributionRecord;
use oms_memory_local::PromptPlanner;

use super::{contributions::is_turn_local, session::SessionCoordinator};
use crate::error::RuntimeError;

/// Contributions that the requests of one run carry.
#[derive(Default)]
pub(super) struct RunContributions {
    /// Frozen receipts that no completed exchange has adopted yet.
    pub(super) undelivered: Vec<(InjectionReceipt, ContributionRecord)>,
    /// Memory that an earlier exchange adopted and this run repeats.
    pub(super) replayed: Vec<InjectionReceipt>,
    pub(super) replayed_ids: Vec<String>,
    pub(super) middleware: Vec<InjectionReceipt>,
    pub(super) middleware_ids: Vec<String>,
    /// IDs of all receipts that this run added.
    injection_ids: BTreeSet<String>,
}

impl RunContributions {
    /// The receipts of the next request: replayed memory, then middleware, then new ones.
    pub(super) fn for_request(&self) -> Vec<InjectionReceipt> {
        let mut seen = BTreeSet::new();
        self.replayed
            .iter()
            .chain(&self.middleware)
            .chain(self.undelivered.iter().map(|(receipt, _)| receipt))
            .filter(|receipt| seen.insert(receipt.injection_id.as_str()))
            .cloned()
            .collect()
    }
}

impl SessionCoordinator {
    /// Freeze everything that this run adds to the prompt, before its first request
    /// (`B1`, `R12`, Scenario 11).
    ///
    /// Session memory is queried once per session. Until an exchange has adopted it, a new run
    /// resends the frozen bytes and does not query again. Recall for one turn is queried in every
    /// run, except in a resumed session without `retrieve_memory_on_resume`.
    pub(super) async fn plan_run_contributions(
        &mut self,
        user_prompt: &str,
        first_effect_id: EffectId,
    ) -> Result<RunContributions, RuntimeError> {
        let mut run = RunContributions::default();
        self.replay_adopted_memory(&mut run)?;

        let resend = if self.session_start_memory_retrieved {
            Vec::new()
        } else {
            self.undelivered_session_memory()?
        };
        let first_retrieval = !self.session_start_memory_retrieved && resend.is_empty();
        for mut receipt in resend {
            let rendered_bytes = self
                .store
                .load_receipt_content(&receipt.injection_id, self.session_id)?;
            receipt.delivery_state = DeliveryState::Frozen;
            receipt.delivered_at_unix_ms = None;
            self.stage_for_run(receipt, &rendered_bytes, first_effect_id, &mut run)?;
        }

        if first_retrieval || self.retrieve_memory_every_run {
            if let Some(memory) = &self.memory {
                let mut retrieved = memory
                    .retrieve_contributions(
                        self.session_id,
                        self.branch_id,
                        user_prompt,
                        &self.context_scope,
                    )
                    .await?;
                if !first_retrieval {
                    retrieved.retain(|contribution| is_turn_local(contribution.placement));
                }
                self.freeze_for_run(retrieved, first_effect_id, &mut run)?;
            }
        }

        // Ask the middleware again in every run, also after a resume, and never replay what it
        // said before. A switch of `ModeGateMiddleware` from `Plan` to `Normal` then takes effect
        // at once.
        let mut contributed = Vec::new();
        for middleware in &self.middlewares {
            contributed.append(
                &mut middleware
                    .contribute_prompt(self.session_id, self.branch_id, &self.context_scope)
                    .await?,
            );
        }
        // Inject persisted compaction-surviving `/notes` on every run so additions/removals take
        // effect immediately and never disappear after compaction.
        if let Some(notes_contribution) = self.build_session_notes_contribution()? {
            contributed.push(notes_contribution);
        }
        if !contributed.is_empty() {
            let plan = self.plan_contributions_for_session(contributed)?;
            for (receipt, rendered_bytes) in plan.frozen_receipts {
                let staged_id = self.stage_frozen_receipt(
                    receipt,
                    &rendered_bytes,
                    Some(first_effect_id),
                    &mut run.undelivered,
                    &mut run.middleware,
                )?;
                self.historical_middleware_injection_ids
                    .insert(staged_id.clone());
                if !run.middleware_ids.contains(&staged_id) {
                    run.middleware_ids.push(staged_id);
                }
            }
        }
        Ok(run)
    }

    /// Reload what the exchanges of this run have adopted so far, for its next request.
    pub(super) fn refresh_run_contributions(
        &self,
        run: &mut RunContributions,
    ) -> Result<(), RuntimeError> {
        run.replayed = self.repeated_memory_receipts(&run.injection_ids)?;
        run.replayed
            .retain(|receipt| !self.revoked_scopes.contains(&receipt.visibility_scope));
        run.middleware.clear();
        for injection_id in &run.middleware_ids {
            if let Some(receipt) = self.store.load_injection_receipt(injection_id)? {
                if receipt.delivery_state == DeliveryState::CanonicallyAdopted {
                    run.middleware.push(receipt);
                }
            }
        }
        Ok(())
    }

    /// Re-stage undelivered contributions after a pre-delta provider retry/fallback failure under
    /// fresh `Frozen` attempt-scoped receipts bound to `next_effect_id` while preserving the prior
    /// attempt's `DeliveryUnknown` audit rows intact.
    pub(super) fn restage_undelivered_for_retry(
        &mut self,
        run: &mut RunContributions,
        next_effect_id: EffectId,
    ) -> Result<(), RuntimeError> {
        let previous = std::mem::take(&mut run.undelivered);
        for (mut receipt, _old_record) in previous {
            let old_id = receipt.injection_id.clone();
            let was_middleware = self.is_middleware_receipt(&receipt);
            let bytes = self.store.load_receipt_content(&old_id, self.session_id)?;
            receipt.delivery_state = DeliveryState::Frozen;
            receipt.delivered_at_unix_ms = None;
            if was_middleware {
                // Remove the failed attempt's `DeliveryUnknown` receipt ID from active run
                // tracking while retaining it in `historical_middleware_injection_ids` and SQLite
                // audit history so later tool-loop steps never reload or duplicate failed rows.
                run.middleware_ids.retain(|existing| existing != &old_id);
                run.middleware.retain(|item| item.injection_id != old_id);
                let id = self.stage_frozen_receipt(
                    receipt,
                    &bytes,
                    Some(next_effect_id),
                    &mut run.undelivered,
                    &mut run.middleware,
                )?;
                self.historical_middleware_injection_ids.insert(id.clone());
                if !run.middleware_ids.contains(&id) {
                    run.middleware_ids.push(id);
                }
            } else {
                run.injection_ids.remove(&old_id);
                let id = self.stage_frozen_receipt(
                    receipt,
                    &bytes,
                    Some(next_effect_id),
                    &mut run.undelivered,
                    &mut run.replayed,
                )?;
                run.injection_ids.insert(id);
            }
        }
        Ok(())
    }

    /// Replay adopted session memory without a query to the memory system.
    fn replay_adopted_memory(&mut self, run: &mut RunContributions) -> Result<(), RuntimeError> {
        let mut adopted = self.repeated_memory_receipts(&BTreeSet::new())?;
        let session_id = self.session_id;
        let store = &self.store;
        let replay = self.planner.replay_from_frozen_receipts(
            &adopted,
            &self.revoked_scopes,
            |receipt| store.load_receipt_content(&receipt.injection_id, session_id),
        )?;
        adopted.retain(|receipt| {
            replay
                .replayed_injection_ids
                .contains(&receipt.injection_id)
        });
        run.replayed = adopted;
        run.replayed_ids.clone_from(&replay.replayed_injection_ids);
        if replay.cache_invalidated {
            let mut cfg = self.planner.config().clone();
            cfg.cache_epoch = replay.cache_epoch;
            self.planner = PromptPlanner::new(cfg);
        }
        Ok(())
    }

    fn freeze_for_run(
        &mut self,
        contributions: Vec<PromptContribution>,
        effect_id: EffectId,
        run: &mut RunContributions,
    ) -> Result<(), RuntimeError> {
        if contributions.is_empty() {
            return Ok(());
        }
        let plan = self.plan_contributions_for_session(contributions)?;
        for (receipt, rendered_bytes) in plan.frozen_receipts {
            self.stage_for_run(receipt, &rendered_bytes, effect_id, run)?;
        }
        Ok(())
    }

    fn stage_for_run(
        &mut self,
        receipt: InjectionReceipt,
        rendered_bytes: &[u8],
        effect_id: EffectId,
        run: &mut RunContributions,
    ) -> Result<(), RuntimeError> {
        let staged_id = self.stage_frozen_receipt(
            receipt,
            rendered_bytes,
            Some(effect_id),
            &mut run.undelivered,
            &mut run.replayed,
        )?;
        run.injection_ids.insert(staged_id);
        Ok(())
    }
}
