//! Coordinator-owned provider compaction summarization dispatch (RFC-0001 §2.1, §2.2 rule 1,
//! `R13`, `CS-37`).
//!
//! Mirrors [`super::super::side_question`] so every outbound compaction summarization request
//! allocates fresh session IDs, seals and stores its frozen [`ProviderRequestPlan`] alongside
//! `DispatchCommitted` before I/O, binds kernel approval to `plan_digest`, races against both
//! [`CancelSignal`] and `summary_timeout`, and journals its terminal outcome and token usage.

use std::sync::{Arc, Mutex, PoisonError};

use oms_contracts::{
    CanonicalMessage, ContentBlock, EffectLifecycleState, MessageRole, ProviderEvent,
    ProviderRequestPlan,
};
use oms_sdk::{CancelSignal, SdkError};
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::json;
use tokio::sync::mpsc;

use super::summarizer::{
    CompactionSummarizer, CompactionSummaryOutput, CompactionSummaryRequest,
    ProviderSummaryDispatch,
};
use crate::{
    coordinator::{
        provider_call::ProviderCall,
        request_plan::{REQUEST_PLAN_REF, seal_plan, unsealed_digest},
        session::{SessionCoordinator, now_unix_ms},
    },
    error::RuntimeError,
    kernel_bridge::{content_digest_from_json, digest256_from_content_digest},
};

/// Journal kind of the dispatch entry of a provider-backed compaction summary call.
pub(in crate::coordinator) const COMPACTION_SUMMARY_KIND: &str = "compaction_summary";

impl SessionCoordinator {
    /// Execute a provider-backed compaction summarization request through the full TCB dispatch
    /// order: fresh IDs -> seal plan -> authorize -> store plan & commit `DispatchCommitted` ->
    /// revalidate -> race `stream_turn` against `cancel` and `summary_timeout` -> record terminal
    /// journal entries and token usage.
    pub(super) async fn execute_provider_compaction_summary(
        &mut self,
        summary_req: &CompactionSummaryRequest,
        dispatch: ProviderSummaryDispatch,
        summarizer: &dyn CompactionSummarizer,
        cancel: &CancelSignal,
    ) -> Result<CompactionSummaryOutput, RuntimeError> {
        if cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        let run_id = self.allocate_run_id()?;
        let turn_id = self.allocate_turn_id()?;
        let attempt_id = self.allocate_attempt_id()?;
        let effect_id = self.allocate_effect_id()?;

        let system_text = self.redact_str(&dispatch.system_instruction);
        let user_prompt = self.redact_str(&dispatch.user_prompt);
        let now = now_unix_ms();

        let messages = vec![
            CanonicalMessage {
                entry_id: 1,
                parent_entry_id: None,
                turn_id,
                role: MessageRole::System,
                content: vec![ContentBlock::Text { text: system_text }],
                created_at_unix_ms: now,
                injection_receipts: Vec::new(),
            },
            CanonicalMessage {
                entry_id: 2,
                parent_entry_id: Some(1),
                turn_id,
                role: MessageRole::User,
                content: vec![ContentBlock::Text { text: user_prompt }],
                created_at_unix_ms: now,
                injection_receipts: Vec::new(),
            },
        ];

        let mut plan = ProviderRequestPlan {
            session_id: self.session_id,
            branch_id: self.branch_id,
            run_id,
            turn_id,
            attempt_id,
            model: dispatch.model,
            messages,
            tools: Vec::new(),
            rendered_contributions: Vec::new(),
            replay_attachments: Vec::new(),
            continuation: None,
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: self.authorization_domain.clone(),
            plan_digest: unsealed_digest(),
        };
        let plan_json = seal_plan(&mut plan)?;
        let stored_plan = self.stored_request_plan(&plan, plan_json)?;

        let provider = dispatch.provider;
        let effective_caps = if dispatch.capabilities.is_empty()
            && provider.provider_id() == self.provider.provider_id()
        {
            self.provider_capabilities.as_slice()
        } else {
            dispatch.capabilities.as_slice()
        };

        let approval = self.authorize_provider_request_for(
            provider.provider_id(),
            effective_caps,
            effect_id,
            &plan.plan_digest,
        )?;
        let mut call = ProviderCall::authorized(
            provider.provider_id(),
            turn_id,
            effect_id,
            &plan.plan_digest,
            &mut [],
        )?;
        call.is_side_question = true;
        self.commit_provider_dispatch(
            &mut call,
            json!({
                "kind": COMPACTION_SUMMARY_KIND,
                "provider_id": provider.provider_id(),
                "model": plan.model,
                "mode": summary_req.mode.as_str(),
                "run_id": run_id.as_u64(),
                "attempt_id": attempt_id.as_u64(),
                "plan_digest": plan.plan_digest.as_hex(),
                REQUEST_PLAN_REF: stored_plan.plan_ref.as_str(),
            }),
            stored_plan.blobs,
        )
        .await?;

        if cancel.is_cancelled() {
            let reason = "compaction summarization cancelled before provider I/O";
            #[expect(
                clippy::let_underscore_must_use,
                reason = "cancellation is returned below; the next run reconciles if this write fails"
            )]
            let _ = self
                .record_provider_not_started(
                    call,
                    EffectLifecycleState::Cancelled,
                    json!({
                        "kind": "compaction_summary_cancelled",
                        "non_execution_proven": true,
                        "reason": reason,
                    }),
                    reason,
                )
                .await;
            return Err(RuntimeError::Cancelled);
        }

        if let Err(denied) = self.revalidate_provider_request(&approval) {
            let reason = self.redact_str(&denied.to_string());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "denial is returned below; the next run reconciles if this write fails"
            )]
            let _ = self
                .record_provider_not_started(
                    call,
                    EffectLifecycleState::Denied,
                    json!({
                        "kind": "compaction_summary_denied",
                        "non_execution_proven": true,
                        "error": reason,
                    }),
                    &reason,
                )
                .await;
            return Err(denied);
        }

        call.effect.begin_dispatch()?;

        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let ack_ts_slot: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
        let ack_ts_writer = Arc::clone(&ack_ts_slot);
        let drain_task = tokio::spawn(async move {
            while let Some(ev) = prov_rx.recv().await {
                if let ProviderEvent::RequestAcknowledged {
                    acknowledged_at_unix_ms,
                    ..
                } = ev
                {
                    *ack_ts_writer.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(acknowledged_at_unix_ms);
                }
            }
        });

        let timeout = self.compaction_policy.summary_timeout;
        let mut cancel_wait = cancel.clone();
        let streamed = tokio::select! {
            biased;
            () = cancel_wait.cancelled() => Err(SdkError::Cancelled(
                "compaction summarization cancelled".to_owned(),
            )),
            () = tokio::time::sleep(timeout) => Err(SdkError::TimedOut(format!(
                "compaction summarization timed out after {}ms",
                timeout.as_millis()
            ))),
            res = provider.stream_turn(plan, prov_tx) => res,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "drain task only observes RequestAcknowledged and discards stream deltas"
        )]
        let _ = drain_task.await;
        let observed_ack_ts = *ack_ts_slot.lock().unwrap_or_else(PoisonError::into_inner);

        let turn_result = match streamed {
            Ok(result) => result,
            Err(error) => {
                let was_cancelled =
                    cancel.is_cancelled() || matches!(error, SdkError::Cancelled(_));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the provider error is returned below; the next run reconciles if this write fails"
                )]
                let _ = self
                    .record_provider_failure(call, &error, was_cancelled, observed_ack_ts)
                    .await;
                return if was_cancelled {
                    Err(RuntimeError::Cancelled)
                } else {
                    Err(RuntimeError::from(error))
                };
            }
        };

        let usage = turn_result.usage;
        let response_id = turn_result.response_id.clone();
        let finish_reason = turn_result.finish_reason;
        let mut output = summarizer.build_provider_summary_output(summary_req, &turn_result)?;
        output.summary_text = self.redact_str(&output.summary_text);
        if output.summary_text.trim().is_empty() {
            let err = SdkError::Internal(
                "provider compaction summarizer returned empty summary text".to_owned(),
            );
            #[expect(
                clippy::let_underscore_must_use,
                reason = "empty-summary error is returned below"
            )]
            let _ = self
                .record_provider_failure(call, &err, false, observed_ack_ts)
                .await;
            return Err(RuntimeError::Internal(
                "provider compaction summarizer returned empty summary text".to_owned(),
            ));
        }
        output.usage = Some(usage);

        let summary_digest = content_digest_from_json(&json!(&output.summary_text));
        call.effect
            .complete(digest256_from_content_digest(&summary_digest))?;
        call.effect.adopt_recorded()?;
        let completed = self.make_journal_entry(
            turn_id,
            Some(effect_id),
            None,
            EffectLifecycleState::Completed,
            json!({
                "kind": "compaction_summary_completed",
                "response_id": response_id,
                "finish_reason": finish_reason,
                "usage": usage,
                "summary_digest": summary_digest.as_hex(),
            }),
        )?;
        let recorded = self.make_journal_entry(
            turn_id,
            Some(effect_id),
            None,
            EffectLifecycleState::Recorded,
            json!({ "kind": "compaction_summary_recorded" }),
        )?;
        let commit = GroupedExchangeCommit {
            fence: self.storage_fence(),
            terminal_journal_entries: vec![completed, recorded],
            canonical_messages: Vec::new(),
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            replay_attachments: Vec::new(),
            continuation_update: None,
            id_counters: Some(self.current_id_counters()),
        };
        self.observed_rev = self.commit_grouped_exchange_atomic_async(commit).await?;
        self.needs_reconciliation = false;
        Ok(output)
    }
}
