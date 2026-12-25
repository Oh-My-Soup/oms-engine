//! Side questions that leave the conversation unchanged (`/btw`).

use std::{collections::BTreeSet, sync::Arc};

use oms_contracts::{
    CanonicalMessage, ContentBlock, EffectLifecycleState, MessageRole, ProviderEvent,
    ProviderRequestPlan,
};
use oms_kernel::KernelError;
use oms_storage_sqlite::GroupedExchangeCommit;
use serde_json::json;
use tokio::sync::mpsc;

use super::{
    provider_call::{ProviderCall, ProviderFailureDetails},
    request_plan::{REQUEST_PLAN_REF, seal_plan, unsealed_digest},
    session::{SessionCoordinator, now_unix_ms},
    turn::extract_text_from_blocks,
};
use crate::{
    error::RuntimeError,
    kernel_bridge::{content_digest_from_json, digest256_from_content_digest},
};

/// Journal kind of the dispatch entry of a side question.
pub(super) const SIDE_QUESTION_KIND: &str = "side_question";

impl SessionCoordinator {
    /// Ask the configured provider a question about the current conversation.
    ///
    /// The question and the answer are not added to the transcript, to memory or to the provider
    /// continuation. The request itself is an effect with its own IDs, so its frozen plan and its
    /// outcome are journaled. The plan holds the question. The answer is only returned, redacted
    /// through `self.redactor`, and the journal keeps its digest.
    pub async fn run_side_question(&mut self, question: &str) -> Result<String, RuntimeError> {
        self.reconcile_interrupted_run().await?;
        let run_id = self.allocate_run_id()?;
        let turn_id = self.allocate_turn_id()?;
        let attempt_id = self.allocate_attempt_id()?;
        let effect_id = self.allocate_effect_id()?;

        let mut messages = self.project_messages_for_provider();
        let parent_entry_id = messages.last().map(|msg| msg.entry_id);
        // The entry exists only in this request, so its ID is not allocated.
        let question_entry_id = parent_entry_id
            .unwrap_or(0)
            .max(self.next_entry_id)
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        messages.push(CanonicalMessage {
            entry_id: question_entry_id,
            parent_entry_id,
            turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: self.redact_str(question),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        });

        let mut rendered_contributions = self.repeated_memory_receipts(&BTreeSet::new())?;
        rendered_contributions
            .retain(|receipt| !self.revoked_scopes.contains(&receipt.visibility_scope));

        let mut plan = ProviderRequestPlan {
            session_id: self.session_id,
            branch_id: self.branch_id,
            run_id,
            turn_id,
            attempt_id,
            model: self.model.clone(),
            messages,
            tools: Vec::new(),
            rendered_contributions,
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

        let approval = self.authorize_provider_request(effect_id, &plan.plan_digest)?;
        let provider = Arc::clone(&self.provider);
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
                "kind": SIDE_QUESTION_KIND,
                "provider_id": provider.provider_id(),
                "run_id": run_id.as_u64(),
                "attempt_id": attempt_id.as_u64(),
                "plan_digest": plan.plan_digest.as_hex(),
                REQUEST_PLAN_REF: stored_plan.plan_ref.as_str(),
            }),
            stored_plan.blobs,
        )
        .await?;

        if let Err(denied) = self.revalidate_provider_request(&approval) {
            let reason = self.redact_str(&denied.to_string());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the denial is returned below, and the next run reconciles a call without a terminal entry"
            )]
            let _ = self
                .record_provider_not_started(
                    call,
                    EffectLifecycleState::Denied,
                    json!({
                        "kind": "side_question_denied",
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
        let drain_task = tokio::spawn(async move { while prov_rx.recv().await.is_some() {} });
        let streamed = provider.stream_turn(plan, prov_tx).await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the drain task only discards events, so its join result carries no information"
        )]
        let _ = drain_task.await;

        let turn_result = match streamed {
            Ok(turn_result) => turn_result,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the provider error is returned below, and the next run reconciles a call without a terminal entry"
                )]
                let _ = self
                    .record_provider_failure(
                        call,
                        &error,
                        ProviderFailureDetails {
                            cancelled: false,
                            acknowledged_at: None,
                            emitted_any_delta: false,
                            stream_stalled: false,
                        },
                    )
                    .await;
                return Err(RuntimeError::from(error));
            }
        };

        let content = self.redact_content_blocks(turn_result.assistant_content);
        let answer = self.redact_str(&extract_text_from_blocks(&content));
        let answer_digest = content_digest_from_json(&json!(answer));
        call.effect
            .complete(digest256_from_content_digest(&answer_digest))?;
        call.effect.adopt_recorded()?;
        let completed = self.make_journal_entry(
            turn_id,
            Some(effect_id),
            None,
            EffectLifecycleState::Completed,
            json!({
                "kind": "side_question_completed",
                "response_id": turn_result.response_id,
                "finish_reason": turn_result.finish_reason,
                "answer_digest": answer_digest.as_hex(),
            }),
        )?;
        let recorded = self.make_journal_entry(
            turn_id,
            Some(effect_id),
            None,
            EffectLifecycleState::Recorded,
            json!({ "kind": "side_question_recorded" }),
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
        Ok(answer)
    }
}
