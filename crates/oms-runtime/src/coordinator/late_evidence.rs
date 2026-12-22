//! Journals answers that arrive after a call was recorded. They never change the transcript
//! (RFC-0001 §2.2 rule 5).

use std::{collections::HashMap, time::Duration};

use oms_contracts::{EffectId, EffectLifecycleState, LogicalCallId, TurnId};
use oms_kernel::{EffectCall, LateEvidenceDisposition};
use serde_json::json;
use tokio::sync::mpsc;

use super::session::SessionCoordinator;
use crate::{
    error::RuntimeError,
    kernel_bridge::{content_digest_from_json, digest256_from_content_digest},
    tool_host::{LateReply, LateReplySender},
};

/// A recorded call whose outcome is unknown, so its module may still answer.
pub(super) struct UnresolvedCall {
    pub(super) kernel: EffectCall,
    pub(super) effect_id: EffectId,
    pub(super) turn_id: TurnId,
    pub(super) tool_name: String,
}

pub(super) struct LateEvidence {
    sender: LateReplySender,
    receiver: mpsc::UnboundedReceiver<LateReply>,
    unresolved: HashMap<LogicalCallId, UnresolvedCall>,
}

impl Default for LateEvidence {
    fn default() -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        Self {
            sender,
            receiver,
            unresolved: HashMap::new(),
        }
    }
}

impl LateEvidence {
    pub(super) fn sender(&self) -> LateReplySender {
        self.sender.clone()
    }

    pub(super) fn expect_reply(&mut self, logical_call_id: LogicalCallId, call: UnresolvedCall) {
        self.unresolved.insert(logical_call_id, call);
    }

    /// Whether no call can send an answer any more. Every open call holds a sender.
    fn is_every_call_closed(&self) -> bool {
        self.sender.strong_count() == 1
    }
}

impl SessionCoordinator {
    /// Journal the answers of modules that arrived after their calls were recorded as
    /// `OutcomeUnknown`. Every run does this first and after each batch of tool calls.
    ///
    /// The calls of a dropped run are recorded first.
    pub async fn journal_late_evidence(&mut self) -> Result<(), RuntimeError> {
        self.reconcile_interrupted_run().await?;
        // Asked first, because an answer is in the channel before its call closes.
        let is_every_call_closed = self.late_evidence.is_every_call_closed();
        while let Ok(reply) = self.late_evidence.receiver.try_recv() {
            self.journal_late_reply(reply).await?;
        }
        if is_every_call_closed {
            // The modules of the remaining calls are gone, so nothing will be heard of them.
            self.late_evidence.unresolved.clear();
        }
        Ok(())
    }

    /// Wait at most `limit` for the answers to calls of dropped runs, and journal them. Returns
    /// at once if no such call is open.
    ///
    /// A program calls this before it closes the session, and before it stops the tools, because
    /// a stopped module cannot answer.
    pub async fn finish_late_evidence(&mut self, limit: Duration) -> Result<(), RuntimeError> {
        self.reconcile_interrupted_run().await?;
        // Every open call holds a sender, so without this one the channel closes after the last
        // answer.
        let (sender, receiver) = mpsc::unbounded_channel();
        self.late_evidence.sender = sender;
        let mut open_calls = std::mem::replace(&mut self.late_evidence.receiver, receiver);
        let limit = tokio::time::sleep(limit);
        tokio::pin!(limit);
        loop {
            let reply = tokio::select! {
                biased;
                reply = open_calls.recv() => reply,
                () = &mut limit => None,
            };
            let Some(reply) = reply else {
                return Ok(());
            };
            self.journal_late_reply(reply).await?;
        }
    }

    async fn journal_late_reply(&mut self, late: LateReply) -> Result<(), RuntimeError> {
        let LateReply {
            logical_call_id,
            result,
        } = late;
        let Some(call) = self.late_evidence.unresolved.remove(&logical_call_id) else {
            return Ok(());
        };
        let reply = self.redact_json_value(match result {
            Ok(output) => json!({ "output": output }),
            Err(error) => json!({ "error": error.to_string() }),
        });
        let digest = digest256_from_content_digest(&content_digest_from_json(&reply));
        let LateEvidenceDisposition::JournalOnlyIgnored =
            call.kernel.observe_late_evidence(digest)?;
        let entry = self.make_journal_entry(
            call.turn_id,
            Some(call.effect_id),
            Some(logical_call_id),
            EffectLifecycleState::Recorded,
            json!({
                "kind": "late_tool_evidence",
                "tool_name": call.tool_name,
                "reply": reply,
            }),
        )?;
        // If the caller drops this future now, the next run catches up with the commit.
        self.needs_reconciliation = true;
        self.append_to_journal(entry).await?;
        self.needs_reconciliation = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::{Future, poll_fn},
        pin::pin,
        sync::Arc,
        task::Poll,
    };

    use async_trait::async_trait;
    use oms_contracts::{
        BranchId, ContentBlock, EngineId, ProjectionConstraints, ProviderEvent,
        ProviderFinishReason, ProviderRequestPlan, ProviderTurnResult, SessionId, TokenUsage,
        ToolOutput,
    };
    use oms_kernel::{Digest256, ErrorPayload, ExecutionOwner, ToolId};
    use oms_sdk::{Provider, SdkError, SessionStore};
    use oms_storage_sqlite::SqliteSessionStore;

    use super::*;
    use crate::{
        coordinator::builder::SessionCoordinatorConfig,
        kernel_bridge::{non_empty_error_payload, to_kernel_effect_id, to_kernel_logical_call_id},
    };

    struct AnsweringProvider;

    #[async_trait]
    impl Provider for AnsweringProvider {
        fn provider_id(&self) -> &'static str {
            "answering-provider"
        }

        async fn projection_constraints(
            &self,
            _plan: &ProviderRequestPlan,
        ) -> Result<ProjectionConstraints, SdkError> {
            Ok(ProjectionConstraints::default())
        }

        async fn stream_turn(
            &self,
            _plan: ProviderRequestPlan,
            _event_tx: mpsc::Sender<ProviderEvent>,
        ) -> Result<ProviderTurnResult, SdkError> {
            Ok(ProviderTurnResult {
                response_id: None,
                assistant_content: vec![ContentBlock::Text {
                    text: "done".to_owned(),
                }],
                tool_calls: Vec::new(),
                finish_reason: ProviderFinishReason::Stop,
                usage: TokenUsage::default(),
                replay_attachments: Vec::new(),
                continuation: None,
            })
        }
    }

    fn recorded_unknown_call(logical_call_id: LogicalCallId, effect_id: EffectId) -> EffectCall {
        let digest = Digest256::new(1, 2, 3, 4);
        let mut call = EffectCall::propose(
            to_kernel_logical_call_id(logical_call_id),
            to_kernel_effect_id(effect_id),
            ToolId::new(1),
            digest,
            ExecutionOwner::Host,
            true,
        );
        call.prepare(digest).unwrap();
        call.authorize().unwrap();
        call.commit_dispatch().unwrap();
        let error: ErrorPayload = non_empty_error_payload(503, "unknown", "lost");
        call.recover_uncertain(error).unwrap();
        call.adopt_recorded().unwrap();
        call
    }

    async fn session(store: &SqliteSessionStore) -> SessionCoordinator {
        let config = SessionCoordinatorConfig::new(
            EngineId::new(1),
            SessionId::new(1),
            BranchId::new(1),
            "test-model",
        );
        SessionCoordinator::builder(config, store.clone(), Arc::new(AnsweringProvider))
            .create_session()
            .await
            .unwrap()
    }

    fn unresolved_call(logical_call_id: LogicalCallId) -> UnresolvedCall {
        let effect_id = EffectId::new(900);
        UnresolvedCall {
            kernel: recorded_unknown_call(logical_call_id, effect_id),
            effect_id,
            turn_id: TurnId::new(1),
            tool_name: "wait".to_owned(),
        }
    }

    #[tokio::test]
    async fn a_call_is_forgotten_when_its_module_can_no_longer_answer() {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let mut coordinator = session(&store).await;
        let logical_call_id = LogicalCallId::new(900);
        let open_call = coordinator.late_evidence.sender();
        coordinator
            .late_evidence
            .expect_reply(logical_call_id, unresolved_call(logical_call_id));

        coordinator.journal_late_evidence().await.unwrap();
        assert_eq!(coordinator.late_evidence.unresolved.len(), 1);
        drop(open_call);
        coordinator.journal_late_evidence().await.unwrap();
        assert!(coordinator.late_evidence.unresolved.is_empty());
    }

    #[tokio::test]
    async fn a_limit_beyond_the_clock_is_no_limit() {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let mut coordinator = session(&store).await;
        coordinator
            .finish_late_evidence(Duration::MAX)
            .await
            .unwrap();
    }

    /// The storage task commits the entry although nobody waits for it any more.
    #[tokio::test]
    async fn dropping_the_append_does_not_block_the_next_prompt() {
        let store = SqliteSessionStore::open_in_memory().unwrap();
        let session_id = SessionId::new(1);
        let mut coordinator = session(&store).await;
        let logical_call_id = LogicalCallId::new(900);
        coordinator
            .late_evidence
            .expect_reply(logical_call_id, unresolved_call(logical_call_id));
        coordinator
            .late_evidence
            .sender()
            .send(LateReply {
                logical_call_id,
                result: Ok(ToolOutput::text("late")),
            })
            .unwrap();

        {
            let mut journaling = pin!(coordinator.journal_late_evidence());
            let is_pending =
                poll_fn(|context| Poll::Ready(journaling.as_mut().poll(context).is_pending()))
                    .await;
            assert!(is_pending, "the append runs on another thread");
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while store.load_journal(session_id).await.unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the append must be committed");

        let summary = coordinator.run_turn("next").await.unwrap();
        assert_eq!(summary.final_text, "done");
    }
}
