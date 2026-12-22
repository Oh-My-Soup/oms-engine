//! Side questions that leave the session unchanged (`/btw`).

use oms_contracts::{
    CanonicalMessage, ContentBlock, ContentDigest, InjectionReceipt, MessageRole, ProviderEvent,
    ProviderRequestPlan,
};
use oms_kernel::KernelError;
use tokio::sync::mpsc;

use super::{
    session::{SessionCoordinator, now_unix_ms},
    turn::extract_text_from_blocks,
};
use crate::{error::RuntimeError, kernel_bridge::content_digest_from_json};

impl SessionCoordinator {
    /// Execute a read-only, non-persisted `/btw` side question against the configured provider
    /// using the current transcript projection (`H32`).
    ///
    /// Guarantees ZERO mutations to SQLite (`canonical_transcript`, `execution_journal`,
    /// `retention_outbox`, `sessions.revision`, `sessions.continuation_json`) or coordinator
    /// in-memory state, uses NO continuation token, and redacts the question and the returned
    /// response text through `self.redactor`.
    pub async fn run_side_question(&self, question: &str) -> Result<String, RuntimeError> {
        let mut messages = self.project_messages_for_provider();
        let parent_entry_id = messages.last().map(|msg| msg.entry_id);
        let ephemeral_entry_id = parent_entry_id
            .unwrap_or(0)
            .max(self.next_entry_id)
            .checked_add(1)
            .ok_or(RuntimeError::Kernel(KernelError::IdExhausted))?;
        let ephemeral_turn_id = self.next_turn_id;

        messages.push(CanonicalMessage {
            entry_id: ephemeral_entry_id,
            parent_entry_id,
            turn_id: ephemeral_turn_id,
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: self.redact_str(question),
            }],
            created_at_unix_ms: now_unix_ms(),
            injection_receipts: Vec::new(),
        });

        let rendered_contributions: Vec<InjectionReceipt> = self
            .store
            .load_adopted_receipts(self.session_id, self.branch_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|receipt| {
                !self.is_middleware_receipt(receipt)
                    && !self.revoked_scopes.contains(&receipt.visibility_scope)
            })
            .collect();

        let mut plan = ProviderRequestPlan {
            session_id: self.session_id,
            branch_id: self.branch_id,
            run_id: self.next_run_id,
            turn_id: ephemeral_turn_id,
            attempt_id: self.next_attempt_id,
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
            plan_digest: ContentDigest::sha256_of(b"pending"),
        };
        let plan_json = serde_json::to_value(&plan)?;
        plan.plan_digest = content_digest_from_json(&plan_json);

        let (prov_tx, mut prov_rx) = mpsc::channel::<ProviderEvent>(64);
        let drain_task = tokio::spawn(async move { while prov_rx.recv().await.is_some() {} });

        let turn_result = self.provider.stream_turn(plan, prov_tx).await?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the drain task only discards events, so its join result carries no information"
        )]
        let _ = drain_task.await;

        let redacted_content = self.redact_content_blocks(turn_result.assistant_content);
        let text = extract_text_from_blocks(&redacted_content);
        Ok(self.redact_str(&text))
    }
}
