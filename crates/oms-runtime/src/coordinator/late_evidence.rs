//! Journals answers that arrive after a call was recorded. They never change the transcript
//! (RFC-0001 §2.2 rule 5).

use std::collections::HashMap;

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
}

impl SessionCoordinator {
    /// Journal the answers of modules that arrived after their calls were recorded as
    /// `OutcomeUnknown`. Every run does this first and after each batch of tool calls. A program
    /// can do it once more before it closes the session.
    pub async fn journal_late_evidence(&mut self) -> Result<(), RuntimeError> {
        while let Ok(LateReply {
            logical_call_id,
            result,
        }) = self.late_evidence.receiver.try_recv()
        {
            // Reconciliation records every call of a dropped run before this is called.
            let Some(call) = self.late_evidence.unresolved.remove(&logical_call_id) else {
                continue;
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
            self.append_to_journal(entry).await?;
        }
        Ok(())
    }
}
