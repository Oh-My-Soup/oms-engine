//! Stored form of a compaction epoch, and the projection rebuilt from it (RFC-0001 §2.1).
//!
//! The journal entry lists the messages of the projection in order. A number is the entry ID of a
//! message that is used unchanged, `{"entry", "stage"}` one that a stage shortened, and
//! `{"message"}` a message that is not in the transcript, which is a summary.

use std::collections::HashMap;

use oms_contracts::{CanonicalMessage, EngineEvent, JournalEntry};
use serde_json::{Value, json};

use super::staging::{compact_stage1_prune_tool_outputs, compact_stage2_fold_reasoning};
use crate::coordinator::{events::publish_event, session::SessionCoordinator};

pub(super) const EPOCH_KIND: &str = "compaction_epoch";
pub(super) const PROJECTION_FIELD: &str = "projection";
pub(super) const EPOCH_ENTRY_ID_FIELD: &str = "epoch_entry_id";

/// Describe `projection` by the entries of `transcript` that it was made from.
pub(super) fn describe_projection(
    projection: &[CanonicalMessage],
    transcript: &[CanonicalMessage],
) -> Value {
    let originals = by_entry_id(transcript);
    projection
        .iter()
        .map(|message| {
            let Some(&original) = originals.get(&message.entry_id) else {
                return json!({ "message": message });
            };
            if original == message {
                return json!(message.entry_id);
            }
            let pruned = compact_stage1_prune_tool_outputs(original);
            if pruned == *message {
                return json!({ "entry": message.entry_id, "stage": 1 });
            }
            if compact_stage2_fold_reasoning(&pruned) == *message {
                return json!({ "entry": message.entry_id, "stage": 2 });
            }
            json!({ "message": message })
        })
        .collect()
}

/// Rebuild the projection of the epoch in `payload`, followed by the messages that `transcript`
/// got after the epoch. Returns `None` if the epoch has no projection that fits the transcript.
pub(super) fn rebuild_projection(
    payload: &Value,
    transcript: &[CanonicalMessage],
) -> Option<Vec<CanonicalMessage>> {
    let epoch_entry_id = payload.get(EPOCH_ENTRY_ID_FIELD)?.as_u64()?;
    let items = payload.get(PROJECTION_FIELD)?.as_array()?;
    let originals = by_entry_id(transcript);
    let mut projection = Vec::with_capacity(items.len());
    for item in items {
        let message = if let Some(entry_id) = item.as_u64() {
            originals.get(&entry_id).copied()?.clone()
        } else if let Some(message) = item.get("message") {
            serde_json::from_value(message.clone()).ok()?
        } else {
            let original = originals.get(&item.get("entry")?.as_u64()?)?;
            let pruned = compact_stage1_prune_tool_outputs(original);
            match item.get("stage")?.as_u64()? {
                1 => pruned,
                2 => compact_stage2_fold_reasoning(&pruned),
                _ => return None,
            }
        };
        projection.push(message);
    }
    projection.extend(
        transcript
            .iter()
            .filter(|message| message.entry_id > epoch_entry_id)
            .cloned(),
    );
    Some(projection)
}

fn by_entry_id(transcript: &[CanonicalMessage]) -> HashMap<u64, &CanonicalMessage> {
    transcript
        .iter()
        .map(|message| (message.entry_id, message))
        .collect()
}

impl SessionCoordinator {
    /// Use the projection of the latest compaction epoch again, if its entry in the transcript
    /// comes after `known_entry_id`. `journal` is the journal as it was stored, and the transcript
    /// must already have every recovered message.
    pub(in crate::coordinator) fn restore_compaction_epoch(
        &mut self,
        journal: &[JournalEntry],
        known_entry_id: u64,
    ) {
        let latest = journal
            .iter()
            .filter(|entry| {
                let payload = &entry.payload_json;
                let epoch_entry_id = payload.get(EPOCH_ENTRY_ID_FIELD).and_then(Value::as_u64);
                // Older builds stored neither the entry nor the projection.
                entry.branch_id == self.branch_id
                    && payload.get("kind").and_then(Value::as_str) == Some(EPOCH_KIND)
                    && payload.get(PROJECTION_FIELD).is_some()
                    && epoch_entry_id.is_some_and(|entry_id| entry_id > known_entry_id)
            })
            .max_by_key(|entry| entry.journal_seq);
        let Some(entry) = latest else {
            return;
        };
        match rebuild_projection(&entry.payload_json, &self.transcript) {
            Some(projection) => {
                // Re-redact every restored projection message (including inline summary messages
                // deserialized from `execution_journal`) so imported or pre-rotation secrets never
                // bypass `StreamingLiteralRedactor` on recovery or reconciliation.
                let redacted = projection
                    .into_iter()
                    .map(|mut message| {
                        message.content = self.redact_content_blocks(message.content);
                        message
                    })
                    .collect();
                self.active_compacted_transcript = Some(redacted);
            }
            None => publish_event(
                &self.event_tx,
                EngineEvent::Warning {
                    code: "COMPACTION_EPOCH_UNREADABLE".to_owned(),
                    message: "the last compaction of this session does not fit its transcript, so the full history is used".to_owned(),
                },
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::{
        ContentBlock, LogicalCallId, MessageRole, ToolOutcome, ToolOutput, ToolResultBlock, TurnId,
    };

    use super::*;

    fn message(entry_id: u64, role: MessageRole, content: Vec<ContentBlock>) -> CanonicalMessage {
        CanonicalMessage {
            entry_id,
            parent_entry_id: entry_id.checked_sub(1).filter(|parent| *parent > 0),
            turn_id: TurnId::new(1),
            role,
            content,
            created_at_unix_ms: 1_000 + entry_id,
            injection_receipts: Vec::new(),
        }
    }

    fn text(value: &str) -> ContentBlock {
        ContentBlock::Text {
            text: value.to_owned(),
        }
    }

    fn transcript() -> Vec<CanonicalMessage> {
        vec![
            message(1, MessageRole::User, vec![text("question")]),
            message(
                2,
                MessageRole::Tool,
                vec![ContentBlock::ToolResult(ToolResultBlock {
                    logical_call_id: LogicalCallId::new(1),
                    provider_call_id: None,
                    provider_item_id: None,
                    tool_name: "read".to_owned(),
                    outcome: ToolOutcome::Completed {
                        output: ToolOutput {
                            content_blocks: vec![text(&"line ".repeat(50))],
                            details_json: json!({ "lines": 50 }),
                            is_error: false,
                            artifacts: Vec::new(),
                        },
                    },
                })],
            ),
            message(
                3,
                MessageRole::Assistant,
                vec![
                    ContentBlock::Reasoning {
                        text: "because".to_owned(),
                        signature: None,
                    },
                    text("answer"),
                ],
            ),
            message(4, MessageRole::User, vec![text("next question")]),
        ]
    }

    fn payload(projection: &[CanonicalMessage], transcript: &[CanonicalMessage]) -> Value {
        json!({
            "kind": EPOCH_KIND,
            "epoch_entry_id": 5,
            "projection": describe_projection(projection, transcript),
        })
    }

    #[test]
    fn a_projection_is_rebuilt_from_entry_ids_and_continues_after_the_epoch() {
        let mut transcript = transcript();
        let summary = message(1, MessageRole::Developer, vec![text("[compacted]")]);
        let projection = vec![
            summary,
            compact_stage1_prune_tool_outputs(&transcript[1]),
            compact_stage2_fold_reasoning(&transcript[2]),
            transcript[3].clone(),
        ];
        let payload = payload(&projection, &transcript);
        assert_eq!(payload["projection"][1], json!({ "entry": 2, "stage": 1 }));
        assert_eq!(payload["projection"][2], json!({ "entry": 3, "stage": 2 }));
        assert_eq!(payload["projection"][3], json!(4));

        transcript.push(message(5, MessageRole::Developer, vec![text("[epoch]")]));
        transcript.push(message(6, MessageRole::Assistant, vec![text("later")]));
        let mut expected = projection;
        expected.push(transcript[5].clone());
        assert_eq!(rebuild_projection(&payload, &transcript), Some(expected));
    }

    #[test]
    fn an_epoch_that_does_not_fit_the_transcript_is_refused() {
        let transcript = transcript();
        let payload = payload(&transcript, &transcript);
        assert_eq!(rebuild_projection(&payload, &transcript[1..]), None);
        // Older builds stored the token counts only.
        assert_eq!(
            rebuild_projection(&json!({ "kind": EPOCH_KIND }), &transcript),
            None
        );
    }
}
