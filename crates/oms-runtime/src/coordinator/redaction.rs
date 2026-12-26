//! Removes registered secrets from everything that is stored, published or sent.

use std::borrow::Cow;

use oms_contracts::{ContentBlock, ProviderTurnResult, ToolCallSpec, ToolOutcome};
use oms_security_runtime::StreamingLiteralRedactor;
use serde_json::Value;

use super::session::SessionCoordinator;

impl SessionCoordinator {
    pub(super) fn redact_str(&self, text: &str) -> String {
        let Some(ref redactor) = self.redactor else {
            return text.to_owned();
        };
        let safe = redactor.redact_bytes(text.as_bytes());
        String::from_utf8_lossy(&safe).into_owned()
    }

    /// Redact a tool name written by the model. Registered names come from the host and stay as
    /// they are.
    pub(super) fn redact_tool_name(&self, tool_name: String) -> String {
        if self.redactor.is_none() || self.tools.get(&tool_name).is_some() {
            return tool_name;
        }
        let redacted = self.redact_str(&tool_name);
        if redacted == tool_name {
            return tool_name;
        }
        // Providers reject a history whose tool names contain other characters.
        redacted
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
                    ch
                } else {
                    '_'
                }
            })
            .collect()
    }

    /// Redact a tool call for storage, events and the provider. The tool itself runs with the
    /// original arguments.
    fn redact_tool_call(&self, mut spec: ToolCallSpec) -> ToolCallSpec {
        spec.tool_name = self.redact_tool_name(spec.tool_name);
        spec.arguments_json = self.redact_json_value(spec.arguments_json);
        spec
    }

    pub(super) fn redact_turn_result<'turn>(
        &self,
        turn_result: &'turn ProviderTurnResult,
    ) -> Cow<'turn, ProviderTurnResult> {
        if self.redactor.is_none() {
            return Cow::Borrowed(turn_result);
        }
        let mut redacted = turn_result.clone();
        redacted.assistant_content = self.redact_content_blocks(redacted.assistant_content);
        redacted.tool_calls = redacted
            .tool_calls
            .into_iter()
            .map(|spec| self.redact_tool_call(spec))
            .collect();
        Cow::Owned(redacted)
    }

    pub(super) fn redact_tool_outcome(&self, outcome: ToolOutcome) -> ToolOutcome {
        if self.redactor.is_none() {
            return outcome;
        }
        match outcome {
            ToolOutcome::Completed { mut output } => {
                output.content_blocks = self.redact_content_blocks(output.content_blocks);
                output.details_json = self.redact_json_value(output.details_json);
                for artifact in &mut output.artifacts {
                    artifact.name = self.redact_str(&artifact.name);
                }
                ToolOutcome::Completed { output }
            }
            ToolOutcome::Failed {
                error_code,
                message,
                retryable,
            } => ToolOutcome::Failed {
                error_code,
                message: self.redact_str(&message),
                retryable,
            },
            ToolOutcome::Denied {
                reason,
                hard_denial,
            } => ToolOutcome::Denied {
                reason: self.redact_str(&reason),
                hard_denial,
            },
            ToolOutcome::OutcomeUnknown {
                reason,
                last_observed_state,
            } => ToolOutcome::OutcomeUnknown {
                reason: self.redact_str(&reason),
                last_observed_state,
            },
            ToolOutcome::Cancelled {
                reason,
                non_execution_proven,
            } => ToolOutcome::Cancelled {
                reason: self.redact_str(&reason),
                non_execution_proven,
            },
        }
    }

    pub(super) fn redact_json_value(&self, value: Value) -> Value {
        let Some(ref redactor) = self.redactor else {
            return value;
        };
        redact_json_value_recursive(value, redactor)
    }

    pub(super) fn redact_content_blocks(&self, blocks: Vec<ContentBlock>) -> Vec<ContentBlock> {
        let Some(ref redactor) = self.redactor else {
            return blocks;
        };
        blocks
            .into_iter()
            .map(|block| match block {
                ContentBlock::Text { text } => {
                    let safe = redactor.redact_bytes(text.as_bytes());
                    ContentBlock::Text {
                        text: String::from_utf8_lossy(&safe).into_owned(),
                    }
                }
                ContentBlock::Reasoning { text, signature } => {
                    let safe = redactor.redact_bytes(text.as_bytes());
                    // A signature covers the original text only.
                    let signature = signature.filter(|_| safe == text.as_bytes());
                    ContentBlock::Reasoning {
                        text: String::from_utf8_lossy(&safe).into_owned(),
                        signature,
                    }
                }
                ContentBlock::ToolCall(spec) => ContentBlock::ToolCall(self.redact_tool_call(spec)),
                ContentBlock::ToolResult(mut result) => {
                    result.tool_name = self.redact_tool_name(result.tool_name);
                    result.outcome = self.redact_tool_outcome(result.outcome);
                    ContentBlock::ToolResult(result)
                }
                ContentBlock::ArtifactRef {
                    blob_ref,
                    media_type,
                    label,
                } => ContentBlock::ArtifactRef {
                    blob_ref,
                    media_type,
                    label: label.map(|text| self.redact_str(&text)),
                },
                ContentBlock::Redacted { reason, digest } => ContentBlock::Redacted {
                    reason: self.redact_str(&reason),
                    digest,
                },
                image @ ContentBlock::ImageRef { .. } => image,
            })
            .collect()
    }
}

pub(super) fn redact_json_value_recursive(
    value: Value,
    redactor: &StreamingLiteralRedactor,
) -> Value {
    match value {
        Value::String(text) => {
            let safe = redactor.redact_bytes(text.as_bytes());
            Value::String(String::from_utf8_lossy(&safe).into_owned())
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| redact_json_value_recursive(item, redactor))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, item) in map {
                let safe_key = redactor.redact_bytes(key.as_bytes());
                let clean_key = String::from_utf8_lossy(&safe_key).into_owned();
                out.insert(clean_key, redact_json_value_recursive(item, redactor));
            }
            Value::Object(out)
        }
        other @ (Value::Null | Value::Bool(_) | Value::Number(_)) => other,
    }
}

/// UTF-8 boundary-safe wrapper around [`StreamingLiteralRedactor`] guaranteeing every
/// emitted streaming chunk is valid UTF-8 and EOF output equals `redact_whole` byte-for-byte.
pub(super) struct StreamingUtf8Redactor {
    inner: StreamingLiteralRedactor,
    utf8_tail: Vec<u8>,
}

impl StreamingUtf8Redactor {
    pub(super) fn new(inner: StreamingLiteralRedactor) -> Self {
        Self {
            inner,
            utf8_tail: Vec::new(),
        }
    }

    pub(super) fn push_str(&mut self, chunk: &str) -> String {
        let safe_bytes = self.inner.push_chunk(chunk.as_bytes());
        if safe_bytes.is_empty() {
            return String::new();
        }
        self.utf8_tail.extend_from_slice(&safe_bytes);
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.utf8_tail) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.utf8_tail.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Some(Ok(prefix)) =
                            self.utf8_tail.get(..valid_up_to).map(std::str::from_utf8)
                        {
                            out.push_str(prefix);
                        }
                        self.utf8_tail.drain(..valid_up_to);
                    }
                    if let Some(invalid_len) = err.error_len() {
                        out.push('\u{FFFD}');
                        self.utf8_tail.drain(..invalid_len);
                    } else {
                        // Incomplete multi-byte UTF-8 sequence at tail; wait for next chunk.
                        break;
                    }
                }
            }
        }
        out
    }

    pub(super) fn redact_str_oneshot(&self, text: &str) -> String {
        let safe = self.inner.redact_bytes(text.as_bytes());
        String::from_utf8_lossy(&safe).into_owned()
    }

    pub(super) fn finish(mut self) -> String {
        let flushed = self.inner.finish();
        self.utf8_tail.extend_from_slice(&flushed);
        String::from_utf8_lossy(&self.utf8_tail).into_owned()
    }
}
