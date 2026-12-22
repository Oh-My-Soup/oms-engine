//! Publishes the progress of one tool call without registered secrets.

use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use oms_contracts::{EngineEvent, LogicalCallId, ToolProgressUpdate};
use oms_sdk::{ProgressSink, SdkError};
use oms_security_runtime::StreamingLiteralRedactor;
use tokio::sync::broadcast;

/// Sends the progress updates of one call as [`EngineEvent::ToolProgress`].
///
/// All messages of the call go through one redaction stream, so a secret that is split over
/// several messages is found too. Text that could be the start of a secret is held back until the
/// next message or [`Self::finish`].
pub(crate) struct ProgressPublisher {
    event_tx: Option<broadcast::Sender<EngineEvent>>,
    stream: Mutex<Option<StreamingLiteralRedactor>>,
}

impl ProgressPublisher {
    pub(crate) fn new(
        event_tx: Option<broadcast::Sender<EngineEvent>>,
        redactor: Option<StreamingLiteralRedactor>,
    ) -> Self {
        Self {
            event_tx,
            stream: Mutex::new(redactor),
        }
    }

    pub(crate) fn publish(&self, mut update: ToolProgressUpdate) {
        {
            let mut stream = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(stream) = stream.as_mut() {
                let safe = stream.push_chunk(update.message.as_bytes());
                if safe.is_empty() && !update.message.is_empty() {
                    return;
                }
                update.message = String::from_utf8_lossy(&safe).into_owned();
            }
        }
        self.send(update);
    }

    /// Publish the text that is still held back. Call it once, after the call ended.
    pub(crate) fn finish(&self, logical_call_id: LogicalCallId) {
        let held_back = self
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map_or_default(StreamingLiteralRedactor::finish);
        if !held_back.is_empty() {
            self.send(ToolProgressUpdate {
                logical_call_id,
                message: String::from_utf8_lossy(&held_back).into_owned(),
                bytes_processed: None,
                total_bytes: None,
            });
        }
    }

    fn send(&self, update: ToolProgressUpdate) {
        if let Some(event_tx) = &self.event_tx {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "send fails only when no event subscriber is attached"
            )]
            let _ = event_tx.send(EngineEvent::ToolProgress(update));
        }
    }
}

#[async_trait]
impl ProgressSink for ProgressPublisher {
    async fn report(&self, update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        self.publish(update);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use oms_security_runtime::ProtectedSecret;

    use super::*;

    fn messages(parts: &[&str]) -> Vec<String> {
        let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
            "key",
            b"SECRET-1234".to_vec(),
            b"[REDACTED]".to_vec(),
        )])
        .unwrap();
        let (event_tx, mut event_rx) = broadcast::channel(16);
        let progress = ProgressPublisher::new(Some(event_tx), Some(redactor));
        let logical_call_id = LogicalCallId::new(1);
        for part in parts {
            progress.publish(ToolProgressUpdate {
                logical_call_id,
                message: (*part).to_owned(),
                bytes_processed: None,
                total_bytes: None,
            });
        }
        progress.finish(logical_call_id);

        let mut seen = Vec::new();
        while let Ok(EngineEvent::ToolProgress(update)) = event_rx.try_recv() {
            seen.push(update.message);
        }
        seen
    }

    #[test]
    fn a_secret_split_over_two_messages_is_redacted() {
        assert_eq!(
            messages(&["token SECRET", "-1234 read"]),
            ["token ", "[REDACTED] read"]
        );
    }

    #[test]
    fn ordinary_messages_arrive_one_by_one_and_held_back_text_is_not_lost() {
        assert_eq!(
            messages(&["reading a.txt", "reading b.txt", "part SEC"]),
            ["reading a.txt", "reading b.txt", "part ", "SEC"]
        );
    }
}
