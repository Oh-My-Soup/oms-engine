//! Keeps listening to a module after the run that made the call was dropped (RFC-0001 §2.2
//! rule 5).

use oms_contracts::{LogicalCallId, ToolOutput};
use oms_sdk::{SdkError, ToolInvocationStream, ToolStreamEvent};
use tokio::{runtime::Handle, sync::mpsc};

/// The answer of a module to a call that nobody waits for any more.
#[derive(Debug)]
pub(crate) struct LateReply {
    pub(crate) logical_call_id: LogicalCallId,
    pub(crate) result: Result<ToolOutput, SdkError>,
}

pub(crate) type LateReplySender = mpsc::UnboundedSender<LateReply>;

/// A call that was sent and has not ended.
pub(super) struct OpenCall {
    logical_call_id: LogicalCallId,
    /// `None` once the call ended.
    stream: Option<ToolInvocationStream>,
    late_replies: Option<LateReplySender>,
    runtime: Handle,
}

impl OpenCall {
    /// Must be called on a Tokio runtime.
    pub(super) fn new(
        logical_call_id: LogicalCallId,
        stream: ToolInvocationStream,
        late_replies: Option<LateReplySender>,
    ) -> Self {
        Self {
            logical_call_id,
            stream: Some(stream),
            late_replies,
            runtime: Handle::current(),
        }
    }

    pub(super) async fn cancel(&self, reason: &str) -> Result<(), SdkError> {
        if let Some(stream) = &self.stream {
            stream.cancel(reason).await?;
        }
        Ok(())
    }

    /// The next event, or `None` if the call ended.
    pub(super) async fn next_event(&mut self) -> Option<ToolStreamEvent> {
        let event = self.stream.as_mut()?.next_event().await;
        if matches!(event, None | Some(ToolStreamEvent::Terminal(_))) {
            self.stream = None;
        }
        event
    }
}

impl Drop for OpenCall {
    /// Cancel a call that has not ended and report what the module still answers. The cancel
    /// deadline of the connection bounds the wait.
    fn drop(&mut self) {
        let (Some(mut stream), Some(late_replies)) = (self.stream.take(), self.late_replies.take())
        else {
            return;
        };
        let logical_call_id = self.logical_call_id;
        self.runtime.spawn(async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "if the cancellation fails, the connection is closed and the loop below ends"
            )]
            let _ = stream.cancel("the run of this call was dropped").await;
            while let Some(event) = stream.next_event().await {
                let ToolStreamEvent::Terminal(result) = event else {
                    continue;
                };
                // A lost connection is not an answer of the module.
                if !matches!(result, Err(SdkError::ConnectionLost(_))) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the send fails only when the session is gone"
                    )]
                    let _ = late_replies.send(LateReply {
                        logical_call_id,
                        result,
                    });
                }
                return;
            }
        });
    }
}
