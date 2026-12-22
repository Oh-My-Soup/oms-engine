//! Keeps the answer of a call whose run was dropped (RFC-0001 §2.2 rule 5).

use oms_contracts::{LogicalCallId, ToolOutput};
use oms_sdk::{SdkError, ToolInvocationStream, ToolStreamEvent};
use tokio::{runtime::Handle, sync::mpsc};

use super::confined_process::CallError;

/// The answer of a tool to a call that nobody waits for any more.
#[derive(Debug)]
pub(crate) struct LateReply {
    pub(crate) logical_call_id: LogicalCallId,
    pub(crate) result: Result<ToolOutput, SdkError>,
}

/// This channel has no limit of its own. Each call sends at most one answer, either from
/// [`OpenCall`] or from [`FinishedCall`], and the connection to a module limits how many calls are
/// open. A run empties the channel before it starts calls, so it never holds more than the answers
/// to one batch and to the calls that were still open before.
pub(crate) type LateReplySender = mpsc::UnboundedSender<LateReply>;

/// The result of a call that has ended. If the run is dropped before it takes the result, the
/// answer is reported as late.
pub(crate) struct FinishedCall {
    logical_call_id: LogicalCallId,
    /// `None` once the run took it.
    result: Option<Result<ToolOutput, CallError>>,
    late_replies: LateReplySender,
}

impl FinishedCall {
    pub(crate) fn new(
        logical_call_id: LogicalCallId,
        result: Result<ToolOutput, CallError>,
        late_replies: LateReplySender,
    ) -> Self {
        Self {
            logical_call_id,
            result: Some(result),
            late_replies,
        }
    }

    /// Always `Some`, because this is the only method that takes the result.
    pub(crate) fn take_result(mut self) -> Option<Result<ToolOutput, CallError>> {
        self.result.take()
    }
}

impl Drop for FinishedCall {
    fn drop(&mut self) {
        let result = match self.result.take() {
            Some(Ok(output)) => Ok(output),
            Some(Err(CallError::Sent(error))) => Err(error),
            None | Some(Err(CallError::NotSent(_))) => return,
        };
        report(&self.late_replies, self.logical_call_id, result);
    }
}

/// Report what the tool answered. A lost connection is not an answer.
fn report(
    late_replies: &LateReplySender,
    logical_call_id: LogicalCallId,
    result: Result<ToolOutput, SdkError>,
) {
    if matches!(result, Err(SdkError::ConnectionLost(_))) {
        return;
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the send fails only when the session is gone"
    )]
    let _ = late_replies.send(LateReply {
        logical_call_id,
        result,
    });
}

/// A call that was sent and has not ended.
pub(super) struct OpenCall {
    logical_call_id: LogicalCallId,
    /// `None` once the call ended.
    stream: Option<ToolInvocationStream>,
    late_replies: LateReplySender,
    runtime: Handle,
}

impl OpenCall {
    /// Must be called on a Tokio runtime.
    pub(super) fn new(
        logical_call_id: LogicalCallId,
        stream: ToolInvocationStream,
        late_replies: LateReplySender,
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
        let Some(mut stream) = self.stream.take() else {
            return;
        };
        let late_replies = self.late_replies.clone();
        let logical_call_id = self.logical_call_id;
        self.runtime.spawn(async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "if the cancellation fails, the connection is closed and the loop below ends"
            )]
            let _ = stream.cancel("the run of this call was dropped").await;
            while let Some(event) = stream.next_event().await {
                if let ToolStreamEvent::Terminal(result) = event {
                    report(&late_replies, logical_call_id, result);
                    return;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_answer_that_nobody_took_is_reported() {
        let (late_replies, mut received) = mpsc::unbounded_channel();
        let finished =
            |result| FinishedCall::new(LogicalCallId::new(7), result, late_replies.clone());

        let taken = finished(Ok(ToolOutput::text("in time"))).take_result();
        assert!(matches!(taken, Some(Ok(_))));
        drop(finished(Err(CallError::NotSent(SdkError::Cancelled(
            "early".to_owned(),
        )))));
        drop(finished(Err(CallError::Sent(SdkError::connection_lost(
            "gone",
        )))));
        assert!(received.try_recv().is_err());

        drop(finished(Ok(ToolOutput::text("late"))));
        let reply = received.try_recv().unwrap();
        assert_eq!(reply.logical_call_id, LogicalCallId::new(7));
        assert_eq!(reply.result, Ok(ToolOutput::text("late")));
    }
}
