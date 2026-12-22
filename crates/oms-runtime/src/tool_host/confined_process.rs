//! A running tool process under OS confinement.

use std::sync::Arc;

use oms_confinement::{AppliedConfinement, ConfinedChild};
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, ConnectionEpoch, EngineEvent, ModuleIdentity,
    ModuleInstanceId, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{CancelSignal, RpcToolClient, SdkError, ToolStreamEvent};
use oms_security_runtime::StreamingLiteralRedactor;
use oms_wire::WireError;
use tokio::sync::{Mutex, broadcast};

use super::{
    late_reply::{LateReplySender, OpenCall},
    module_grant::ModuleGrant,
    progress::ProgressPublisher,
    supervision::StderrTail,
};
use crate::error::RuntimeError;

/// Why a call of a tool returned no output, and whether the tool can have started.
#[derive(Debug)]
pub(crate) enum CallError {
    /// The invocation never left the host, so nothing ran.
    NotSent(SdkError),
    /// The tool had the invocation, or could have had it.
    Sent(SdkError),
}

impl CallError {
    fn into_sdk_error(self) -> SdkError {
        match self {
            Self::NotSent(error) | Self::Sent(error) => error,
        }
    }
}

/// Running OS-confined Protobuf RPC tool subprocess tagged with its [`AuthorizationDomain`].
///
/// A supervisor task kills the entire confined process group (`-pgid`) when the RPC endpoint
/// closes or the host grant ends. Dropping the final `Arc<ConfinedRpcToolHandle>` closes the
/// endpoint.
pub struct ConfinedRpcToolHandle {
    pub(super) instance_id: ModuleInstanceId,
    pub(super) connection_epoch: ConnectionEpoch,
    pub(super) identity: ModuleIdentity,
    pub(super) authorization_domain: AuthorizationDomain,
    pub(super) client: Arc<RpcToolClient>,
    pub(super) child: Arc<Mutex<ConfinedChild>>,
    pub(super) discovered_tools: Vec<ToolDescriptor>,
    pub(super) applied_confinement: AppliedConfinement,
    pub(super) grant: Arc<ModuleGrant>,
    pub(super) stderr: Arc<StderrTail>,
    /// Severity of what the sandbox lets the process do without asking the host.
    pub(super) sandbox_severity: ApprovalSeverity,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the RPC client and child process are live handles, and the output shows identity only"
)]
impl std::fmt::Debug for ConfinedRpcToolHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfinedRpcToolHandle")
            .field("instance_id", &self.instance_id)
            .field("connection_epoch", &self.connection_epoch)
            .field("module_id", &self.identity.module_id)
            .field("artifact_digest", &self.identity.artifact_digest)
            .field("authorization_domain", &self.authorization_domain)
            .field("pid", &self.applied_confinement.pid)
            .field("pgid", &self.applied_confinement.pgid)
            .field("tool_count", &self.discovered_tools.len())
            .finish()
    }
}

impl ConfinedRpcToolHandle {
    /// Checked unique monotonic [`ModuleInstanceId`] assigned to this spawned subprocess.
    pub fn instance_id(&self) -> ModuleInstanceId {
        self.instance_id
    }

    /// Epoch of the RPC connection. Every spawned process gets a new one.
    pub fn connection_epoch(&self) -> ConnectionEpoch {
        self.connection_epoch
    }

    /// Cryptographic identity of the confined module binary.
    pub fn module_identity(&self) -> &ModuleIdentity {
        &self.identity
    }

    /// Authorization domain bound to this confined subprocess (`B5`).
    pub fn authorization_domain(&self) -> &AuthorizationDomain {
        &self.authorization_domain
    }

    /// Returns `true` iff this process belongs strictly to `domain`.
    ///
    /// Prevents reusing an untrusted process across incompatible authorization domains.
    pub fn matches_domain(&self, domain: &AuthorizationDomain) -> bool {
        &self.authorization_domain == domain
    }

    /// Verified OS confinement metadata applied to the running child.
    pub fn applied_confinement(&self) -> &AppliedConfinement {
        &self.applied_confinement
    }

    /// Tool descriptors discovered during RPC `tool.list` handshake.
    pub fn discovered_tools(&self) -> &[ToolDescriptor] {
        &self.discovered_tools
    }

    /// The host grant that limits every call of this module.
    pub fn grant(&self) -> &Arc<ModuleGrant> {
        &self.grant
    }

    /// Severity of what the sandbox lets the process do without asking the host.
    pub(crate) fn sandbox_severity(&self) -> ApprovalSeverity {
        self.sandbox_severity
    }

    /// Underlying multiplexed Protobuf RPC client.
    pub fn rpc_client(&self) -> &Arc<RpcToolClient> {
        &self.client
    }

    /// Non-blocking check whether the confined subprocess is still alive.
    pub async fn is_alive(&self) -> bool {
        let mut child = self.child.lock().await;
        matches!(child.try_wait(), Ok(None))
    }

    /// Why this module takes no more calls, or `None` while it does. A stopped module never
    /// starts again. Loading it once more starts a new process.
    pub fn stop_reason(&self) -> Option<String> {
        if let Some(reason) = self.grant.revocation() {
            return Some(reason);
        }
        let endpoint = self.client.endpoint();
        if !endpoint.is_closed() {
            return None;
        }
        let cause = endpoint.close_reason().map_or_else(
            || "its connection is closed".to_owned(),
            |error| error.to_string(),
        );
        Some(format!(
            "module `{}` has stopped: {cause}",
            self.identity.module_id
        ))
    }

    /// The end of what the module wrote to its error output. It comes from untrusted code and is
    /// not redacted.
    pub fn stderr_tail(&self) -> String {
        self.stderr.text()
    }

    /// Invoke a tool over the confined RPC connection and await its terminal [`ToolOutput`].
    pub async fn invoke_tool(&self, invocation: ToolInvocation) -> Result<ToolOutput, SdkError> {
        self.client.invoke_tool(invocation).await
    }

    /// Invoke a tool over the confined RPC connection, forwarding streaming
    /// [`ToolStreamEvent::Progress`] updates onto `event_tx` as [`EngineEvent::ToolProgress`].
    pub async fn invoke_tool_with_events(
        &self,
        invocation: ToolInvocation,
        event_tx: Option<&broadcast::Sender<EngineEvent>>,
    ) -> Result<ToolOutput, SdkError> {
        self.invoke_tool_with_events_redacted(invocation, event_tx, None)
            .await
    }

    /// Invoke a tool over the confined RPC connection, forwarding streaming
    /// [`ToolStreamEvent::Progress`] updates (redacted through `redactor` when supplied)
    /// onto `event_tx` as [`EngineEvent::ToolProgress`].
    pub async fn invoke_tool_with_events_redacted(
        &self,
        invocation: ToolInvocation,
        event_tx: Option<&broadcast::Sender<EngineEvent>>,
        redactor: Option<&StreamingLiteralRedactor>,
    ) -> Result<ToolOutput, SdkError> {
        self.invoke_tool_with_events_redacted_cancellable(
            invocation,
            event_tx,
            redactor,
            CancelSignal::never(),
        )
        .await
    }

    /// Cooperative-cancellable variant of [`Self::invoke_tool_with_events_redacted`] that
    /// propagates [`CancelSignal`] into RPC priority cancellation (`stream.cancel(...)`) and
    /// preserves [`SdkError::Cancelled`] (`H17`, `M20`).
    pub async fn invoke_tool_with_events_redacted_cancellable(
        &self,
        invocation: ToolInvocation,
        event_tx: Option<&broadcast::Sender<EngineEvent>>,
        redactor: Option<&StreamingLiteralRedactor>,
        cancel: CancelSignal,
    ) -> Result<ToolOutput, SdkError> {
        let logical_call_id = invocation.logical_call_id;
        let progress = ProgressPublisher::new(event_tx.cloned(), redactor.cloned());
        let result = self.run_call(invocation, &progress, cancel, None).await;
        progress.finish(logical_call_id);
        result.map_err(CallError::into_sdk_error)
    }

    /// Run one call to its terminal outcome and report its progress to `progress`. If the returned
    /// future is dropped before, the answer of the module goes to `late_replies`.
    pub(crate) async fn run_call(
        &self,
        invocation: ToolInvocation,
        progress: &ProgressPublisher,
        mut cancel: CancelSignal,
        late_replies: Option<LateReplySender>,
    ) -> Result<ToolOutput, CallError> {
        let logical_call_id = invocation.logical_call_id;
        if cancel.is_cancelled() {
            return Err(CallError::NotSent(SdkError::Cancelled(
                "confined RPC tool cancelled before invocation".to_owned(),
            )));
        }

        let stream = self
            .client
            .invoke_tool_streaming(invocation)
            .await
            .map_err(CallError::NotSent)?;
        let mut call = OpenCall::new(logical_call_id, stream, late_replies);
        let mut cancel_sent = false;

        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled(), if !cancel_sent => {
                    cancel_sent = true;
                    // An acknowledgement proves nothing about the effects of the call, so keep
                    // reading until the terminal frame. The endpoint bounds that wait by the
                    // cancel deadline and closes when it passes.
                    if let Err(error) = call.cancel("turn cancelled").await {
                        return Err(CallError::Sent(SdkError::Cancelled(format!(
                            "confined RPC tool cancellation failed: {error}"
                        ))));
                    }
                }
                event = call.next_event() => {
                    match event {
                        Some(ToolStreamEvent::Progress { update, .. }) => progress.publish(update),
                        Some(ToolStreamEvent::Terminal(result)) => {
                            return result.map_err(CallError::Sent);
                        }
                        None if cancel_sent => {
                            return Err(CallError::Sent(SdkError::Cancelled(
                                "confined RPC tool stream closed after cancellation".to_owned(),
                            )));
                        }
                        None => {
                            return Err(CallError::Sent(SdkError::ConnectionLost(
                                WireError::ConnectionClosed(
                                    "confined RPC tool stream closed without terminal outcome"
                                        .to_owned(),
                                ),
                            )));
                        }
                    }
                }
            }
        }
    }

    /// Gracefully shut down the RPC transport and kill+reap the confined process group (`-pgid`).
    pub async fn shutdown(&self) -> Result<(), RuntimeError> {
        self.client.shutdown();
        let mut child = self.child.lock().await;
        child.kill_tree().await.map_err(|error| {
            RuntimeError::Internal(format!(
                "failed to kill_tree confined module `{}` (pgid {}): {error}",
                self.identity.module_id, self.applied_confinement.pgid
            ))
        })?;
        Ok(())
    }
}

impl Drop for ConfinedRpcToolHandle {
    fn drop(&mut self) {
        self.client.shutdown();
        if let Ok(mut guard) = self.child.try_lock() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "drop cannot return an error, and ConfinedChild::drop retries a failed kill"
            )]
            let _ = guard.start_kill_tree();
        }
    }
}
