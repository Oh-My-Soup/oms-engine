//! A running tool process under OS confinement.

use std::sync::Arc;

use oms_confinement::{AppliedConfinement, ConfinedChild};
use oms_contracts::{
    AuthorizationDomain, EngineEvent, ModuleIdentity, ModuleInstanceId, ToolDescriptor,
    ToolInvocation, ToolOutput,
};
use oms_sdk::{CancelSignal, RpcToolClient, SdkError, ToolStreamEvent};
use oms_security_runtime::StreamingLiteralRedactor;
use oms_wire::CancelOutcome;
use tokio::sync::{Mutex, broadcast};

use crate::error::RuntimeError;

/// Running OS-confined Protobuf RPC tool subprocess tagged with its [`AuthorizationDomain`].
///
/// Dropping the final `Arc<ConfinedRpcToolHandle>` shuts down the RPC endpoint and kills
/// the entire confined process group (`-pgid`) via `ConfinedChild::drop`.
pub struct ConfinedRpcToolHandle {
    pub(super) instance_id: ModuleInstanceId,
    pub(super) identity: ModuleIdentity,
    pub(super) authorization_domain: AuthorizationDomain,
    pub(super) client: Arc<RpcToolClient>,
    pub(super) child: Mutex<ConfinedChild>,
    pub(super) discovered_tools: Vec<ToolDescriptor>,
    pub(super) applied_confinement: AppliedConfinement,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the RPC client and child process are live handles, and the output shows identity only"
)]
impl std::fmt::Debug for ConfinedRpcToolHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfinedRpcToolHandle")
            .field("instance_id", &self.instance_id)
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

    /// Underlying multiplexed Protobuf RPC client.
    pub fn rpc_client(&self) -> &Arc<RpcToolClient> {
        &self.client
    }

    /// Non-blocking check whether the confined subprocess is still alive.
    pub async fn is_alive(&self) -> bool {
        let mut child = self.child.lock().await;
        matches!(child.try_wait(), Ok(None))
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
        mut cancel: CancelSignal,
    ) -> Result<ToolOutput, SdkError> {
        if cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "confined RPC tool cancelled before invocation".to_owned(),
            ));
        }

        let mut stream = self.client.invoke_tool_streaming(invocation).await?;
        let mut cancel_sent = false;

        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled(), if !cancel_sent => {
                    cancel_sent = true;
                    match stream.cancel("turn cancelled").await {
                        Ok(CancelOutcome::Acknowledged { detail, .. }) => {
                            let reason = if detail.trim().is_empty() {
                                "confined RPC tool cancelled".to_owned()
                            } else {
                                detail
                            };
                            return Err(SdkError::Cancelled(reason));
                        }
                        Ok(CancelOutcome::StreamAlreadyTerminated) => {
                            // Stream already finished; fall through and read the terminal outcome.
                        }
                        Err(wire_err) => {
                            return Err(SdkError::Cancelled(format!(
                                "confined RPC tool cancellation failed: {wire_err}"
                            )));
                        }
                    }
                }
                maybe_ev = stream.next_event() => {
                    match maybe_ev {
                        Some(ToolStreamEvent::Progress { mut update, .. }) => {
                            if let Some(redactor) = redactor {
                                let safe = redactor.redact_bytes(update.message.as_bytes());
                                update.message = String::from_utf8_lossy(&safe).into_owned();
                            }
                            if let Some(tx) = event_tx {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "send fails only when no event subscriber is attached"
                                )]
                                let _ = tx.send(EngineEvent::ToolProgress(update));
                            }
                        }
                        Some(ToolStreamEvent::Terminal(res)) => return res,
                        None => {
                            if cancel_sent {
                                return Err(SdkError::Cancelled(
                                    "confined RPC tool stream closed after cancellation".to_owned(),
                                ));
                            }
                            return Err(SdkError::Wire(oms_wire::WireError::ConnectionClosed(
                                "confined RPC tool stream closed without terminal outcome"
                                    .to_owned(),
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
