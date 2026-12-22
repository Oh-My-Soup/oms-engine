//! Confined RPC tool supervisor, store-verified loader, and runtime tool registry
//! (RFC-0001 §4.2, §4.3, §5.3, Phases 1C & 1E, Scenarios 3, 7, 8, 9, 13, 14).
//!
//! Enforces:
//! - Mandatory fail-closed Linux confinement (`oms-confinement`) with zero direct
//!   filesystem paths, `allow_network = false`, and `allow_subprocess = false`.
//! - Strict authorization-domain isolation: confined processes are tagged with
//!   `authorization_domain_id` and are NEVER reused across incompatible domains (`B5`).
//! - Pre-spawn artifact & context-bound grant verification via
//!   `StoreManager::verify_installed_at_epoch`.
//! - Clean shutdown + process-group `kill_tree()` cleanup on teardown or drop.

use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::Arc,
};

use oms_confinement::{AppliedConfinement, ConfinedChild, ConfinementPolicy, spawn_confined};
use oms_contracts::{
    ArtifactDigest, AuthorizationDomain, CapabilitySpec, ConnectionEpoch, ContractSlot,
    EngineEvent, ExecutionContextScope, ModuleIdentity, ModuleInstanceId, ModuleTransport,
    PolicyEpoch, ToolDescriptor, ToolInvocation, ToolOutput, TrustClass,
};
use oms_sdk::{
    CancelSignal, HostCapProxy, RpcToolClient, SdkError, Tool, ToolStreamEvent,
    default_handshake_info,
};
use oms_security_runtime::{ConfinedFsCapBroker, StreamingLiteralRedactor};
use oms_store::{GrantCheck, StoreError, StoreManager, execution_context_key};
use oms_wasm_host::{
    WasmComponentConfig, WasmComponentHost, WasmComponentTool, WasmHostError, WasmToolDescriptor,
};
use oms_wire::{CancelOutcome, WireDeadlines, WireLimits};
use tokio::sync::{Mutex, broadcast};

use crate::error::RuntimeError;

/// Backing execution mechanism for a registered Slot 3 tool.
#[derive(Clone)]
pub enum ToolBackend {
    /// Trusted in-process Rust tool explicitly part of the runtime TCB.
    TrustedStatic(Arc<dyn Tool>),
    /// Out-of-process OS-confined Protobuf RPC tool mediated by the Host Capability Broker.
    ConfinedRpc(Arc<ConfinedRpcToolHandle>),
    /// Wasmtime Component Model (`ConfinedComponent`, WIT `oms:plugin@0.1.0`) tool
    /// running with zero ambient WASI authority and per-invocation isolated `wasmtime::Store`.
    ConfinedWasm(Arc<WasmComponentTool>),
}

impl std::fmt::Debug for ToolBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TrustedStatic(tool) => f
                .debug_tuple("TrustedStatic")
                .field(&tool.descriptor().tool_id)
                .finish(),
            Self::ConfinedRpc(handle) => f.debug_tuple("ConfinedRpc").field(handle).finish(),
            Self::ConfinedWasm(tool) => f
                .debug_tuple("ConfinedWasm")
                .field(&tool.descriptor().tool_id)
                .finish(),
        }
    }
}

/// Running OS-confined Protobuf RPC tool subprocess tagged with its [`AuthorizationDomain`].
///
/// Dropping the final `Arc<ConfinedRpcToolHandle>` shuts down the RPC endpoint and kills
/// the entire confined process group (`-pgid`) via `ConfinedChild::drop`.
pub struct ConfinedRpcToolHandle {
    instance_id: ModuleInstanceId,
    identity: ModuleIdentity,
    authorization_domain: AuthorizationDomain,
    client: Arc<RpcToolClient>,
    child: Mutex<ConfinedChild>,
    discovered_tools: Vec<ToolDescriptor>,
    applied_confinement: AppliedConfinement,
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

/// Entry stored inside [`ToolRegistry`] binding a [`ToolDescriptor`] to its verified backend.
#[derive(Debug, Clone)]
pub struct RegisteredTool {
    pub descriptor: ToolDescriptor,
    pub module_digest: ArtifactDigest,
    pub trust_class: TrustClass,
    pub authorization_domain: Option<AuthorizationDomain>,
    pub backend: ToolBackend,
}

/// Session-scoped registry of authorized tools (both `TrustedStatic` and `ConfinedRpc`).
#[derive(Debug, Clone, Default)]
pub struct ToolRegistry {
    tools: BTreeMap<String, RegisteredTool>,
}

impl ToolRegistry {
    /// Construct an empty [`ToolRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a trusted in-process Rust tool (`TrustClass::TrustedStatic`).
    pub fn register_static(&mut self, tool: Arc<dyn Tool>) -> Result<(), RuntimeError> {
        let descriptor = tool.descriptor();
        let digest =
            ArtifactDigest::sha256_of(format!("trusted-static:{}", descriptor.tool_id).as_bytes());
        self.register_static_with_digest(tool, digest)
    }

    /// Register a trusted in-process Rust tool with an explicit [`ArtifactDigest`].
    pub fn register_static_with_digest(
        &mut self,
        tool: Arc<dyn Tool>,
        module_digest: ArtifactDigest,
    ) -> Result<(), RuntimeError> {
        let descriptor = tool.descriptor();
        if descriptor.tool_id.trim().is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "tool_id must not be empty".to_owned(),
            ));
        }
        let tool_id = descriptor.tool_id.clone();
        self.tools.insert(
            tool_id,
            RegisteredTool {
                descriptor,
                module_digest,
                trust_class: TrustClass::TrustedStatic,
                authorization_domain: None,
                backend: ToolBackend::TrustedStatic(tool),
            },
        );
        Ok(())
    }

    /// Register a tool exposed by an active [`ConfinedRpcToolHandle`].
    pub fn register_confined(
        &mut self,
        descriptor: ToolDescriptor,
        handle: Arc<ConfinedRpcToolHandle>,
    ) -> Result<(), RuntimeError> {
        if descriptor.tool_id.trim().is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "confined tool_id must not be empty".to_owned(),
            ));
        }
        let tool_id = descriptor.tool_id.clone();
        let module_digest = handle.module_identity().artifact_digest.clone();
        let auth_domain = handle.authorization_domain().clone();
        self.tools.insert(
            tool_id,
            RegisteredTool {
                descriptor,
                module_digest,
                trust_class: TrustClass::ConfinedNative,
                authorization_domain: Some(auth_domain),
                backend: ToolBackend::ConfinedRpc(handle),
            },
        );
        Ok(())
    }

    /// Register a Wasmtime Component Model tool (`TrustClass::ConfinedComponent`).
    pub fn register_wasm(&mut self, tool: Arc<WasmComponentTool>) -> Result<(), RuntimeError> {
        let descriptor = tool.descriptor();
        let digest =
            ArtifactDigest::sha256_of(format!("confined-wasm:{}", descriptor.tool_id).as_bytes());
        self.register_wasm_with_digest(tool, digest)
    }

    /// Register a Wasmtime Component Model tool (`TrustClass::ConfinedComponent`) bound to an
    /// explicit `.wasm` [`ArtifactDigest`].
    pub fn register_wasm_with_digest(
        &mut self,
        tool: Arc<WasmComponentTool>,
        module_digest: ArtifactDigest,
    ) -> Result<(), RuntimeError> {
        let descriptor = tool.descriptor();
        if descriptor.tool_id.trim().is_empty() {
            return Err(RuntimeError::InvalidArgument(
                "wasm tool_id must not be empty".to_owned(),
            ));
        }
        let tool_id = descriptor.tool_id.clone();
        self.tools.insert(
            tool_id,
            RegisteredTool {
                descriptor,
                module_digest,
                trust_class: TrustClass::ConfinedComponent,
                authorization_domain: None,
                backend: ToolBackend::ConfinedWasm(tool),
            },
        );
        Ok(())
    }

    /// Look up a registered tool by `tool_id`.
    pub fn get(&self, tool_id: &str) -> Option<&RegisteredTool> {
        self.tools.get(tool_id)
    }

    /// Deterministically sorted slice of all registered [`ToolDescriptor`]s.
    pub fn descriptors(&self) -> Vec<ToolDescriptor> {
        self.tools
            .values()
            .map(|registered| registered.descriptor.clone())
            .collect()
    }

    /// Number of registered tools.
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Returns `true` if no tools are registered.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Shut down all unique [`ConfinedRpcToolHandle`] processes referenced by this registry.
    ///
    /// Always attempts cleanup of EVERY unique handle even when an earlier handle returns an
    /// error, returning the first error encountered after all handles have been shut down (`L5`).
    pub async fn shutdown_confined_tools(&self) -> Result<(), RuntimeError> {
        let mut seen: Vec<Arc<ConfinedRpcToolHandle>> = Vec::new();
        for reg in self.tools.values() {
            if let ToolBackend::ConfinedRpc(ref handle) = reg.backend {
                if !seen.iter().any(|existing| Arc::ptr_eq(existing, handle)) {
                    seen.push(Arc::clone(handle));
                }
            }
        }
        shutdown_all_collect_first_error(seen, |handle| async move { handle.shutdown().await })
            .await
    }
}

/// Handle returned by [`ToolHost::load_active_from_store_any`] identifying the loaded
/// confined backend (`ConfinedNative` RPC subprocess vs `ConfinedComponent` Wasm) (`M18`).
#[derive(Clone)]
pub enum LoadedStoreModule {
    /// OS-confined native Protobuf RPC subprocess (`TrustClass::ConfinedNative`).
    ConfinedNative(Arc<ConfinedRpcToolHandle>),
    /// Wasmtime Component Model module (`TrustClass::ConfinedComponent`).
    ConfinedComponent {
        identity: ModuleIdentity,
        tools: Vec<Arc<WasmComponentTool>>,
    },
}

impl std::fmt::Debug for LoadedStoreModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConfinedNative(handle) => f.debug_tuple("ConfinedNative").field(handle).finish(),
            Self::ConfinedComponent { identity, tools } => {
                let tool_ids: Vec<String> =
                    tools.iter().map(|tool| tool.descriptor().tool_id).collect();
                f.debug_struct("ConfinedComponent")
                    .field("module_id", &identity.module_id)
                    .field("artifact_digest", &identity.artifact_digest)
                    .field("tools", &tool_ids)
                    .finish()
            }
        }
    }
}

/// Composite pool key guaranteeing confined processes are NEVER shared across
/// distinct module digests or incompatible authorization domains (RFC-0001 §4.3, `B5`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DomainProcessKey {
    module_id: String,
    artifact_digest: String,
    authorization_domain: String,
}

/// Supervisor managing OS-confined Protobuf RPC tool subprocesses with strict
/// authorization-domain isolation and pre-spawn store integrity verification.
pub struct ToolHost {
    limits: WireLimits,
    deadlines: WireDeadlines,
    next_instance_id: ModuleInstanceId,
    processes: HashMap<DomainProcessKey, Arc<ConfinedRpcToolHandle>>,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the output shows supervisor state and leaves out the static wire configuration"
)]
impl std::fmt::Debug for ToolHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolHost")
            .field("active_processes", &self.processes.len())
            .field("next_instance_id", &self.next_instance_id)
            .finish()
    }
}

impl Default for ToolHost {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolHost {
    /// Construct a new [`ToolHost`] with default [`WireLimits`] and R17 [`WireDeadlines`].
    pub fn new() -> Self {
        Self {
            limits: WireLimits::default(),
            deadlines: WireDeadlines::default(),
            next_instance_id: ModuleInstanceId::initial(),
            processes: HashMap::new(),
        }
    }

    /// Override RPC framing, concurrency, and flow-control [`WireLimits`].
    pub fn with_wire_limits(mut self, limits: WireLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Override R17 stalled-peer [`WireDeadlines`].
    pub fn with_wire_deadlines(mut self, deadlines: WireDeadlines) -> Self {
        self.deadlines = deadlines;
        self
    }

    /// Number of supervised confined processes currently tracked.
    pub fn active_process_count(&self) -> usize {
        self.processes.len()
    }

    fn allocate_instance_id(&mut self) -> Result<ModuleInstanceId, RuntimeError> {
        let current = self.next_instance_id;
        self.next_instance_id = current.checked_next()?;
        Ok(current)
    }

    /// Verify an installed module in [`StoreManager`] at `policy_epoch`, enforce its
    /// context-bound local grant, spawn its immutable generation entrypoint under
    /// zero-FS fail-closed OS confinement (`oms-confinement`) wired to `fs_broker`,
    /// discover its tools via RPC `tool.list`, and register them into `registry`.
    ///
    /// Fails closed on:
    /// - Post-install artifact/manifest/lockfile tampering (`StoreError::DigestMismatch` / `TamperDetected`).
    /// - Missing or cross-context grants (`StoreError::CrossContextGrantDenied` / `GrantDenied`).
    /// - Confinement enforcement failure (`ConfinementError`).
    /// - RPC handshake or `tool.list` failure (immediately kills the child process tree).
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature that other crates can call"
    )]
    pub async fn load_active_from_store(
        &mut self,
        store: &StoreManager,
        module_id: &str,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        auth_domain: &AuthorizationDomain,
        fs_broker: Arc<ConfinedFsCapBroker>,
        registry: &mut ToolRegistry,
    ) -> Result<Arc<ConfinedRpcToolHandle>, RuntimeError> {
        self.load_active_from_store_with_policy_and_args(
            store,
            module_id,
            context,
            policy_epoch,
            auth_domain,
            |policy| {
                debug_assert_eq!(policy.read_only_paths, [] as [std::path::PathBuf; 0]);
                debug_assert_eq!(policy.read_write_paths, [] as [std::path::PathBuf; 0]);
                policy
            },
            std::iter::empty::<&str>(),
            fs_broker,
            registry,
        )
        .await
    }

    /// Same pre-spawn cryptographic generation hash verification + context-bound local grant
    /// verification as [`Self::load_active_from_store`], while allowing the caller to configure
    /// scoped OS confinement rules (e.g. workspace-bound Landlock paths) and explicit CLI flags
    /// for Phase 3 confined tool packs (`oms/tool-re-disasm`, `oms/tool-board`, etc.).
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature that other crates can call"
    )]
    pub async fn load_active_from_store_with_policy_and_args<F, I, S>(
        &mut self,
        store: &StoreManager,
        module_id: &str,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        auth_domain: &AuthorizationDomain,
        configure_policy: F,
        args: I,
        fs_broker: Arc<ConfinedFsCapBroker>,
        registry: &mut ToolRegistry,
    ) -> Result<Arc<ConfinedRpcToolHandle>, RuntimeError>
    where
        F: FnOnce(ConfinementPolicy) -> ConfinementPolicy,
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        // 1. Re-hash every file in the immutable generation & verify context-bound grant FIRST.
        let report = store.verify_installed_at_epoch(module_id, context, policy_epoch)?;

        // 2. Enforce explicit context-bound local Host Grant Store admission (R21, B5, Scenario 14).
        match report.grant_check {
            GrantCheck::Authorized { .. } => {}
            GrantCheck::CrossContextGrantDenied {
                requested_context,
                granted_contexts,
            } => {
                return Err(RuntimeError::Store(StoreError::CrossContextGrantDenied {
                    module_id: report.identity.module_id.as_str().to_owned(),
                    requested_context: execution_context_key(&requested_context),
                    granted_contexts: granted_contexts.iter().map(execution_context_key).collect(),
                }));
            }
            GrantCheck::Denied { reason, .. } => {
                return Err(RuntimeError::Store(StoreError::GrantDenied {
                    module_id: report.identity.module_id.as_str().to_owned(),
                    reason,
                }));
            }
        }

        if report.trust_class != TrustClass::ConfinedNative {
            return Err(RuntimeError::Store(StoreError::UnsupportedTrustClass {
                trust_class: report.trust_class,
                reason: "ToolHost::load_active_from_store only spawns ConfinedNative modules"
                    .to_owned(),
            }));
        }

        let host_caps: Arc<dyn HostCapProxy> = fs_broker;
        self.spawn_confined_binary_with_policy(
            &report.entrypoint_path,
            report.identity,
            auth_domain,
            configure_policy,
            args,
            host_caps,
            registry,
        )
        .await
    }

    /// Spawn (or reuse within the EXACT same `(module_id, artifact_digest, authorization_domain)`)
    /// a `ConfinedNative` RPC tool binary with **zero direct filesystem paths**,
    /// `allow_network = false`, `allow_subprocess = false`, and brokered `host_caps`.
    pub async fn spawn_confined_binary(
        &mut self,
        entrypoint_path: &Path,
        identity: ModuleIdentity,
        auth_domain: &AuthorizationDomain,
        host_caps: Arc<dyn HostCapProxy>,
        registry: &mut ToolRegistry,
    ) -> Result<Arc<ConfinedRpcToolHandle>, RuntimeError> {
        self.spawn_confined_binary_with_policy(
            entrypoint_path,
            identity,
            auth_domain,
            |policy| {
                debug_assert_eq!(policy.read_only_paths, [] as [std::path::PathBuf; 0]);
                debug_assert_eq!(policy.read_write_paths, [] as [std::path::PathBuf; 0]);
                policy
            },
            std::iter::empty::<&str>(),
            host_caps,
            registry,
        )
        .await
    }

    /// Spawn (or reuse within the EXACT same `(module_id, artifact_digest, authorization_domain)`)
    /// a `ConfinedNative` RPC tool binary under mandatory Linux Landlock + seccomp-BPF OS
    /// confinement (`oms-confinement`) with `configure_policy` applied to the default-deny
    /// [`ConfinementPolicy`] (`allow_network = false`, `allow_subprocess = false`).
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature that other crates can call"
    )]
    pub async fn spawn_confined_binary_with_policy<F, I, S>(
        &mut self,
        entrypoint_path: &Path,
        identity: ModuleIdentity,
        auth_domain: &AuthorizationDomain,
        configure_policy: F,
        args: I,
        host_caps: Arc<dyn HostCapProxy>,
        registry: &mut ToolRegistry,
    ) -> Result<Arc<ConfinedRpcToolHandle>, RuntimeError>
    where
        F: FnOnce(ConfinementPolicy) -> ConfinementPolicy,
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let pool_key = DomainProcessKey {
            module_id: identity.module_id.as_str().to_owned(),
            artifact_digest: identity.artifact_digest.as_hex().to_owned(),
            authorization_domain: auth_domain.as_str().to_owned(),
        };

        // Reuse ONLY if the exact same `(module_id, artifact_digest, authorization_domain)`
        // process is already running and healthy (strictly zero cross-domain reuse!).
        if let Some(existing) = self.processes.get(&pool_key).cloned() {
            if existing.matches_domain(auth_domain) && existing.is_alive().await {
                for desc in existing.discovered_tools() {
                    registry.register_confined(desc.clone(), Arc::clone(&existing))?;
                }
                return Ok(existing);
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of a process that failed its liveness check and is replaced below"
            )]
            let _ = existing.shutdown().await;
            self.processes.remove(&pool_key);
        }

        // Strict fail-closed OS confinement policy (RFC-0001 §4.3).
        let base_policy = ConfinementPolicy::new(entrypoint_path, auth_domain.as_str())
            .with_allow_network(false)
            .with_allow_subprocess(false);
        let policy = configure_policy(base_policy);

        let mut child = spawn_confined(&policy, args)?;
        let applied_confinement = child.applied_confinement().clone();

        let instance_id = self.allocate_instance_id()?;
        let host_info = default_handshake_info(
            "oms-runtime",
            env!("CARGO_PKG_VERSION"),
            TrustClass::TrustedStatic,
            &[ContractSlot::Tool],
            &self.limits,
        );

        // Each freshly spawned stdio subprocess owns a dedicated OS pipe pair starting at
        // `ConnectionEpoch::initial()`, matching `oms-store` and `oms-tool-files`.
        let client = match RpcToolClient::from_child(
            child.inner_mut(),
            ConnectionEpoch::initial(),
            host_info,
            host_caps,
            self.limits.clone(),
            self.deadlines.clone(),
        )
        .await
        {
            Ok(client) => Arc::new(client),
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the RPC connect error is returned, and dropping child retries a failed kill"
                )]
                let _ = child.kill_tree().await;
                return Err(RuntimeError::from(err));
            }
        };

        let discovered_tools = match client.list_tools().await {
            Ok(tools) => tools,
            Err(err) => {
                client.shutdown();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the tool.list error is returned, and dropping child retries a failed kill"
                )]
                let _ = child.kill_tree().await;
                return Err(RuntimeError::from(err));
            }
        };

        let handle = Arc::new(ConfinedRpcToolHandle {
            instance_id,
            identity,
            authorization_domain: auth_domain.clone(),
            client,
            child: Mutex::new(child),
            discovered_tools: discovered_tools.clone(),
            applied_confinement,
        });

        for desc in discovered_tools {
            registry.register_confined(desc, Arc::clone(&handle))?;
        }

        self.processes.insert(pool_key, Arc::clone(&handle));
        Ok(handle)
    }

    /// Compile, validate, and discover all tools exported by a `wasm32-wasip2` WebAssembly
    /// Component (`package oms:plugin@0.1.0`, `world tool-plugin`), registering each discovered
    /// tool into `registry` as [`ToolBackend::ConfinedWasm`] (`TrustClass::ConfinedComponent`)
    /// with default-deny empty `required_capabilities`.
    pub async fn load_wasm_component(
        &self,
        wasm_bytes: &[u8],
        config: WasmComponentConfig,
        registry: &mut ToolRegistry,
    ) -> Result<Vec<Arc<WasmComponentTool>>, RuntimeError> {
        self.load_wasm_component_with_caps(wasm_bytes, config, registry, |_| Vec::new())
            .await
    }

    /// Compile, validate, and discover all tools exported by a `wasm32-wasip2` WebAssembly
    /// Component, attaching host-owned `required_capabilities` resolved per tool descriptor
    /// before registering each tool into `registry`.
    pub async fn load_wasm_component_with_caps<F>(
        &self,
        wasm_bytes: &[u8],
        config: WasmComponentConfig,
        registry: &mut ToolRegistry,
        cap_resolver: F,
    ) -> Result<Vec<Arc<WasmComponentTool>>, RuntimeError>
    where
        F: FnMut(&WasmToolDescriptor) -> Vec<CapabilitySpec>,
    {
        let module_digest = ArtifactDigest::sha256_of(wasm_bytes);
        let host = WasmComponentHost::from_bytes(wasm_bytes, config)?;
        let tools = host.load_tools_with_caps(cap_resolver).await?;
        let mut registered = Vec::with_capacity(tools.len());
        for tool in tools {
            let arc_tool = Arc::new(tool);
            registry.register_wasm_with_digest(Arc::clone(&arc_tool), module_digest.clone())?;
            registered.push(arc_tool);
        }
        Ok(registered)
    }

    /// Verify an installed module in [`StoreManager`] at `policy_epoch`, enforce its
    /// context-bound local grant, and dispatch seamlessly by verified [`TrustClass`] /
    /// [`ModuleTransport`] (`M18`):
    /// - `TrustClass::ConfinedNative` (`ModuleTransport::NativeRpcStdio`) -> spawns under
    ///   zero-FS fail-closed Linux confinement (`oms-confinement`) via [`Self::spawn_confined_binary`].
    /// - `TrustClass::ConfinedComponent` (`ModuleTransport::WasmComponent`) -> compiles and
    ///   registers its exported WIT tools under [`WasmComponentHost`] (`wasm_config`) bound to
    ///   the granted host capabilities.
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature that other crates can call"
    )]
    pub async fn load_active_from_store_any(
        &mut self,
        store: &StoreManager,
        module_id: &str,
        context: &ExecutionContextScope,
        policy_epoch: PolicyEpoch,
        auth_domain: &AuthorizationDomain,
        fs_broker: Arc<ConfinedFsCapBroker>,
        wasm_config: WasmComponentConfig,
        registry: &mut ToolRegistry,
    ) -> Result<LoadedStoreModule, RuntimeError> {
        let report = store.verify_installed_at_epoch(module_id, context, policy_epoch)?;

        let granted_capabilities = match report.grant_check {
            GrantCheck::Authorized { grant } => grant.capabilities,
            GrantCheck::CrossContextGrantDenied {
                requested_context,
                granted_contexts,
            } => {
                return Err(RuntimeError::Store(StoreError::CrossContextGrantDenied {
                    module_id: report.identity.module_id.as_str().to_owned(),
                    requested_context: execution_context_key(&requested_context),
                    granted_contexts: granted_contexts.iter().map(execution_context_key).collect(),
                }));
            }
            GrantCheck::Denied { reason, .. } => {
                return Err(RuntimeError::Store(StoreError::GrantDenied {
                    module_id: report.identity.module_id.as_str().to_owned(),
                    reason,
                }));
            }
        };

        match (report.trust_class, report.identity.transport) {
            (TrustClass::ConfinedNative, ModuleTransport::NativeRpcStdio) => {
                let handle = self
                    .spawn_confined_binary(
                        &report.entrypoint_path,
                        report.identity,
                        auth_domain,
                        fs_broker as Arc<dyn HostCapProxy>,
                        registry,
                    )
                    .await?;
                Ok(LoadedStoreModule::ConfinedNative(handle))
            }
            (TrustClass::ConfinedComponent, ModuleTransport::WasmComponent) => {
                let wasm_bytes = std::fs::read(&report.entrypoint_path).map_err(|err| {
                    RuntimeError::WasmHost(WasmHostError::Io(format!(
                        "failed to read verified wasm component '{}': {err}",
                        report.entrypoint_path.display()
                    )))
                })?;
                let host = WasmComponentHost::from_bytes(&wasm_bytes, wasm_config)?;
                let tools = host
                    .load_tools_with_caps(|_| granted_capabilities.clone())
                    .await?;
                let mut registered = Vec::with_capacity(tools.len());
                for tool in tools {
                    let arc_tool = Arc::new(tool);
                    registry.register_wasm_with_digest(
                        Arc::clone(&arc_tool),
                        report.identity.artifact_digest.clone(),
                    )?;
                    registered.push(arc_tool);
                }
                Ok(LoadedStoreModule::ConfinedComponent {
                    identity: report.identity,
                    tools: registered,
                })
            }
            (trust_class, transport) => {
                Err(RuntimeError::Store(StoreError::UnsupportedTrustClass {
                    trust_class,
                    reason: format!(
                        "ToolHost::load_active_from_store_any cannot load {trust_class:?} with transport {transport:?}"
                    ),
                }))
            }
        }
    }

    /// Gracefully shut down and kill+reap all supervised confined tool subprocesses.
    ///
    /// Always attempts cleanup of EVERY unique handle even when an earlier handle returns an
    /// error, returning the first error encountered after all handles have been shut down (`L5`).
    pub async fn shutdown_all(&mut self) -> Result<(), RuntimeError> {
        let handles: Vec<Arc<ConfinedRpcToolHandle>> =
            self.processes.drain().map(|(_, handle)| handle).collect();
        let mut seen: Vec<Arc<ConfinedRpcToolHandle>> = Vec::with_capacity(handles.len());
        for handle in handles {
            if !seen.iter().any(|existing| Arc::ptr_eq(existing, &handle)) {
                seen.push(handle);
            }
        }
        shutdown_all_collect_first_error(seen, |handle| async move { handle.shutdown().await })
            .await
    }
}

async fn shutdown_all_collect_first_error<T, F, Fut>(
    items: Vec<T>,
    mut shutdown_fn: F,
) -> Result<(), RuntimeError>
where
    F: FnMut(T) -> Fut,
    Fut: std::future::Future<Output = Result<(), RuntimeError>>,
{
    let mut first_err: Option<RuntimeError> = None;
    for item in items {
        if let Err(err) = shutdown_fn(item).await {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use super::*;

    #[tokio::test]
    async fn l5_shutdown_collects_first_error_and_cleans_up_all_remaining_handles() {
        let cleaned = Arc::new(StdMutex::new(Vec::<usize>::new()));
        let cleaned_ref = Arc::clone(&cleaned);

        let res = shutdown_all_collect_first_error(vec![1usize, 2, 3, 4], move |id| {
            let log = Arc::clone(&cleaned_ref);
            async move {
                log.lock().unwrap().push(id);
                match id {
                    1 => Err(RuntimeError::Internal("handle-1-failed".to_owned())),
                    3 => Err(RuntimeError::Internal("handle-3-failed".to_owned())),
                    _ => Ok(()),
                }
            }
        })
        .await;

        assert_eq!(
            *cleaned.lock().unwrap(),
            vec![1, 2, 3, 4],
            "L5: shutdown must attempt cleanup of EVERY remaining handle even after earlier errors"
        );
        let err = res.expect_err("first error must be returned");
        assert!(
            err.to_string().contains("handle-1-failed"),
            "L5: expected first error 'handle-1-failed', got: {err}"
        );
    }
}
