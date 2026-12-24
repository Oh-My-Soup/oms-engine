//! Verifies, starts and stops confined tools.

use std::{
    collections::{BTreeSet, HashMap},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    sync::Arc,
};

use oms_confinement::ConfinementPolicy;
use oms_contracts::{
    ArtifactDigest, AuthorizationDomain, CapabilitySpec, ExecutionContextScope, ModuleId,
    ModuleIdentity, ModuleInstanceId, ModuleTransport, PolicyEpoch, ResourceHandleId, TrustClass,
};
use oms_sdk::{HostCapProxy, Tool};
use oms_security_runtime::ConfinedFsCapBroker;
use oms_store::{GrantCheck, HostGrantRecord, StoreError, StoreManager, execution_context_key};
use oms_wasm_host::{
    WasmComponentConfig, WasmComponentHost, WasmComponentTool, WasmHostError, WasmToolDescriptor,
};
use oms_wire::WireDeadlines;

use super::{
    confined_process::ConfinedRpcToolHandle,
    launch::{ModuleLaunch, base_policy},
    module_grant::{GrantedHostCaps, ModuleGrant},
    registry::ToolRegistry,
};
use crate::error::RuntimeError;

/// The module that [`ToolHost::load_active_from_store_any`] loaded, by the kind of its confinement.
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

/// Underlying broker or proxy bound to a confined process, kept alive alongside the process so
/// pointer identity comparison is free of address reuse (ABA).
enum BrokerIdentity {
    FsBroker(Arc<ConfinedFsCapBroker>),
    Proxy(Arc<dyn HostCapProxy>),
}

impl BrokerIdentity {
    fn same_broker(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::FsBroker(left), Self::FsBroker(right)) => Arc::ptr_eq(left, right),
            (Self::Proxy(left), Self::Proxy(right)) => Arc::ptr_eq(left, right),
            (Self::FsBroker(_), Self::Proxy(_)) | (Self::Proxy(_), Self::FsBroker(_)) => false,
        }
    }
}

/// A module binary to start for one authorization domain.
struct ConfinedModule {
    entrypoint_path: PathBuf,
    identity: ModuleIdentity,
    authorization_domain: AuthorizationDomain,
    grant: Arc<ModuleGrant>,
    host_caps: Arc<dyn HostCapProxy>,
    broker: BrokerIdentity,
}

/// A running process and how it was started.
struct SupervisedProcess {
    handle: Arc<ConfinedRpcToolHandle>,
    broker: BrokerIdentity,
    policy: ConfinementPolicy,
    args: Vec<OsString>,
}

/// Supervisor managing OS-confined Protobuf RPC tool subprocesses with strict
/// authorization-domain isolation and pre-spawn store integrity verification.
pub struct ToolHost {
    deadlines: WireDeadlines,
    next_instance_id: ModuleInstanceId,
    processes: HashMap<DomainProcessKey, SupervisedProcess>,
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
    /// Construct a new [`ToolHost`] with default R17 [`WireDeadlines`].
    pub fn new() -> Self {
        Self {
            deadlines: WireDeadlines::default(),
            next_instance_id: ModuleInstanceId::initial(),
            processes: HashMap::new(),
        }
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
    /// The grant is the module authority layer of every call. `registry` watches the grant store
    /// from now on, and the module is stopped when its grant ends.
    ///
    /// Fails closed on:
    /// - Post-install artifact/manifest/lockfile tampering (`StoreError::DigestMismatch` / `TamperDetected`).
    /// - Missing or cross-context grants (`StoreError::CrossContextGrantDenied` / `GrantDenied`).
    /// - A tool that asks for more than the grant (`StoreError::ToolExceedsGrant`).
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
                debug_assert_eq!(policy.read_only_paths, [] as [PathBuf; 0]);
                debug_assert_eq!(policy.read_write_paths, [] as [PathBuf; 0]);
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
    /// scoped OS confinement rules (e.g. workspace-bound paths) and explicit CLI flags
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
        S: AsRef<OsStr>,
    {
        // 1. Re-hash every file in the immutable generation & verify context-bound grant FIRST.
        let report = store.verify_installed_at_epoch(module_id, context, policy_epoch)?;

        // 2. Enforce explicit context-bound local Host Grant Store admission (R21, B5, Scenario 14).
        let record = authorized_grant(report.grant_check, &report.identity)?;

        if report.trust_class != TrustClass::ConfinedNative {
            return Err(RuntimeError::Store(StoreError::UnsupportedTrustClass {
                trust_class: report.trust_class,
                reason: "ToolHost::load_active_from_store only spawns ConfinedNative modules"
                    .to_owned(),
            }));
        }

        registry.watch_grants(store.grant_store().clone());
        let module = granted_module(
            store,
            record,
            report.entrypoint_path,
            report.identity,
            auth_domain,
            fs_broker,
        )?;
        self.start_or_reuse(module, configure_policy, args, registry)
            .await
    }

    /// Spawn a `ConfinedNative` RPC tool binary with **zero direct filesystem paths**,
    /// `allow_network = false`, `allow_subprocess = false`, and brokered `host_caps`. Reuses a
    /// running process under the same rules as [`Self::spawn_confined_binary_with_policy`].
    ///
    /// The binary runs without a host grant: calls of tools that need a capability are denied.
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
                debug_assert_eq!(policy.read_only_paths, [] as [PathBuf; 0]);
                debug_assert_eq!(policy.read_write_paths, [] as [PathBuf; 0]);
                policy
            },
            std::iter::empty::<&str>(),
            host_caps,
            registry,
        )
        .await
    }

    /// Spawn a `ConfinedNative` RPC tool binary under the mandatory sandbox of the operating
    /// system (`oms-confinement`) with `configure_policy` applied to the default-deny
    /// [`ConfinementPolicy`] (`allow_network = false`, `allow_subprocess = false`).
    ///
    /// A running process is reused only for the same module identity and authorization domain,
    /// and only if its grant scope, host capability proxy, policy and arguments are the same. If
    /// any of those differs, the running process is stopped and replaced.
    ///
    /// The binary runs without a host grant: calls of tools that need a capability are denied.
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
        S: AsRef<OsStr>,
    {
        let broker = BrokerIdentity::Proxy(Arc::clone(&host_caps));
        let module = ConfinedModule {
            entrypoint_path: entrypoint_path.to_path_buf(),
            identity,
            authorization_domain: auth_domain.clone(),
            grant: Arc::new(ModuleGrant::nothing()),
            host_caps,
            broker,
        };
        self.start_or_reuse(module, configure_policy, args, registry)
            .await
    }

    async fn start_or_reuse<F, I, S>(
        &mut self,
        module: ConfinedModule,
        configure_policy: F,
        args: I,
        registry: &mut ToolRegistry,
    ) -> Result<Arc<ConfinedRpcToolHandle>, RuntimeError>
    where
        F: FnOnce(ConfinementPolicy) -> ConfinementPolicy,
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let args: Vec<OsString> = args
            .into_iter()
            .map(|arg| arg.as_ref().to_os_string())
            .collect();
        let auth_domain = &module.authorization_domain;
        let policy = configure_policy(base_policy(
            &module.entrypoint_path,
            &module.identity.artifact_digest,
            auth_domain,
        ));
        let pool_key = DomainProcessKey {
            module_id: module.identity.module_id.as_str().to_owned(),
            artifact_digest: module.identity.artifact_digest.as_hex().to_owned(),
            authorization_domain: auth_domain.as_str().to_owned(),
        };

        if let Some(existing) = self.processes.get(&pool_key) {
            let handle = Arc::clone(&existing.handle);
            if handle.stop_reason().is_none()
                && handle.module_identity() == &module.identity
                && handle.grant().same_scope(&module.grant)
                && existing.broker.same_broker(&module.broker)
                && existing.policy == policy
                && existing.args == args
                && handle.is_alive().await
            {
                registry.register_confined(&handle)?;
                return Ok(handle);
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of a process that cannot be reused and is replaced below"
            )]
            let _ = handle.shutdown().await;
            self.processes.remove(&pool_key);
        }

        let launch = ModuleLaunch {
            instance_id: self.allocate_instance_id()?,
            policy: policy.clone(),
            identity: module.identity,
            authorization_domain: module.authorization_domain,
            args: args.clone(),
            host_caps: module.host_caps,
            grant: module.grant,
            deadlines: self.deadlines.clone(),
        };
        let handle = Arc::new(launch.start().await?);
        if let Err(error) = registry.register_confined(&handle) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "returning the primary registration rejection error after stopping the child"
            )]
            let _ = handle.shutdown().await;
            return Err(error);
        }
        self.processes.insert(
            pool_key,
            SupervisedProcess {
                handle: Arc::clone(&handle),
                broker: module.broker,
                policy,
                args,
            },
        );
        Ok(handle)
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
        let registered: Vec<Arc<WasmComponentTool>> = tools.into_iter().map(Arc::new).collect();
        let module = format!("WebAssembly component {}", module_digest.as_hex());
        registry.register_wasm_batch(&module, &registered, &module_digest, None)?;
        Ok(registered)
    }

    /// Verify an installed module in [`StoreManager`] at `policy_epoch`, enforce its
    /// context-bound local grant, and load it by its verified [`TrustClass`] and
    /// [`ModuleTransport`]:
    /// - `TrustClass::ConfinedNative` (`ModuleTransport::NativeRpcStdio`) -> spawns under
    ///   zero-FS fail-closed OS confinement (`oms-confinement`) via [`Self::spawn_confined_binary`].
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
        let is_quarantined_bundle = report.is_quarantined_bundle();
        let record = authorized_grant(report.grant_check, &report.identity)?;
        registry.watch_grants(store.grant_store().clone());

        match (report.trust_class, report.identity.transport) {
            (TrustClass::ConfinedNative, ModuleTransport::NativeRpcStdio) => {
                let module = granted_module(
                    store,
                    record,
                    report.entrypoint_path,
                    report.identity,
                    auth_domain,
                    fs_broker,
                )?;
                let handle = self
                    .start_or_reuse(
                        module,
                        |policy| policy,
                        std::iter::empty::<&str>(),
                        registry,
                    )
                    .await?;
                Ok(LoadedStoreModule::ConfinedNative(handle))
            }
            (TrustClass::ConfinedComponent, ModuleTransport::WasmComponent) => {
                if is_quarantined_bundle || store.is_quarantined_bundle(&report.identity)? {
                    return Err(RuntimeError::Store(StoreError::UnsupportedTrustClass {
                        trust_class: report.trust_class,
                        reason: format!(
                            "module '{}' is a quarantined marketplace data bundle and cannot be loaded as an executable WebAssembly component",
                            report.identity.module_id
                        ),
                    }));
                }
                let wasm_bytes = std::fs::read(&report.entrypoint_path).map_err(|err| {
                    RuntimeError::WasmHost(WasmHostError::Io(format!(
                        "failed to read verified wasm component '{}': {err}",
                        report.entrypoint_path.display()
                    )))
                })?;
                let grant = Arc::new(ModuleGrant::from_record(
                    store.grant_store().clone(),
                    record,
                    host_workspace(&fs_broker)?,
                ));
                let host = WasmComponentHost::from_bytes(&wasm_bytes, wasm_config)?;
                let tools = host
                    .load_tools_with_caps(|_| grant.capabilities().to_vec())
                    .await?;
                let runtime_tool_ids: Vec<String> =
                    tools.iter().map(|tool| tool.descriptor().tool_id).collect();
                verify_runtime_wasm_tools(
                    &report.identity.module_id,
                    report
                        .discovered_tools
                        .iter()
                        .map(|tool| tool.tool_id.as_str()),
                    runtime_tool_ids.iter().map(String::as_str),
                )?;
                let registered: Vec<Arc<WasmComponentTool>> =
                    tools.into_iter().map(Arc::new).collect();
                registry.register_wasm_batch(
                    report.identity.module_id.as_str(),
                    &registered,
                    &report.identity.artifact_digest,
                    Some(&grant),
                )?;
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
    /// Always attempts cleanup of every handle even when an earlier one returns an error, and
    /// returns the first error after all handles have been shut down.
    pub async fn shutdown_all(&mut self) -> Result<(), RuntimeError> {
        let handles: Vec<Arc<ConfinedRpcToolHandle>> = self
            .processes
            .drain()
            .map(|(_, process)| process.handle)
            .collect();
        shutdown_all_collect_first_error(handles, |handle| async move { handle.shutdown().await })
            .await
    }
}

/// Verify that runtime WebAssembly tool IDs contain no duplicates and exactly match the
/// verified install-time tool set.
fn verify_runtime_wasm_tools<'a>(
    module_id: &ModuleId,
    expected: impl IntoIterator<Item = &'a str>,
    runtime: impl IntoIterator<Item = &'a str>,
) -> Result<(), StoreError> {
    let mut expected_tool_ids: BTreeSet<&'a str> = BTreeSet::new();
    for tool_id in expected {
        if !expected_tool_ids.insert(tool_id) {
            return Err(StoreError::TamperDetected {
                module_id: module_id.as_str().to_owned(),
                reason: format!(
                    "verified install-time WebAssembly component tools contain duplicate tool_id '{tool_id}'"
                ),
            });
        }
    }
    let mut runtime_tool_ids: BTreeSet<&'a str> = BTreeSet::new();
    for tool_id in runtime {
        if !runtime_tool_ids.insert(tool_id) {
            return Err(StoreError::TamperDetected {
                module_id: module_id.as_str().to_owned(),
                reason: format!(
                    "runtime WebAssembly component reported duplicate tool_id '{tool_id}'"
                ),
            });
        }
    }
    if runtime_tool_ids != expected_tool_ids {
        return Err(StoreError::TamperDetected {
            module_id: module_id.as_str().to_owned(),
            reason: format!(
                "runtime WebAssembly component tools {runtime_tool_ids:?} disagree with verified install-time tools {expected_tool_ids:?}"
            ),
        });
    }
    Ok(())
}

/// The grant that authorizes the module, or the error that says why there is none.
fn authorized_grant(
    grant_check: GrantCheck,
    identity: &ModuleIdentity,
) -> Result<HostGrantRecord, RuntimeError> {
    let module_id = identity.module_id.as_str().to_owned();
    match grant_check {
        GrantCheck::Authorized { grant } => Ok(grant),
        GrantCheck::CrossContextGrantDenied {
            requested_context,
            granted_contexts,
        } => Err(RuntimeError::Store(StoreError::CrossContextGrantDenied {
            module_id,
            requested_context: execution_context_key(&requested_context),
            granted_contexts: granted_contexts.iter().map(execution_context_key).collect(),
        })),
        GrantCheck::Denied { reason, .. } => Err(RuntimeError::Store(StoreError::GrantDenied {
            module_id,
            reason,
        })),
    }
}

/// A module of `store` that runs under the verified grant `record`.
fn granted_module(
    store: &StoreManager,
    record: HostGrantRecord,
    entrypoint_path: PathBuf,
    identity: ModuleIdentity,
    auth_domain: &AuthorizationDomain,
    fs_broker: Arc<ConfinedFsCapBroker>,
) -> Result<ConfinedModule, RuntimeError> {
    let grant = Arc::new(ModuleGrant::from_record(
        store.grant_store().clone(),
        record,
        host_workspace(&fs_broker)?,
    ));
    let epochs = fs_broker.epochs().clone();
    let broker = BrokerIdentity::FsBroker(Arc::clone(&fs_broker));
    Ok(ConfinedModule {
        entrypoint_path,
        identity,
        authorization_domain: auth_domain.clone(),
        host_caps: Arc::new(GrantedHostCaps::new(fs_broker, epochs, Arc::clone(&grant))),
        broker,
        grant,
    })
}

/// The name under which `broker` serves the workspace root.
fn host_workspace(broker: &ConfinedFsCapBroker) -> Result<ResourceHandleId, RuntimeError> {
    let manifest_name = ResourceHandleId::new("workspace-root")?;
    if broker.has_root(&manifest_name) {
        return Ok(manifest_name);
    }
    Ok(ResourceHandleId::new("workspace")?)
}

pub(super) async fn shutdown_all_collect_first_error<T, F, Fut>(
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
    async fn shutdown_returns_the_first_error_and_still_cleans_up_every_handle() {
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
            "every handle is cleaned up, also after an error"
        );
        let err = res.expect_err("first error must be returned");
        assert!(
            err.to_string().contains("handle-1-failed"),
            "expected first error 'handle-1-failed', got: {err}"
        );
    }

    #[test]
    fn runtime_wasm_tool_verification_rejects_duplicate_tool_ids() {
        let module_id = ModuleId::new("demo/comp").expect("valid test module id");

        verify_runtime_wasm_tools(&module_id, ["alpha", "beta"], ["beta", "alpha"])
            .expect("matching unique runtime tool sets must pass");

        let dup_runtime = verify_runtime_wasm_tools(&module_id, ["foo"], ["foo", "foo"])
            .expect_err("duplicate runtime tool IDs must fail closed");
        assert!(
            matches!(
                dup_runtime,
                StoreError::TamperDetected {
                    module_id: ref reported_module_id,
                    ref reason,
                } if reported_module_id == module_id.as_str()
                    && reason.contains("duplicate tool_id 'foo'")
            ),
            "expected TamperDetected for duplicate runtime tool ID, got {dup_runtime:?}"
        );

        let dup_expected = verify_runtime_wasm_tools(&module_id, ["foo", "foo"], ["foo"])
            .expect_err("duplicate install-time tool IDs must fail closed");
        assert!(
            matches!(
                dup_expected,
                StoreError::TamperDetected {
                    module_id: ref reported_module_id,
                    ref reason,
                } if reported_module_id == module_id.as_str()
                    && reason.contains("duplicate tool_id 'foo'")
            ),
            "expected TamperDetected for duplicate install-time tool ID, got {dup_expected:?}"
        );

        let mismatch = verify_runtime_wasm_tools(&module_id, ["foo"], ["bar"])
            .expect_err("mismatched runtime tool IDs must fail closed");
        assert!(
            matches!(
                mismatch,
                StoreError::TamperDetected {
                    module_id: ref reported_module_id,
                    ..
                } if reported_module_id == module_id.as_str()
            ),
            "expected TamperDetected for mismatched tools, got {mismatch:?}"
        );
    }
}
