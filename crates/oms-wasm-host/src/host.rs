//! Wasmtime Component Model runtime host (`WasmComponentHost`) enforcing
//! fuel, memory/table, epoch/wall-clock, host-call quota, output byte caps,
//! zero ambient WASI authority, and capability-brokered `oms:plugin/host-caps`
//! imports (RFC-0001 §4.3 `ConfinedComponent`, §7 Phase 2).

#![forbid(unsafe_code)]

use std::{
    path::Path,
    sync::Arc,
    thread::JoinHandle,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{
    CapabilityEpoch, CapabilitySpec, LeaseEpoch, MAX_TOOLS_PER_MODULE, PolicyEpoch,
    RelativeResourcePath, ResourceHandleId, ToolInvocation,
};
use oms_sdk::{
    CancelSignal, HostCapProxy, HostFsListRequest, HostFsListResponse, HostFsReadRequest,
    HostFsReadResponse, SdkError,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use wasmtime::{
    Config, Engine, Store, Trap, UpdateDeadline,
    component::{Component, HasSelf, Linker, ResourceTable},
};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::{
    bindings::{self, ToolPlugin, oms::plugin::host_caps},
    config::WasmComponentConfig,
    error::WasmHostError,
    limiter::TrackedStoreLimits,
    tool_adapter::WasmComponentTool,
    wasi_restricted::build_restricted_wasi_ctx,
};

/// Static tool descriptor returned by a component's exported `oms:plugin/tool.list-tools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmToolDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema_json: String,
}

/// Structured tool invocation result returned by [`WasmComponentHost::invoke`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmToolResponse {
    pub content_text: String,
    pub details_json: String,
    pub is_error: bool,
    /// Total Wasmtime fuel consumed during component instantiation and invocation.
    pub fuel_consumed: u64,
    /// Number of `oms:plugin/host-caps` calls executed during this invocation.
    pub host_calls_made: u32,
}

/// Per-invocation authority and fencing context supplied to [`WasmComponentHost::invoke`].
///
/// Every `oms:plugin/host-caps::fs-read` call executed by the guest is checked
/// against `granted_capabilities` first and then routed through `host_caps`
/// stamped with `(lease_epoch, policy_epoch, capability_epoch)` so the host
/// broker can enforce dispatch-time revalidation before touching any OS resource.
#[derive(Clone)]
pub struct WasmInvocationContext {
    pub host_caps: Arc<dyn HostCapProxy>,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
    pub granted_capabilities: Vec<CapabilitySpec>,
    pub cancel: CancelSignal,
}

impl WasmInvocationContext {
    /// Construct a new invocation context bound to explicit fencing epochs with
    /// default-deny empty `granted_capabilities`.
    pub fn new(
        host_caps: Arc<dyn HostCapProxy>,
        lease_epoch: LeaseEpoch,
        policy_epoch: PolicyEpoch,
        capability_epoch: CapabilityEpoch,
    ) -> Self {
        Self {
            host_caps,
            lease_epoch,
            policy_epoch,
            capability_epoch,
            granted_capabilities: Vec::new(),
            cancel: CancelSignal::never(),
        }
    }

    /// Attach explicitly granted host capabilities to this invocation context.
    pub fn with_granted_capabilities(mut self, granted_capabilities: Vec<CapabilitySpec>) -> Self {
        self.granted_capabilities = granted_capabilities;
        self
    }

    /// Attach a cooperative [`CancelSignal`] to this invocation context.
    pub fn with_cancel(mut self, cancel: CancelSignal) -> Self {
        self.cancel = cancel;
        self
    }

    /// Derive invocation fencing epochs and granted capabilities from an OMS [`ToolInvocation`].
    ///
    /// Fails closed with [`WasmHostError::MissingAuthorizationBinding`] when
    /// `invocation.binding` is `None`.
    pub fn from_tool_invocation(
        invocation: &ToolInvocation,
        host_caps: Arc<dyn HostCapProxy>,
        cancel: CancelSignal,
    ) -> Result<Self, WasmHostError> {
        let Some(binding) = &invocation.binding else {
            return Err(WasmHostError::MissingAuthorizationBinding);
        };
        Ok(Self {
            host_caps,
            lease_epoch: binding.lease_epoch,
            policy_epoch: binding.policy_epoch,
            capability_epoch: binding.capability_epoch,
            granted_capabilities: invocation.granted_capabilities.clone(),
            cancel,
        })
    }
}

const SCRUBBED_STALE_EPOCH_MESSAGE: &str = "stale authorization epoch";

fn sanitize_guest_broker_error(err: &SdkError) -> (String, SdkError) {
    if matches!(err, SdkError::StaleEpoch(_)) {
        return (
            SCRUBBED_STALE_EPOCH_MESSAGE.to_owned(),
            SdkError::StaleEpoch(SCRUBBED_STALE_EPOCH_MESSAGE.to_owned()),
        );
    }
    let msg = err.to_string();
    if !matches!(err, SdkError::NotFound(_) | SdkError::InvalidArgument(_)) {
        let lower = msg.to_ascii_lowercase();
        if lower.contains("epoch fence")
            || lower.contains("epoch mismatch")
            || lower.contains("lease_epoch")
            || lower.contains("policy_epoch")
            || lower.contains("capability_epoch")
            || lower.contains("stale epoch")
            || lower.contains("stale_epoch")
        {
            return (
                SCRUBBED_STALE_EPOCH_MESSAGE.to_owned(),
                SdkError::StaleEpoch(SCRUBBED_STALE_EPOCH_MESSAGE.to_owned()),
            );
        }
    }
    (msg, err.clone())
}

fn relative_path_within_prefix<'a>(
    subpath: Option<&RelativeResourcePath>,
    req_path: &'a RelativeResourcePath,
) -> Option<&'a str> {
    match subpath {
        None => Some(req_path.as_str()),
        Some(prefix) if prefix.is_root() => Some(req_path.as_str()),
        Some(prefix) => {
            let req = req_path.as_str();
            let pref = prefix.as_str();
            if req == pref {
                Some("")
            } else {
                req.strip_prefix(pref)
                    .and_then(|rest| rest.strip_prefix('/'))
            }
        }
    }
}

fn matches_allowed_extension(path: &RelativeResourcePath, allowed_extensions: &[String]) -> bool {
    if allowed_extensions.is_empty() {
        return true;
    }
    let file_name = path.as_str().rsplit('/').next().unwrap_or("");
    let Some(ext) = Path::new(file_name)
        .extension()
        .and_then(|extension| extension.to_str())
    else {
        return false;
    };
    if ext.is_empty() {
        return false;
    }
    allowed_extensions.iter().any(|allowed| {
        let normalized = allowed.strip_prefix('.').unwrap_or(allowed.as_str());
        !normalized.is_empty() && ext.eq_ignore_ascii_case(normalized)
    })
}

fn authorize_fs_read(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    req_max_bytes: u64,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = cap
        else {
            continue;
        };

        if root_handle != req_root {
            continue;
        }

        let Some(rel_below) = relative_path_within_prefix(subpath.as_ref(), req_path) else {
            continue;
        };

        if !constraints.allow_subdirectories && rel_below.contains('/') {
            continue;
        }

        if !matches_allowed_extension(req_path, &constraints.allowed_extensions) {
            continue;
        }

        if let Some(limit) = constraints.max_read_bytes {
            // Reject over-budget reads AND zero-byte requests before touching the broker.
            if req_max_bytes == 0 || req_max_bytes > limit {
                continue;
            }
        }

        return true;
    }
    false
}

/// Fail-closed capability proxy used during `list_tools` discovery (zero host authority).
struct DenyAllHostCapProxy;

#[async_trait]
impl HostCapProxy for DenyAllHostCapProxy {
    async fn fs_read(&self, _req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "host capabilities are disabled during component discovery".to_owned(),
        ))
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "host capabilities are disabled during component discovery".to_owned(),
        ))
    }
}

/// Per-invocation isolated Wasmtime [`Store`] host state.
///
/// Created fresh for every invocation so untrusted components can never share
/// mutable state across authorization domains (RFC-0001 §4.3 B5).
struct HostState {
    wasi: WasiCtx,
    resource_table: ResourceTable,
    limiter: TrackedStoreLimits,
    host_caps: Arc<dyn HostCapProxy>,
    lease_epoch: LeaseEpoch,
    policy_epoch: PolicyEpoch,
    capability_epoch: CapabilityEpoch,
    granted_capabilities: Vec<CapabilitySpec>,
    cancel: CancelSignal,
    host_calls_made: u32,
    max_host_calls: u32,
    max_fs_read_bytes: u32,
    host_call_quota_exceeded: bool,
    last_broker_error: Option<SdkError>,
    elapsed_epoch_ticks: u64,
    epoch_deadline_exceeded: bool,
    cancelled_via_epoch: bool,
    started_at: Instant,
    max_execution_duration: Duration,
}

impl HostState {
    fn new(config: &WasmComponentConfig, ctx: WasmInvocationContext, max_host_calls: u32) -> Self {
        Self {
            wasi: build_restricted_wasi_ctx(),
            resource_table: ResourceTable::new(),
            limiter: TrackedStoreLimits::from_config(config),
            host_caps: ctx.host_caps,
            lease_epoch: ctx.lease_epoch,
            policy_epoch: ctx.policy_epoch,
            capability_epoch: ctx.capability_epoch,
            granted_capabilities: ctx.granted_capabilities,
            cancel: ctx.cancel,
            host_calls_made: 0,
            max_host_calls,
            max_fs_read_bytes: config.max_fs_read_bytes,
            host_call_quota_exceeded: false,
            last_broker_error: None,
            elapsed_epoch_ticks: 0,
            epoch_deadline_exceeded: false,
            cancelled_via_epoch: false,
            started_at: Instant::now(),
            max_execution_duration: config.max_execution_duration,
        }
    }
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.resource_table,
        }
    }
}

impl host_caps::Host for HostState {
    async fn fs_read(
        &mut self,
        req: host_caps::FsReadRequest,
    ) -> wasmtime::Result<Result<host_caps::FsReadResponse, String>> {
        // 1. Check cancellation before doing host work.
        if self.cancel.is_cancelled() {
            self.cancelled_via_epoch = true;
            return Err(wasmtime::format_err!("wasm component execution cancelled"));
        }

        // 2. Enforce strict per-invocation host-call quota. Exceeding quota
        //    traps the component immediately so a hostile guest cannot ignore
        //    returned errors and keep spamming the host boundary.
        if self.host_calls_made >= self.max_host_calls {
            self.host_call_quota_exceeded = true;
            return Err(wasmtime::format_err!(
                "host call quota exceeded ({} calls)",
                self.max_host_calls
            ));
        }
        self.host_calls_made = self.host_calls_made.saturating_add(1);

        // 3. Lexically validate handle & relative path before invoking broker.
        let root_handle = match ResourceHandleId::new(req.root_handle) {
            Ok(handle) => handle,
            Err(err) => {
                let sdk_err = SdkError::Contract(err);
                let msg = sdk_err.to_string();
                self.last_broker_error = Some(sdk_err);
                return Ok(Err(msg));
            }
        };

        let relative_path = match RelativeResourcePath::parse(&req.rel_path) {
            Ok(path) => path,
            Err(err) => {
                let sdk_err = SdkError::Contract(err);
                let msg = sdk_err.to_string();
                self.last_broker_error = Some(sdk_err);
                return Ok(Err(msg));
            }
        };

        if relative_path.is_root() {
            let sdk_err = SdkError::InvalidArgument(
                "fs-read requires a non-empty relative file path".to_owned(),
            );
            let msg = sdk_err.to_string();
            self.last_broker_error = Some(sdk_err);
            return Ok(Err(msg));
        }

        // 4. Enforce explicit granted_capabilities containment BEFORE calling the broker.
        if !authorize_fs_read(
            &self.granted_capabilities,
            &root_handle,
            &relative_path,
            req.max_bytes,
        ) {
            let sdk_err = SdkError::CapabilityDenied("capability denied by host grant".to_owned());
            let msg = sdk_err.to_string();
            self.last_broker_error = Some(sdk_err);
            return Ok(Err(msg));
        }

        // 5. Clamp requested bytes to host limit before calling broker.
        let clamped_max_bytes = u32::try_from(req.max_bytes.min(u64::from(self.max_fs_read_bytes)))
            .unwrap_or(self.max_fs_read_bytes);

        let broker_req = HostFsReadRequest {
            root_handle,
            relative_path,
            offset: req.offset,
            max_bytes: clamped_max_bytes,
            lease_epoch: self.lease_epoch,
            policy_epoch: self.policy_epoch,
            capability_epoch: self.capability_epoch,
        };

        // 6. Dispatch through capability broker with live epoch revalidation,
        //    scrubbing live epoch numbers from any StaleEpoch error returned to the guest.
        match self.host_caps.fs_read(broker_req).await {
            Ok(resp) => Ok(Ok(host_caps::FsReadResponse {
                bytes: resp.content,
                total_size: resp.total_size,
                truncated: !resp.eof,
            })),
            Err(sdk_err) => {
                let (guest_msg, scrubbed_err) = sanitize_guest_broker_error(&sdk_err);
                self.last_broker_error = Some(scrubbed_err);
                Ok(Err(guest_msg))
            }
        }
    }
}

/// Dedicated background `tokio::time::interval` ticker driving `engine.increment_epoch()`.
///
/// Running the ticker on its own lightweight Tokio timer thread guarantees that
/// even a CPU-spinning Wasm guest on a single-threaded caller runtime (such as
/// default `#[tokio::test]`) is still interrupted deterministically at its epoch deadline.
struct EpochTicker {
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn start(engine: Engine, tick_interval: Duration) -> Result<Self, WasmHostError> {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let join_handle = std::thread::Builder::new()
            .name("oms-wasm-epoch-ticker".to_owned())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    let mut ticker = tokio::time::interval(tick_interval);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    // Consume the immediate initial tick so the first epoch increment
                    // happens after one full `tick_interval`.
                    ticker.tick().await;
                    loop {
                        tokio::select! {
                            biased;
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = ticker.tick() => {
                                engine.increment_epoch();
                            }
                        }
                    }
                });
            })
            .map_err(|err| {
                WasmHostError::Io(format!("failed to spawn wasm epoch ticker thread: {err}"))
            })?;

        Ok(Self {
            shutdown_tx,
            join_handle: Some(join_handle),
        })
    }
}

impl Drop for EpochTicker {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "send only fails when the ticker thread has already dropped its receiver, and drop cannot report a panic from the joined thread"
    )]
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

struct HostInner {
    engine: Engine,
    component: Component,
    linker: Linker<HostState>,
    config: WasmComponentConfig,
    epoch_ticker: Arc<EpochTicker>,
}

/// Wasmtime Component Model runtime host for `ConfinedComponent` plugins
/// (`package oms:plugin@0.1.0`, `world tool-plugin`).
///
/// Cheap to clone: clones share the compiled [`Component`], [`Engine`], and
/// background epoch ticker while every invocation receives a fresh, isolated
/// [`Store`] with strict fuel, memory, table, epoch, host-call, and output caps.
#[derive(Clone)]
pub struct WasmComponentHost {
    inner: Arc<HostInner>,
}

impl WasmComponentHost {
    /// Compile and validate a WebAssembly Component from raw `.wasm` bytes.
    pub fn from_bytes(
        wasm_bytes: &[u8],
        config: WasmComponentConfig,
    ) -> Result<Self, WasmHostError> {
        config.validate()?;

        let mut engine_cfg = Config::new();
        engine_cfg.wasm_component_model(true);
        engine_cfg.consume_fuel(true);
        engine_cfg.epoch_interruption(true);

        let engine = Engine::new(&engine_cfg).map_err(|err| {
            WasmHostError::ComponentCompileFailed(format!("engine initialization failed: {err}"))
        })?;

        let component = Component::from_binary(&engine, wasm_bytes).map_err(|err| {
            WasmHostError::ComponentCompileFailed(format!("component compilation failed: {err}"))
        })?;

        let mut linker: Linker<HostState> = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker).map_err(|err| {
            WasmHostError::ComponentCompileFailed(format!(
                "failed to link restricted WASI p2: {err}"
            ))
        })?;
        ToolPlugin::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state).map_err(|err| {
            WasmHostError::ComponentCompileFailed(format!(
                "failed to link oms:plugin/host-caps: {err}"
            ))
        })?;

        let epoch_ticker = Arc::new(EpochTicker::start(
            engine.clone(),
            config.epoch_tick_interval,
        )?);

        Ok(Self {
            inner: Arc::new(HostInner {
                engine,
                component,
                linker,
                config,
                epoch_ticker,
            }),
        })
    }

    /// Read a `.wasm` component file from disk and compile it into a [`WasmComponentHost`].
    pub fn from_file(
        path: impl AsRef<Path>,
        config: WasmComponentConfig,
    ) -> Result<Self, WasmHostError> {
        let path_ref = path.as_ref();
        let bytes = std::fs::read(path_ref).map_err(|err| {
            WasmHostError::Io(format!(
                "failed to read wasm component '{}': {err}",
                path_ref.display()
            ))
        })?;
        Self::from_bytes(&bytes, config)
    }

    /// Create a new [`WasmComponentHost`] view sharing the already-compiled
    /// WebAssembly component and engine with updated per-invocation resource caps.
    ///
    /// Returns [`WasmHostError::InvalidConfig`] if `config` fails validation or
    /// specifies a different `epoch_tick_interval` than the shared engine ticker.
    pub fn with_config(&self, config: WasmComponentConfig) -> Result<Self, WasmHostError> {
        config.validate()?;
        if config.epoch_tick_interval != self.inner.config.epoch_tick_interval {
            return Err(WasmHostError::InvalidConfig(format!(
                "cannot change epoch_tick_interval ({:?} != {:?}) on a shared engine; construct a new WasmComponentHost instead",
                config.epoch_tick_interval, self.inner.config.epoch_tick_interval
            )));
        }
        Ok(Self {
            inner: Arc::new(HostInner {
                engine: self.inner.engine.clone(),
                component: self.inner.component.clone(),
                linker: self.inner.linker.clone(),
                config,
                epoch_ticker: self.inner.epoch_ticker.clone(),
            }),
        })
    }

    /// Borrow the active [`WasmComponentConfig`].
    pub fn config(&self) -> &WasmComponentConfig {
        &self.inner.config
    }

    /// Build a fresh isolated [`Store<HostState>`] armed with fuel, memory/table limiter,
    /// and epoch deadline callback.
    fn build_store(
        &self,
        ctx: WasmInvocationContext,
        max_host_calls: u32,
    ) -> Result<Store<HostState>, WasmHostError> {
        let config = &self.inner.config;
        let state = HostState::new(config, ctx, max_host_calls);
        let mut store = Store::new(&self.inner.engine, state);

        store.limiter(|host_state| &mut host_state.limiter);
        store.set_fuel(config.max_fuel).map_err(|err| {
            WasmHostError::InstantiationFailed(format!("failed to set store fuel: {err}"))
        })?;

        let deadline_ticks = config.epoch_deadline_ticks();
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(move |mut hook| {
            let data = hook.data_mut();
            if data.cancel.is_cancelled() {
                data.cancelled_via_epoch = true;
                return Err(wasmtime::format_err!("wasm component execution cancelled"));
            }
            data.elapsed_epoch_ticks = data.elapsed_epoch_ticks.saturating_add(1);
            if data.elapsed_epoch_ticks >= deadline_ticks
                || data.started_at.elapsed() >= data.max_execution_duration
            {
                data.epoch_deadline_exceeded = true;
                return Err(Trap::Interrupt.into());
            }
            Ok(UpdateDeadline::Yield(1))
        });

        Ok(store)
    }

    /// Deterministically classify a Wasmtime execution or instantiation error using
    /// recorded host-state flags first, then typed [`Trap`] inspection.
    fn classify_wasmtime_error(
        &self,
        store: &Store<HostState>,
        err: &wasmtime::Error,
        is_instantiation: bool,
    ) -> WasmHostError {
        let data = store.data();
        if data.cancelled_via_epoch || data.cancel.is_cancelled() {
            return WasmHostError::Cancelled;
        }
        if data.host_call_quota_exceeded {
            return WasmHostError::HostCallQuotaExceeded {
                max_host_calls: data.max_host_calls,
            };
        }
        if let Some(violation) = data.limiter.memory_violation() {
            return WasmHostError::MemoryLimitExceeded {
                requested_bytes: violation.requested,
                limit_bytes: violation.limit,
            };
        }
        if data.limiter.table_limit_exceeded() {
            return WasmHostError::TableLimitExceeded {
                limit_elements: data.limiter.max_table_elements(),
            };
        }
        if data.epoch_deadline_exceeded {
            return WasmHostError::ExecutionTimedOut {
                timeout: self.inner.config.max_execution_duration,
            };
        }
        if let Some(trap) = err.downcast_ref::<Trap>() {
            match trap {
                Trap::OutOfFuel => {
                    return WasmHostError::FuelExhausted {
                        max_fuel: self.inner.config.max_fuel,
                    };
                }
                Trap::Interrupt => {
                    return WasmHostError::ExecutionTimedOut {
                        timeout: self.inner.config.max_execution_duration,
                    };
                }
                _ => {}
            }
        }
        if is_instantiation {
            WasmHostError::InstantiationFailed(err.to_string())
        } else {
            WasmHostError::Trap(err.to_string())
        }
    }

    /// Enumerate all tools advertised by the guest component (`oms:plugin/tool.list-tools`).
    ///
    /// Executes with **zero** host capability authority (`max_host_calls = 0`, fail-closed proxy)
    /// and enforces both [`MAX_TOOLS_PER_MODULE`] and `config.max_output_bytes`.
    pub async fn list_tools(&self) -> Result<Vec<WasmToolDescriptor>, WasmHostError> {
        let ctx = WasmInvocationContext::new(
            Arc::new(DenyAllHostCapProxy),
            LeaseEpoch::initial(),
            PolicyEpoch::initial(),
            CapabilityEpoch::initial(),
        );
        let mut store = self.build_store(ctx, 0)?;
        let timeout = self.inner.config.max_execution_duration;

        let exec_fut = async {
            let bindings = ToolPlugin::instantiate_async(
                &mut store,
                &self.inner.component,
                &self.inner.linker,
            )
            .await
            .map_err(|err| self.classify_wasmtime_error(&store, &err, true))?;

            let wit_descs = bindings
                .oms_plugin_tool()
                .call_list_tools(&mut store)
                .await
                .map_err(|err| self.classify_wasmtime_error(&store, &err, false))?;

            if wit_descs.len() > MAX_TOOLS_PER_MODULE {
                return Err(WasmHostError::TooManyTools {
                    actual_tools: wit_descs.len(),
                    limit_tools: MAX_TOOLS_PER_MODULE,
                });
            }

            let mut total_bytes: usize = 0;
            let mut out = Vec::with_capacity(wit_descs.len());
            for desc in wit_descs {
                total_bytes = total_bytes
                    .saturating_add(desc.name.len())
                    .saturating_add(desc.description.len())
                    .saturating_add(desc.input_schema_json.len());
                if total_bytes > self.inner.config.max_output_bytes {
                    return Err(WasmHostError::OutputLimitExceeded {
                        actual_bytes: total_bytes,
                        limit_bytes: self.inner.config.max_output_bytes,
                    });
                }
                out.push(WasmToolDescriptor {
                    name: desc.name,
                    description: desc.description,
                    input_schema_json: desc.input_schema_json,
                });
            }

            Ok(out)
        };

        tokio::time::timeout(timeout, exec_fut)
            .await
            .map_err(|_| WasmHostError::ExecutionTimedOut { timeout })?
    }

    /// Invoke a named tool exported by this component inside a fresh, confined store.
    pub async fn invoke(
        &self,
        tool_name: impl Into<String>,
        args_json: impl Into<String>,
        ctx: WasmInvocationContext,
    ) -> Result<WasmToolResponse, WasmHostError> {
        if ctx.cancel.is_cancelled() {
            return Err(WasmHostError::Cancelled);
        }

        let mut store = self.build_store(ctx, self.inner.config.max_host_calls)?;
        let timeout = self.inner.config.max_execution_duration;
        let req = bindings::exports::oms::plugin::tool::ToolRequest {
            tool_name: tool_name.into(),
            args_json: args_json.into(),
        };

        let exec_fut = async {
            let bindings = ToolPlugin::instantiate_async(
                &mut store,
                &self.inner.component,
                &self.inner.linker,
            )
            .await
            .map_err(|err| self.classify_wasmtime_error(&store, &err, true))?;

            let guest_result = bindings
                .oms_plugin_tool()
                .call_invoke(&mut store, &req)
                .await
                .map_err(|err| self.classify_wasmtime_error(&store, &err, false))?;

            match guest_result {
                Ok(wit_resp) => {
                    let actual_bytes = wit_resp
                        .content_text
                        .len()
                        .saturating_add(wit_resp.details_json.len());
                    if actual_bytes > self.inner.config.max_output_bytes {
                        return Err(WasmHostError::OutputLimitExceeded {
                            actual_bytes,
                            limit_bytes: self.inner.config.max_output_bytes,
                        });
                    }

                    let remaining_fuel = store.get_fuel().unwrap_or(0);
                    let fuel_consumed = self.inner.config.max_fuel.saturating_sub(remaining_fuel);
                    let host_calls_made = store.data().host_calls_made;

                    Ok(WasmToolResponse {
                        content_text: wit_resp.content_text,
                        details_json: wit_resp.details_json,
                        is_error: wit_resp.is_error,
                        fuel_consumed,
                        host_calls_made,
                    })
                }
                Err(message) => {
                    if message.len() > self.inner.config.max_output_bytes {
                        return Err(WasmHostError::OutputLimitExceeded {
                            actual_bytes: message.len(),
                            limit_bytes: self.inner.config.max_output_bytes,
                        });
                    }
                    Err(WasmHostError::GuestError {
                        message,
                        last_broker_error: store.data().last_broker_error.clone(),
                    })
                }
            }
        };

        tokio::time::timeout(timeout, exec_fut)
            .await
            .map_err(|_| WasmHostError::ExecutionTimedOut { timeout })?
    }

    /// Discover all exported tools and wrap each one as an [`oms_sdk::Tool`] adapter
    /// ([`WasmComponentTool`]) with default-deny empty `required_capabilities`.
    pub async fn load_tools(&self) -> Result<Vec<WasmComponentTool>, WasmHostError> {
        self.load_tools_with_caps(|_| Vec::new()).await
    }

    /// Discover all exported tools and wrap each one as a [`WasmComponentTool`],
    /// attaching host-owned `required_capabilities` resolved per tool descriptor.
    pub async fn load_tools_with_caps<F>(
        &self,
        mut cap_resolver: F,
    ) -> Result<Vec<WasmComponentTool>, WasmHostError>
    where
        F: FnMut(&WasmToolDescriptor) -> Vec<CapabilitySpec>,
    {
        let descriptors = self.list_tools().await?;
        let mut tools = Vec::with_capacity(descriptors.len());
        for desc in &descriptors {
            let caps = cap_resolver(desc);
            tools.push(WasmComponentTool::from_wit_descriptor_with_caps(
                self.clone(),
                desc,
                caps,
            )?);
        }
        Ok(tools)
    }
}
