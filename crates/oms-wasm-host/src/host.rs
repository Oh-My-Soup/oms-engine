//! Wasmtime Component Model runtime host (`WasmComponentHost`) enforcing
//! fuel, memory/table, epoch/wall-clock, host-call quota, output byte caps,
//! zero ambient WASI authority, and capability-brokered `oms:plugin/host-caps`
//! imports (RFC-0001 §4.3 `ConfinedComponent`, §7 Phase 2).

use std::{path::Path, sync::Arc};

use oms_contracts::{
    CapabilityEpoch, CapabilitySpec, LeaseEpoch, MAX_TOOLS_PER_MODULE, PolicyEpoch, ToolInvocation,
};
use oms_sdk::{CancelSignal, DenyAllHostCapProxy, HostCapProxy};
use serde::{Deserialize, Serialize};
use wasmtime::{
    Config, Engine, Store, Trap,
    component::{Component, HasSelf, Linker},
};

use crate::{
    bindings::{self, ToolPlugin},
    config::WasmComponentConfig,
    epoch_ticker::EpochTicker,
    error::WasmHostError,
    host_state::HostState,
    tool_adapter::WasmComponentTool,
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

        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|mut hook| hook.data_mut().on_epoch());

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
        if data.is_cancelled() {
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
        if data.deadline_exceeded {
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
            Arc::new(DenyAllHostCapProxy::new(
                "host capabilities are disabled during component discovery",
            )),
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

        let mut cancel = ctx.cancel.clone();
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

        let raced = async {
            tokio::select! {
                biased;
                () = cancel.cancelled() => Err(WasmHostError::Cancelled),
                res = exec_fut => res,
            }
        };

        tokio::time::timeout(timeout, raced)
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
