//! State of one invocation: its limits, its authority, and the host functions that it can call.

use std::time::{Duration, Instant};

use oms_contracts::{RelativeResourcePath, ResourceHandleId};
use oms_sdk::{
    HostFsReadRequest, HostFsReadResponse, SdkError,
    fs_grant::{authorize_fs_read, scrub_stale_epoch},
};
use wasmtime::{Trap, UpdateDeadline, component::ResourceTable};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::{
    bindings::oms::plugin::host_caps, config::WasmComponentConfig, host::WasmInvocationContext,
    limiter::TrackedStoreLimits, wasi_restricted::build_restricted_wasi_ctx,
};

/// Host state of one [`wasmtime::Store`].
///
/// Created fresh for every invocation so untrusted components can never share
/// mutable state across authorization domains (RFC-0001 §4.3 B5).
pub(crate) struct HostState {
    wasi: WasiCtx,
    resource_table: ResourceTable,
    pub(crate) limiter: TrackedStoreLimits,
    invocation: WasmInvocationContext,
    pub(crate) max_host_calls: u32,
    max_fs_read_bytes: u32,
    pub(crate) host_calls_made: u32,
    pub(crate) host_call_quota_exceeded: bool,
    /// The last refusal or failure that the guest got for a host call.
    pub(crate) last_broker_error: Option<SdkError>,
    started_at: Instant,
    max_execution_duration: Duration,
    /// Epochs that this invocation may last.
    deadline_ticks: u64,
    elapsed_ticks: u64,
    pub(crate) deadline_exceeded: bool,
}

impl HostState {
    pub(crate) fn new(
        config: &WasmComponentConfig,
        invocation: WasmInvocationContext,
        max_host_calls: u32,
    ) -> Self {
        Self {
            wasi: build_restricted_wasi_ctx(),
            resource_table: ResourceTable::new(),
            limiter: TrackedStoreLimits::from_config(config),
            invocation,
            max_host_calls,
            max_fs_read_bytes: config.max_fs_read_bytes,
            host_calls_made: 0,
            host_call_quota_exceeded: false,
            last_broker_error: None,
            started_at: Instant::now(),
            max_execution_duration: config.max_execution_duration,
            deadline_ticks: config.epoch_deadline_ticks(),
            elapsed_ticks: 0,
            deadline_exceeded: false,
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.invocation.cancel.is_cancelled()
    }

    /// Called at every epoch while the guest runs. An error stops the guest, and otherwise it
    /// yields to the async runtime once.
    pub(crate) fn on_epoch(&mut self) -> wasmtime::Result<UpdateDeadline> {
        if self.is_cancelled() {
            return Err(wasmtime::format_err!("wasm component execution cancelled"));
        }
        self.elapsed_ticks = self.elapsed_ticks.saturating_add(1);
        if self.elapsed_ticks >= self.deadline_ticks
            || self.started_at.elapsed() >= self.max_execution_duration
        {
            self.deadline_exceeded = true;
            return Err(Trap::Interrupt.into());
        }
        Ok(UpdateDeadline::Yield(1))
    }
}

/// Check a read against the grant of the invocation and pass it on to the broker. An error comes
/// with the text that the guest gets.
async fn read_file(
    invocation: &WasmInvocationContext,
    max_fs_read_bytes: u32,
    req: host_caps::FsReadRequest,
) -> Result<HostFsReadResponse, (SdkError, String)> {
    let root_handle = ResourceHandleId::new(req.root_handle)
        .map_err(|error| refusal(SdkError::Contract(error)))?;
    let relative_path = RelativeResourcePath::parse(&req.rel_path)
        .map_err(|error| refusal(SdkError::Contract(error)))?;
    if relative_path.is_root() {
        return Err(refusal(SdkError::InvalidArgument(
            "fs-read requires a non-empty relative file path".to_owned(),
        )));
    }
    if !authorize_fs_read(
        &invocation.granted_capabilities,
        &root_handle,
        &relative_path,
        req.max_bytes,
    ) {
        return Err(refusal(SdkError::CapabilityDenied(
            "capability denied by host grant".to_owned(),
        )));
    }
    let max_bytes = u32::try_from(req.max_bytes)
        .unwrap_or(u32::MAX)
        .min(max_fs_read_bytes);
    invocation
        .host_caps
        .fs_read(HostFsReadRequest {
            root_handle,
            relative_path,
            offset: req.offset,
            max_bytes,
            lease_epoch: invocation.lease_epoch,
            policy_epoch: invocation.policy_epoch,
            capability_epoch: invocation.capability_epoch,
        })
        .await
        // The guest must not learn the live epochs.
        .map_err(scrub_stale_epoch)
}

fn refusal(error: SdkError) -> (SdkError, String) {
    let message = error.to_string();
    (error, message)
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
        if self.is_cancelled() {
            return Err(wasmtime::format_err!("wasm component execution cancelled"));
        }

        // Exceeding the quota traps the component, so that a hostile guest cannot ignore returned
        // errors and keep spamming the host boundary.
        if self.host_calls_made >= self.max_host_calls {
            self.host_call_quota_exceeded = true;
            return Err(wasmtime::format_err!(
                "host call quota exceeded ({} calls)",
                self.max_host_calls
            ));
        }
        self.host_calls_made = self.host_calls_made.saturating_add(1);

        match read_file(&self.invocation, self.max_fs_read_bytes, req).await {
            Ok(response) => Ok(Ok(host_caps::FsReadResponse {
                bytes: response.content,
                total_size: response.total_size,
                truncated: !response.eof,
            })),
            Err((error, message)) => {
                self.last_broker_error = Some(error);
                Ok(Err(message))
            }
        }
    }
}
