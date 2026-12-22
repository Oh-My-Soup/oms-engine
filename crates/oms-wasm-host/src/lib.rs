//! `oms-wasm-host` — Wasmtime Component Model (`ConfinedComponent`) runtime host
//! for OMS v2 (RFC-0001 v5 §§4.1, 4.3, 7 Phase 2).
//!
//! # Security & Confinement Guarantees
//! - **Zero ambient WASI authority**: Components run with an empty restricted
//!   WASI p2 context (zero preopened directories, zero inherited env/args, zero
//!   network/DNS, zero inherited stdio, fixed zero clocks).
//! - **Capability-brokered host imports**: All real host access flows exclusively
//!   through `oms:plugin/host-caps` routed to `Arc<dyn oms_sdk::HostCapProxy>`
//!   (e.g., `oms_security_runtime::ConfinedFsCapBroker`) stamped with the
//!   invocation's `(lease_epoch, policy_epoch, capability_epoch)`.
//! - **Per-invocation isolation**: Every invocation instantiates a fresh
//!   `wasmtime::Store` with zero shared mutable state across calls.
//! - **Deterministic resource caps**:
//!   - Fuel limits (`WasmComponentConfig::max_fuel` -> [`WasmHostError::FuelExhausted`])
//!   - Linear memory & table caps (`StoreLimitsBuilder` -> [`WasmHostError::MemoryLimitExceeded`] / [`WasmHostError::TableLimitExceeded`])
//!   - Epoch / wall-clock interruption (a thread that calls `engine.increment_epoch()` -> [`WasmHostError::ExecutionTimedOut`])
//!   - Per-invocation host-call quota (`max_host_calls` -> [`WasmHostError::HostCallQuotaExceeded`])
//!   - Response byte cap (`max_output_bytes` -> [`WasmHostError::OutputLimitExceeded`])

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod bindings;
mod config;
mod epoch_ticker;
mod error;
mod host;
mod host_state;
mod limiter;
mod tool_adapter;
mod wasi_restricted;

pub use oms_wit::{OMS_WIT_PACKAGE, OMS_WIT_SOURCE, OMS_WIT_WORLD};

pub use crate::{
    config::{
        DEFAULT_EPOCH_TICK_INTERVAL, DEFAULT_MAX_EXECUTION_DURATION, DEFAULT_MAX_FS_READ_BYTES,
        DEFAULT_MAX_FUEL, DEFAULT_MAX_HOST_CALLS, DEFAULT_MAX_INSTANCES, DEFAULT_MAX_MEMORIES,
        DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_TABLE_ELEMENTS,
        DEFAULT_MAX_TABLES, WasmComponentConfig,
    },
    error::WasmHostError,
    host::{WasmComponentHost, WasmInvocationContext, WasmToolDescriptor, WasmToolResponse},
    tool_adapter::WasmComponentTool,
};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use oms_sdk::SdkError;

    use super::*;

    #[test]
    fn config_validation_rejects_zero_limits() {
        assert!(WasmComponentConfig::default().validate().is_ok());

        for bad in [
            WasmComponentConfig::default().with_max_fuel(0),
            WasmComponentConfig::default().with_max_memory_bytes(0),
            WasmComponentConfig::default().with_max_table_elements(0),
            WasmComponentConfig::default().with_max_output_bytes(0),
            WasmComponentConfig::default().with_max_fs_read_bytes(0),
            WasmComponentConfig::default().with_max_execution_duration(Duration::ZERO),
            WasmComponentConfig::default().with_epoch_tick_interval(Duration::ZERO),
        ] {
            assert!(
                matches!(bad.validate(), Err(WasmHostError::InvalidConfig(_))),
                "expected InvalidConfig for {bad:?}"
            );
        }
    }

    #[test]
    fn epoch_deadline_ticks_rounds_up_with_alignment_slack() {
        let cfg = WasmComponentConfig::default()
            .with_max_execution_duration(Duration::from_millis(55))
            .with_epoch_tick_interval(Duration::from_millis(10));
        // ceil(55 / 10) = 6, plus 1 alignment tick = 7.
        assert_eq!(cfg.epoch_deadline_ticks(), 7);
    }

    #[test]
    fn invalid_wasm_and_missing_file_fail_closed() {
        let err = WasmComponentHost::from_bytes(
            b"not a valid wasm component",
            WasmComponentConfig::default(),
        )
        .err()
        .expect("invalid wasm bytes must fail compilation");
        assert!(matches!(err, WasmHostError::ComponentCompileFailed(_)));

        let io_err = WasmComponentHost::from_file(
            "/nonexistent/oms-wasm-host-missing.wasm",
            WasmComponentConfig::default(),
        )
        .err()
        .expect("missing component file must return Io error");
        assert!(matches!(io_err, WasmHostError::Io(_)));
    }

    #[test]
    fn error_mapping_preserves_broker_and_cancel_semantics() {
        assert_eq!(OMS_WIT_PACKAGE, "oms:plugin@0.1.0");
        assert_eq!(OMS_WIT_WORLD, "tool-plugin");
        assert!(OMS_WIT_SOURCE.contains("interface host-caps"));

        let stale = WasmHostError::GuestError {
            message: "denied".to_owned(),
            last_broker_error: Some(SdkError::StaleEpoch("lease mismatch".to_owned())),
        };
        assert!(stale.is_stale_epoch());
        assert!(!stale.is_capability_denied());
        assert!(matches!(stale.into_sdk_error(), SdkError::StaleEpoch(_)));

        let cap = WasmHostError::GuestError {
            message: "denied".to_owned(),
            last_broker_error: Some(SdkError::CapabilityDenied("unknown root".to_owned())),
        };
        assert!(cap.is_capability_denied());
        assert!(matches!(
            cap.into_sdk_error(),
            SdkError::CapabilityDenied(_)
        ));

        assert!(matches!(
            WasmHostError::Cancelled.into_sdk_error(),
            SdkError::Cancelled(_)
        ));

        assert!(matches!(
            WasmHostError::ExecutionTimedOut {
                timeout: Duration::from_millis(250),
            }
            .into_sdk_error(),
            SdkError::TimedOut(ref msg) if msg.contains("250ms")
        ));
    }
}
