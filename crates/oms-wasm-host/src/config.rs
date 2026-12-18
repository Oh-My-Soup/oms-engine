//! Resource-limit configuration for [`crate::WasmComponentHost`]
//! (RFC-0001 §4.3 `ConfinedComponent`).

#![forbid(unsafe_code)]

use crate::error::WasmHostError;
use std::time::Duration;

/// Default Wasmtime fuel budget per component invocation.
pub const DEFAULT_MAX_FUEL: u64 = 10_000_000;

/// Default maximum linear memory bytes per component store (16 MiB).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum WebAssembly table elements per component store.
pub const DEFAULT_MAX_TABLE_ELEMENTS: usize = 1024;

/// Default maximum number of core instances allowed per component store.
pub const DEFAULT_MAX_INSTANCES: usize = 64;

/// Default maximum number of tables allowed per component store.
pub const DEFAULT_MAX_TABLES: usize = 64;

/// Default maximum number of linear memories allowed per component store.
pub const DEFAULT_MAX_MEMORIES: usize = 8;

/// Default maximum number of host capability calls (`oms:plugin/host-caps`) per invocation.
pub const DEFAULT_MAX_HOST_CALLS: u32 = 32;

/// Default maximum total response bytes (`content_text + details_json`) accepted from a guest.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 512 * 1024;

/// Default upper bound on bytes returned per `host-caps::fs-read` call (clamped before broker).
pub const DEFAULT_MAX_FS_READ_BYTES: u32 = 512 * 1024;

/// Default wall-clock execution timeout enforced via epoch interruption + async timeout.
pub const DEFAULT_MAX_EXECUTION_DURATION: Duration = Duration::from_secs(5);

/// Default interval between background epoch increments (`engine.increment_epoch()`).
pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(10);

/// Resource limits and confinement knobs enforced on every `ConfinedComponent` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmComponentConfig {
    /// Deterministic Wasmtime fuel budget per invocation (`config.consume_fuel(true)`).
    pub max_fuel: u64,
    /// Maximum linear memory size in bytes (`StoreLimitsBuilder::memory_size`).
    pub max_memory_bytes: usize,
    /// Maximum table elements (`StoreLimitsBuilder::table_elements`).
    pub max_table_elements: usize,
    /// Maximum core module instances per component instantiation.
    pub max_instances: usize,
    /// Maximum tables per component instantiation.
    pub max_tables: usize,
    /// Maximum linear memories per component instantiation.
    pub max_memories: usize,
    /// Maximum number of host capability calls permitted per invocation.
    pub max_host_calls: u32,
    /// Maximum combined UTF-8 byte length accepted from guest tool responses / descriptors.
    pub max_output_bytes: usize,
    /// Hard host-side byte cap applied to each `host-caps::fs-read` request before broker dispatch.
    pub max_fs_read_bytes: u32,
    /// Maximum wall-clock execution duration enforced via epoch interruption and async timeout.
    pub max_execution_duration: Duration,
    /// Tick cadence for background `engine.increment_epoch()` timer.
    pub epoch_tick_interval: Duration,
}

impl Default for WasmComponentConfig {
    fn default() -> Self {
        Self {
            max_fuel: DEFAULT_MAX_FUEL,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            max_instances: DEFAULT_MAX_INSTANCES,
            max_tables: DEFAULT_MAX_TABLES,
            max_memories: DEFAULT_MAX_MEMORIES,
            max_host_calls: DEFAULT_MAX_HOST_CALLS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_fs_read_bytes: DEFAULT_MAX_FS_READ_BYTES,
            max_execution_duration: DEFAULT_MAX_EXECUTION_DURATION,
            epoch_tick_interval: DEFAULT_EPOCH_TICK_INTERVAL,
        }
    }
}

impl WasmComponentConfig {
    /// Override `max_fuel`.
    pub fn with_max_fuel(mut self, max_fuel: u64) -> Self {
        self.max_fuel = max_fuel;
        self
    }

    /// Override `max_memory_bytes`.
    pub fn with_max_memory_bytes(mut self, max_memory_bytes: usize) -> Self {
        self.max_memory_bytes = max_memory_bytes;
        self
    }

    /// Override `max_table_elements`.
    pub fn with_max_table_elements(mut self, max_table_elements: usize) -> Self {
        self.max_table_elements = max_table_elements;
        self
    }

    /// Override `max_host_calls`.
    pub fn with_max_host_calls(mut self, max_host_calls: u32) -> Self {
        self.max_host_calls = max_host_calls;
        self
    }

    /// Override `max_output_bytes`.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Override `max_fs_read_bytes`.
    pub fn with_max_fs_read_bytes(mut self, max_fs_read_bytes: u32) -> Self {
        self.max_fs_read_bytes = max_fs_read_bytes;
        self
    }

    /// Override `max_execution_duration`.
    pub fn with_max_execution_duration(mut self, max_execution_duration: Duration) -> Self {
        self.max_execution_duration = max_execution_duration;
        self
    }

    /// Override `epoch_tick_interval`.
    pub fn with_epoch_tick_interval(mut self, epoch_tick_interval: Duration) -> Self {
        self.epoch_tick_interval = epoch_tick_interval;
        self
    }

    /// Validate that all configured limits are non-zero and well-formed.
    pub fn validate(&self) -> Result<(), WasmHostError> {
        if self.max_fuel == 0 {
            return Err(WasmHostError::InvalidConfig(
                "max_fuel must be >= 1".to_owned(),
            ));
        }
        if self.max_memory_bytes == 0 {
            return Err(WasmHostError::InvalidConfig(
                "max_memory_bytes must be >= 1".to_owned(),
            ));
        }
        if self.max_table_elements == 0 {
            return Err(WasmHostError::InvalidConfig(
                "max_table_elements must be >= 1".to_owned(),
            ));
        }
        if self.max_instances == 0 || self.max_tables == 0 || self.max_memories == 0 {
            return Err(WasmHostError::InvalidConfig(
                "max_instances, max_tables, and max_memories must each be >= 1".to_owned(),
            ));
        }
        if self.max_output_bytes == 0 {
            return Err(WasmHostError::InvalidConfig(
                "max_output_bytes must be >= 1".to_owned(),
            ));
        }
        if self.max_fs_read_bytes == 0 {
            return Err(WasmHostError::InvalidConfig(
                "max_fs_read_bytes must be >= 1".to_owned(),
            ));
        }
        if self.max_execution_duration.is_zero() {
            return Err(WasmHostError::InvalidConfig(
                "max_execution_duration must be > 0".to_owned(),
            ));
        }
        if self.epoch_tick_interval.is_zero() {
            return Err(WasmHostError::InvalidConfig(
                "epoch_tick_interval must be > 0".to_owned(),
            ));
        }
        Ok(())
    }

    /// Compute the epoch tick deadline corresponding to `max_execution_duration / epoch_tick_interval`
    /// plus one alignment tick so shared-ticker phase offsets never prematurely interrupt fast calls.
    pub fn epoch_deadline_ticks(&self) -> u64 {
        let tick_nanos = self.epoch_tick_interval.as_nanos().max(1);
        let dur_nanos = self.max_execution_duration.as_nanos();
        let ceil_ticks = dur_nanos
            .saturating_add(tick_nanos.saturating_sub(1))
            / tick_nanos;
        u64::try_from(ceil_ticks)
            .unwrap_or(u64::MAX - 1)
            .max(1)
            .saturating_add(1)
    }
}
