//! Tracked `wasmtime::ResourceLimiter` wrapper over [`wasmtime::StoreLimitsBuilder`]
//! for deterministic `MemoryLimitExceeded` and `TableLimitExceeded` classification.

#![forbid(unsafe_code)]

use wasmtime::{ResourceLimiter, StoreLimits, StoreLimitsBuilder};

use crate::config::WasmComponentConfig;

/// Recorded memory growth rejection observed by [`TrackedStoreLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryLimitViolation {
    pub current_bytes: usize,
    pub requested_bytes: usize,
    pub limit_bytes: usize,
}

/// [`ResourceLimiter`] wrapping [`StoreLimits`] built via [`StoreLimitsBuilder`]
/// so any denied memory or table growth is recorded deterministically even if
/// the guest subsequently traps via allocator abort (`unreachable`).
#[derive(Debug)]
pub struct TrackedStoreLimits {
    inner: StoreLimits,
    max_memory_bytes: usize,
    max_table_elements: usize,
    memory_violation: Option<MemoryLimitViolation>,
    table_limit_exceeded: bool,
}

impl TrackedStoreLimits {
    /// Construct tracked store limits from [`WasmComponentConfig`].
    pub fn from_config(config: &WasmComponentConfig) -> Self {
        let inner = StoreLimitsBuilder::new()
            .memory_size(config.max_memory_bytes)
            .table_elements(config.max_table_elements)
            .instances(config.max_instances)
            .tables(config.max_tables)
            .memories(config.max_memories)
            .trap_on_grow_failure(true)
            .build();
        Self {
            inner,
            max_memory_bytes: config.max_memory_bytes,
            max_table_elements: config.max_table_elements,
            memory_violation: None,
            table_limit_exceeded: false,
        }
    }

    /// Return the first recorded memory limit violation, if any.
    pub fn memory_violation(&self) -> Option<MemoryLimitViolation> {
        self.memory_violation
    }

    /// Return `true` if a table growth exceeded `max_table_elements`.
    pub fn table_limit_exceeded(&self) -> bool {
        self.table_limit_exceeded
    }

    /// Return the configured table element limit.
    pub fn max_table_elements(&self) -> usize {
        self.max_table_elements
    }
}

impl ResourceLimiter for TrackedStoreLimits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_memory_bytes && self.memory_violation.is_none() {
            self.memory_violation = Some(MemoryLimitViolation {
                current_bytes: current,
                requested_bytes: desired,
                limit_bytes: self.max_memory_bytes,
            });
        }
        let result = self.inner.memory_growing(current, desired, maximum);
        match &result {
            Ok(false) | Err(_) if self.memory_violation.is_none() => {
                self.memory_violation = Some(MemoryLimitViolation {
                    current_bytes: current,
                    requested_bytes: desired,
                    limit_bytes: self.max_memory_bytes,
                });
            }
            _ => {}
        }
        result
    }

    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        if self.memory_violation.is_none() {
            self.memory_violation = Some(MemoryLimitViolation {
                current_bytes: 0,
                requested_bytes: self.max_memory_bytes.saturating_add(1),
                limit_bytes: self.max_memory_bytes,
            });
        }
        self.inner.memory_grow_failed(error)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_table_elements {
            self.table_limit_exceeded = true;
        }
        let result = self.inner.table_growing(current, desired, maximum);
        if matches!(&result, Ok(false) | Err(_)) {
            self.table_limit_exceeded = true;
        }
        result
    }

    fn table_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        self.table_limit_exceeded = true;
        self.inner.table_grow_failed(error)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}
