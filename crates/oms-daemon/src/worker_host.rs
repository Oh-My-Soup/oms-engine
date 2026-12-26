//! Pluggable in-daemon worker host (`DaemonWorkerModule`) and bounded concurrent dispatch router
//! (`WorkerDispatchRouter`).
//!
//! Enforces:
//! - Strict per-worker and per-operation registration validation & deduplication.
//! - Fail-closed rejection of unknown workers and unsupported operations.
//! - Bounded JSON request and response payload byte sizes (`CS-37`).
//! - Bounded concurrent in-flight requests via [`tokio::sync::Semaphore`].
//! - Per-request timeout deadlines (`CS-37`) covering permit wait + handler execution.
//! - Clean shutdown draining that immediately rejects new requests, waits for in-flight work to
//!   drain up to the configured deadline, and invokes [`DaemonWorkerModule::shutdown`] on every
//!   registered worker.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::{
    sync::{Notify, Semaphore},
    time::{Instant, timeout, timeout_at},
};

use crate::{error::DaemonError, protocol::MAX_IPC_FRAME};

/// Hard ceiling on the number of worker modules registered in one [`WorkerDispatchRouter`].
pub const MAX_WORKER_MODULES: usize = 64;

/// Maximum UTF-8 byte length of a worker module name (`CS-37`).
pub const MAX_WORKER_NAME_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a worker operation name (`CS-37`).
pub const MAX_WORKER_OP_BYTES: usize = 64;

/// Maximum number of operations declared by a single worker module (`CS-37`).
pub const MAX_OPS_PER_WORKER: usize = 128;

/// Default maximum serialized JSON payload size for worker requests and responses (256 KiB).
pub const DEFAULT_MAX_WORKER_PAYLOAD_BYTES: usize = 256 * 1024;

/// Hard ceiling on worker JSON payload bytes (matches [`MAX_IPC_FRAME`]).
pub const HARD_MAX_WORKER_PAYLOAD_BYTES: usize = MAX_IPC_FRAME;

/// Default maximum number of concurrently executing worker requests.
pub const DEFAULT_MAX_CONCURRENT_WORKER_REQUESTS: usize = 32;

/// Hard ceiling on concurrent in-flight worker requests (`CS-37`).
pub const HARD_MAX_CONCURRENT_WORKER_REQUESTS: usize = 256;

/// Default per-request execution timeout deadline (`CS-37`).
pub const DEFAULT_WORKER_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default drain timeout used during [`WorkerDispatchRouter::shutdown`].
pub const DEFAULT_WORKER_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Typed error surface for [`WorkerDispatchRouter`] and [`DaemonWorkerModule`] implementations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkerHostError {
    #[error("invalid worker name `{name}`: {reason}")]
    InvalidWorkerName { name: String, reason: &'static str },

    #[error("invalid operation name `{op}` for worker `{worker}`: {reason}")]
    InvalidOpName {
        worker: String,
        op: String,
        reason: &'static str,
    },

    #[error("worker `{name}` is already registered")]
    DuplicateWorker { name: String },

    #[error("worker `{worker}` declared duplicate operation `{op}`")]
    DuplicateOp { worker: String, op: String },

    #[error("worker registration limit ({limit}) exceeded")]
    WorkerLimitExceeded { limit: usize },

    #[error("worker `{worker}` operation limit ({limit}) exceeded")]
    OpLimitExceeded { worker: String, limit: usize },

    #[error("worker `{worker}` must declare at least one supported operation")]
    EmptySupportedOps { worker: String },

    #[error("unknown worker `{worker}`")]
    UnknownWorker { worker: String },

    #[error("unsupported operation `{op}` for worker `{worker}`")]
    UnknownOp { worker: String, op: String },

    #[error("worker request payload ({bytes} bytes) exceeds limit ({max_bytes} bytes)")]
    PayloadTooLarge { bytes: usize, max_bytes: usize },

    #[error("worker response payload ({bytes} bytes) exceeds limit ({max_bytes} bytes)")]
    ResponseTooLarge { bytes: usize, max_bytes: usize },

    #[error("worker dispatch router is overloaded (max {max_concurrent} concurrent requests)")]
    Overloaded { max_concurrent: usize },

    #[error("worker `{worker}` operation `{op}` timed out after {timeout_ms} ms")]
    RequestTimedOut {
        worker: String,
        op: String,
        timeout_ms: u64,
    },

    #[error("worker dispatch router is shutting down")]
    ShuttingDown,

    #[error("invalid worker router configuration: {0}")]
    InvalidConfig(String),

    #[error("worker `{worker}` failed on `{op}`: {message}")]
    WorkerFailure {
        worker: String,
        op: String,
        message: String,
    },

    #[error("worker `{worker}` shutdown failed: {message}")]
    ShutdownFailure { worker: String, message: String },
}

impl From<WorkerHostError> for DaemonError {
    fn from(error: WorkerHostError) -> Self {
        match error {
            WorkerHostError::PayloadTooLarge { bytes, max_bytes }
            | WorkerHostError::ResponseTooLarge { bytes, max_bytes } => Self::FrameTooLarge {
                len: bytes,
                max: max_bytes,
            },
            WorkerHostError::InvalidWorkerName { .. }
            | WorkerHostError::InvalidOpName { .. }
            | WorkerHostError::DuplicateWorker { .. }
            | WorkerHostError::DuplicateOp { .. }
            | WorkerHostError::WorkerLimitExceeded { .. }
            | WorkerHostError::OpLimitExceeded { .. }
            | WorkerHostError::EmptySupportedOps { .. }
            | WorkerHostError::UnknownWorker { .. }
            | WorkerHostError::UnknownOp { .. }
            | WorkerHostError::InvalidConfig(_) => Self::InvalidArgument(error.to_string()),
            WorkerHostError::Overloaded { .. }
            | WorkerHostError::RequestTimedOut { .. }
            | WorkerHostError::ShuttingDown
            | WorkerHostError::WorkerFailure { .. }
            | WorkerHostError::ShutdownFailure { .. } => Self::Internal(error.to_string()),
        }
    }
}

/// Request envelope delivered to a registered [`DaemonWorkerModule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub request_id: u64,
    pub worker: String,
    pub op: String,
    pub payload: Value,
}

/// Response envelope returned by a registered [`DaemonWorkerModule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub worker: String,
    pub op: String,
    pub payload: Value,
}

/// Coarse health state reported by a [`DaemonWorkerModule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerHealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Point-in-time health snapshot reported by [`DaemonWorkerModule::health`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerHealth {
    pub worker: String,
    pub status: WorkerHealthStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub supported_ops: Vec<String>,
}

/// Immutable registration descriptor for a hosted worker module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerDescriptor {
    pub name: String,
    pub supported_ops: Vec<String>,
}

/// Bounded safety configuration for [`WorkerDispatchRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerRouterConfig {
    /// Maximum serialized JSON bytes accepted for a request or response payload.
    pub max_payload_bytes: usize,
    /// Maximum number of concurrent in-flight worker requests (`Semaphore` permits).
    pub max_concurrent_requests: usize,
    /// Hard per-request timeout deadline covering concurrency wait and handler execution.
    pub request_timeout: Duration,
    /// Maximum time to wait for in-flight requests to drain and workers to shut down.
    pub shutdown_drain_timeout: Duration,
    /// When `true`, reject immediately with [`WorkerHostError::Overloaded`] if all concurrency
    /// permits are occupied; when `false`, queue up to the remaining `request_timeout` budget.
    pub fail_fast_when_overloaded: bool,
}

impl Default for WorkerRouterConfig {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_WORKER_PAYLOAD_BYTES,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_WORKER_REQUESTS,
            request_timeout: DEFAULT_WORKER_REQUEST_TIMEOUT,
            shutdown_drain_timeout: DEFAULT_WORKER_SHUTDOWN_DRAIN_TIMEOUT,
            fail_fast_when_overloaded: false,
        }
    }
}

impl WorkerRouterConfig {
    /// Validate all bounds fail-closed (`CS-37`).
    pub fn validate(&self) -> Result<(), WorkerHostError> {
        if self.max_payload_bytes == 0 || self.max_payload_bytes > HARD_MAX_WORKER_PAYLOAD_BYTES {
            return Err(WorkerHostError::InvalidConfig(format!(
                "max_payload_bytes ({}) must be in 1..={HARD_MAX_WORKER_PAYLOAD_BYTES}",
                self.max_payload_bytes
            )));
        }
        if self.max_concurrent_requests == 0
            || self.max_concurrent_requests > HARD_MAX_CONCURRENT_WORKER_REQUESTS
        {
            return Err(WorkerHostError::InvalidConfig(format!(
                "max_concurrent_requests ({}) must be in 1..={HARD_MAX_CONCURRENT_WORKER_REQUESTS}",
                self.max_concurrent_requests
            )));
        }
        if self.request_timeout.is_zero() {
            return Err(WorkerHostError::InvalidConfig(
                "request_timeout must be non-zero".to_owned(),
            ));
        }
        if self.shutdown_drain_timeout.is_zero() {
            return Err(WorkerHostError::InvalidConfig(
                "shutdown_drain_timeout must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Pluggable in-daemon worker module hosted by [`WorkerDispatchRouter`].
#[async_trait]
pub trait DaemonWorkerModule: Send + Sync {
    /// Stable lowercase identifier of this worker (e.g. `"lsp"`, `"blob"`, `"transcripts"`).
    fn name(&self) -> &str;

    /// Non-empty set of operation names accepted by this worker.
    fn supported_ops(&self) -> &[&str];

    /// Handle one validated, bounded request targeting one of [`Self::supported_ops`].
    async fn handle_request(&self, req: WorkerRequest) -> Result<WorkerResponse, WorkerHostError>;

    /// Report current worker health without mutating state.
    async fn health(&self) -> WorkerHealth;

    /// Gracefully stop background work and release resources during daemon shutdown.
    async fn shutdown(&self) -> Result<(), WorkerHostError>;
}

struct RegisteredWorker {
    module: Arc<dyn DaemonWorkerModule>,
    ops: BTreeSet<String>,
}

/// Bounded, fail-closed dispatcher for pluggable [`DaemonWorkerModule`] instances.
pub struct WorkerDispatchRouter {
    config: WorkerRouterConfig,
    workers: RwLock<BTreeMap<String, RegisteredWorker>>,
    concurrency: Arc<Semaphore>,
    in_flight: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
    shutting_down: AtomicBool,
    next_request_id: AtomicU64,
}

impl Default for WorkerDispatchRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerDispatchRouter {
    /// Create a new [`WorkerDispatchRouter`] with default safety bounds.
    pub fn new() -> Self {
        let config = WorkerRouterConfig::default();
        Self {
            concurrency: Arc::new(Semaphore::new(config.max_concurrent_requests)),
            config,
            workers: RwLock::new(BTreeMap::new()),
            in_flight: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
            shutting_down: AtomicBool::new(false),
            next_request_id: AtomicU64::new(1),
        }
    }

    /// Create a [`WorkerDispatchRouter`] with explicit validated bounds (`CS-37`).
    pub fn with_config(config: WorkerRouterConfig) -> Result<Self, WorkerHostError> {
        config.validate()?;
        Ok(Self {
            concurrency: Arc::new(Semaphore::new(config.max_concurrent_requests)),
            config,
            workers: RwLock::new(BTreeMap::new()),
            in_flight: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
            shutting_down: AtomicBool::new(false),
            next_request_id: AtomicU64::new(1),
        })
    }

    /// Active safety configuration of this router.
    pub const fn config(&self) -> WorkerRouterConfig {
        self.config
    }

    /// Number of worker requests currently executing.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Returns `true` once [`Self::shutdown`] has started.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Register a [`DaemonWorkerModule`], enforcing strict name/op validation and deduplication.
    pub fn register(
        &self,
        module: Arc<dyn DaemonWorkerModule>,
    ) -> Result<WorkerDescriptor, WorkerHostError> {
        if self.is_shutting_down() {
            return Err(WorkerHostError::ShuttingDown);
        }
        let name = module.name();
        validate_worker_name(name)?;

        let raw_ops = module.supported_ops();
        if raw_ops.is_empty() {
            return Err(WorkerHostError::EmptySupportedOps {
                worker: name.to_owned(),
            });
        }
        if raw_ops.len() > MAX_OPS_PER_WORKER {
            return Err(WorkerHostError::OpLimitExceeded {
                worker: name.to_owned(),
                limit: MAX_OPS_PER_WORKER,
            });
        }

        let mut ops = BTreeSet::new();
        for &raw_op in raw_ops {
            validate_op_name(name, raw_op)?;
            if !ops.insert(raw_op.to_owned()) {
                return Err(WorkerHostError::DuplicateOp {
                    worker: name.to_owned(),
                    op: raw_op.to_owned(),
                });
            }
        }

        let mut guard = self.write_workers();
        if guard.contains_key(name) {
            return Err(WorkerHostError::DuplicateWorker {
                name: name.to_owned(),
            });
        }
        if guard.len() >= MAX_WORKER_MODULES {
            return Err(WorkerHostError::WorkerLimitExceeded {
                limit: MAX_WORKER_MODULES,
            });
        }

        let descriptor = WorkerDescriptor {
            name: name.to_owned(),
            supported_ops: ops.iter().cloned().collect(),
        };
        guard.insert(name.to_owned(), RegisteredWorker { module, ops });
        Ok(descriptor)
    }

    /// List all registered workers and their supported operations in deterministic sorted order.
    pub fn list_workers(&self) -> Vec<WorkerDescriptor> {
        let guard = self.read_workers();
        guard
            .iter()
            .map(|(name, registered)| WorkerDescriptor {
                name: name.clone(),
                supported_ops: registered.ops.iter().cloned().collect(),
            })
            .collect()
    }

    /// Dispatch a request to `worker` / `op` enforcing payload bounds, concurrency permits, and
    /// the router's configured per-request timeout deadline.
    pub async fn dispatch(
        &self,
        worker: &str,
        op: &str,
        payload: Value,
    ) -> Result<WorkerResponse, WorkerHostError> {
        self.dispatch_with_timeout(worker, op, payload, None).await
    }

    /// Dispatch a request with an optional per-call timeout override (strictly capped at
    /// `self.config.request_timeout` so callers can tighten, never widen, the deadline).
    pub async fn dispatch_with_timeout(
        &self,
        worker: &str,
        op: &str,
        payload: Value,
        timeout_override: Option<Duration>,
    ) -> Result<WorkerResponse, WorkerHostError> {
        if self.is_shutting_down() {
            return Err(WorkerHostError::ShuttingDown);
        }

        let effective_timeout = match timeout_override {
            Some(duration) if duration.is_zero() => {
                return Err(WorkerHostError::InvalidConfig(
                    "per-request timeout override must be non-zero".to_owned(),
                ));
            }
            Some(duration) => duration.min(self.config.request_timeout),
            None => self.config.request_timeout,
        };
        let timeout_ms = u64::try_from(effective_timeout.as_millis()).unwrap_or(u64::MAX);

        let payload_bytes = measure_json_bytes(&payload, self.config.max_payload_bytes, false)?;
        if payload_bytes > self.config.max_payload_bytes {
            return Err(WorkerHostError::PayloadTooLarge {
                bytes: payload_bytes,
                max_bytes: self.config.max_payload_bytes,
            });
        }

        let module = self.lookup_module_for_op(worker, op)?;
        let deadline = Instant::now()
            .checked_add(effective_timeout)
            .unwrap_or_else(Instant::now);

        let _permit = if self.config.fail_fast_when_overloaded {
            self.concurrency.clone().try_acquire_owned().map_err(|_| {
                WorkerHostError::Overloaded {
                    max_concurrent: self.config.max_concurrent_requests,
                }
            })?
        } else {
            match timeout_at(deadline, self.concurrency.clone().acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_closed)) => return Err(WorkerHostError::ShuttingDown),
                Err(_elapsed) => {
                    return Err(WorkerHostError::Overloaded {
                        max_concurrent: self.config.max_concurrent_requests,
                    });
                }
            }
        };

        // Re-check shutdown after acquiring permit so no request slips in past `shutdown()`'s
        // drain barrier (TOCTOU-free).
        if self.is_shutting_down() {
            return Err(WorkerHostError::ShuttingDown);
        }

        let _in_flight_guard =
            InFlightGuard::enter(Arc::clone(&self.in_flight), Arc::clone(&self.drain_notify));
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let request = WorkerRequest {
            request_id,
            worker: worker.to_owned(),
            op: op.to_owned(),
            payload,
        };

        let response = match timeout_at(deadline, module.handle_request(request)).await {
            Ok(result) => result?,
            Err(_elapsed) => {
                return Err(WorkerHostError::RequestTimedOut {
                    worker: worker.to_owned(),
                    op: op.to_owned(),
                    timeout_ms,
                });
            }
        };

        let response_bytes =
            measure_json_bytes(&response.payload, self.config.max_payload_bytes, true)?;
        if response_bytes > self.config.max_payload_bytes {
            return Err(WorkerHostError::ResponseTooLarge {
                bytes: response_bytes,
                max_bytes: self.config.max_payload_bytes,
            });
        }

        Ok(response)
    }

    /// Query health of a single registered worker, bounded by `self.config.request_timeout`.
    pub async fn health(&self, worker: &str) -> Result<WorkerHealth, WorkerHostError> {
        let (module, supported_ops) = {
            let guard = self.read_workers();
            let registered = guard
                .get(worker)
                .ok_or_else(|| WorkerHostError::UnknownWorker {
                    worker: worker.to_owned(),
                })?;
            (
                Arc::clone(&registered.module),
                registered.ops.iter().cloned().collect::<Vec<_>>(),
            )
        };
        match timeout(self.config.request_timeout, module.health()).await {
            Ok(health) => Ok(health),
            Err(_elapsed) => Ok(WorkerHealth {
                worker: worker.to_owned(),
                status: WorkerHealthStatus::Unhealthy,
                message: Some("worker health check timed out".to_owned()),
                supported_ops,
            }),
        }
    }

    /// Query health snapshots for all registered workers in deterministic sorted order.
    pub async fn health_all(&self) -> Vec<WorkerHealth> {
        let names: Vec<String> = {
            let guard = self.read_workers();
            guard.keys().cloned().collect()
        };
        let mut results = Vec::with_capacity(names.len());
        for name in names {
            if let Ok(snapshot) = self.health(&name).await {
                results.push(snapshot);
            }
        }
        results
    }

    /// Initiate clean shutdown:
    /// 1. Immediately reject all new dispatches with [`WorkerHostError::ShuttingDown`].
    /// 2. Close the semaphore to wake and reject queued waiters.
    /// 3. Drain all currently executing in-flight requests up to `shutdown_drain_timeout`.
    /// 4. Invoke [`DaemonWorkerModule::shutdown`] on every registered worker (always attempting
    ///    all workers and returning the first error encountered, if any).
    pub async fn shutdown(&self) -> Result<(), WorkerHostError> {
        self.shutting_down.store(true, Ordering::Release);
        self.concurrency.close();

        let drain_deadline = Instant::now()
            .checked_add(self.config.shutdown_drain_timeout)
            .unwrap_or_else(Instant::now);

        let mut first_error: Option<WorkerHostError> = None;
        while self.in_flight.load(Ordering::Acquire) > 0 {
            let notified = self.drain_notify.notified();
            if self.in_flight.load(Ordering::Acquire) == 0 {
                break;
            }
            if timeout_at(drain_deadline, notified).await.is_err() {
                first_error = Some(WorkerHostError::ShutdownFailure {
                    worker: "*".to_owned(),
                    message: format!(
                        "timed out draining {} in-flight worker request(s)",
                        self.in_flight.load(Ordering::Acquire)
                    ),
                });
                break;
            }
        }

        let modules: Vec<(String, Arc<dyn DaemonWorkerModule>)> = {
            let guard = self.read_workers();
            guard
                .iter()
                .map(|(name, reg)| (name.clone(), Arc::clone(&reg.module)))
                .collect()
        };

        for (name, module) in modules {
            let outcome = match timeout(self.config.shutdown_drain_timeout, module.shutdown()).await
            {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(error),
                Err(_elapsed) => Err(WorkerHostError::ShutdownFailure {
                    worker: name,
                    message: "worker shutdown timed out".to_owned(),
                }),
            };
            if let Err(error) = outcome {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn lookup_module_for_op(
        &self,
        worker: &str,
        op: &str,
    ) -> Result<Arc<dyn DaemonWorkerModule>, WorkerHostError> {
        let guard = self.read_workers();
        let registered = guard
            .get(worker)
            .ok_or_else(|| WorkerHostError::UnknownWorker {
                worker: worker.to_owned(),
            })?;
        if !registered.ops.contains(op) {
            return Err(WorkerHostError::UnknownOp {
                worker: worker.to_owned(),
                op: op.to_owned(),
            });
        }
        Ok(Arc::clone(&registered.module))
    }

    fn read_workers(&self) -> RwLockReadGuard<'_, BTreeMap<String, RegisteredWorker>> {
        self.workers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_workers(&self) -> RwLockWriteGuard<'_, BTreeMap<String, RegisteredWorker>> {
        self.workers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct InFlightGuard {
    in_flight: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
}

impl InFlightGuard {
    fn enter(in_flight: Arc<AtomicUsize>, drain_notify: Arc<Notify>) -> Self {
        in_flight.fetch_add(1, Ordering::AcqRel);
        Self {
            in_flight,
            drain_notify,
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let previous = self.in_flight.fetch_sub(1, Ordering::AcqRel);
        if previous == 1 {
            self.drain_notify.notify_waiters();
        }
    }
}

fn validate_worker_name(name: &str) -> Result<(), WorkerHostError> {
    if name.is_empty() {
        return Err(WorkerHostError::InvalidWorkerName {
            name: name.to_owned(),
            reason: "name must not be empty",
        });
    }
    if name.len() > MAX_WORKER_NAME_BYTES {
        return Err(WorkerHostError::InvalidWorkerName {
            name: name.to_owned(),
            reason: "name exceeds maximum byte length",
        });
    }
    if name.contains("..") {
        return Err(WorkerHostError::InvalidWorkerName {
            name: name.to_owned(),
            reason: "name must not contain traversal sequence `..`",
        });
    }
    let valid_start = name
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    let valid_chars = name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
    });
    if !valid_start || !valid_chars {
        return Err(WorkerHostError::InvalidWorkerName {
            name: name.to_owned(),
            reason: "name must start with [a-z0-9] and contain only [a-z0-9._-]",
        });
    }
    Ok(())
}

fn validate_op_name(worker: &str, op: &str) -> Result<(), WorkerHostError> {
    if op.is_empty() {
        return Err(WorkerHostError::InvalidOpName {
            worker: worker.to_owned(),
            op: op.to_owned(),
            reason: "operation name must not be empty",
        });
    }
    if op.len() > MAX_WORKER_OP_BYTES {
        return Err(WorkerHostError::InvalidOpName {
            worker: worker.to_owned(),
            op: op.to_owned(),
            reason: "operation name exceeds maximum byte length",
        });
    }
    if op.contains("..") {
        return Err(WorkerHostError::InvalidOpName {
            worker: worker.to_owned(),
            op: op.to_owned(),
            reason: "operation name must not contain traversal sequence `..`",
        });
    }
    let valid_start = op
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    let valid_chars = op.bytes().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'-' | b'_' | b'.' | b':')
    });
    if !valid_start || !valid_chars {
        return Err(WorkerHostError::InvalidOpName {
            worker: worker.to_owned(),
            op: op.to_owned(),
            reason: "operation name must start with [a-z0-9] and contain only [a-z0-9._:-]",
        });
    }
    Ok(())
}

fn measure_json_bytes(
    value: &Value,
    max_bytes: usize,
    is_response: bool,
) -> Result<usize, WorkerHostError> {
    let serialized = serde_json::to_vec(value).map_err(|error| {
        WorkerHostError::InvalidConfig(format!("failed to serialize worker JSON payload: {error}"))
    })?;
    let bytes = serialized.len();
    if bytes > max_bytes {
        return Err(if is_response {
            WorkerHostError::ResponseTooLarge { bytes, max_bytes }
        } else {
            WorkerHostError::PayloadTooLarge { bytes, max_bytes }
        });
    }
    Ok(bytes)
}
