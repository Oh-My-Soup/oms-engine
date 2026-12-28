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
    io,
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
    task::JoinSet,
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
    /// Maximum time to wait for in-flight requests to drain, and the separate bounded phase
    /// deadline allocated to concurrent worker module shutdown.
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
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Returns `true` once [`Self::shutdown`] has started.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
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
        if self.is_shutting_down() {
            return Err(WorkerHostError::ShuttingDown);
        }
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

        let _payload_bytes = measure_json_bytes(&payload, self.config.max_payload_bytes, false)?;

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

        // Enter the in-flight guard BEFORE checking `shutting_down` under `SeqCst` so this check
        // and `shutdown()` share a strict total order: either we observe `shutting_down == true`
        // and return immediately without invoking `handle_request`, OR `shutdown()` observes
        // `in_flight >= 1` and waits until `_in_flight_guard` drops.
        let _in_flight_guard =
            InFlightGuard::enter(Arc::clone(&self.in_flight), Arc::clone(&self.drain_notify));
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err(WorkerHostError::ShuttingDown);
        }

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

        if response.worker != worker || response.op != op {
            return Err(WorkerHostError::WorkerFailure {
                worker: worker.to_owned(),
                op: op.to_owned(),
                message: "worker response metadata mismatch (worker or op did not match request)"
                    .to_owned(),
            });
        }

        let _response_bytes =
            measure_json_bytes(&response.payload, self.config.max_payload_bytes, true)?;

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

    /// Initiate clean shutdown in two separate bounded phases:
    /// 1. Immediately reject all new dispatches with [`WorkerHostError::ShuttingDown`].
    /// 2. Close the semaphore to wake and reject queued waiters.
    /// 3. Phase 1 (drain): wait for currently executing in-flight requests to drain up to
    ///    `shutdown_drain_timeout`.
    /// 4. Phase 2 (module cleanup): launch [`DaemonWorkerModule::shutdown`] concurrently across
    ///    every registered worker under its own fresh `shutdown_drain_timeout` phase deadline so
    ///    an exhausted drain deadline (or a slow worker) never starves module cleanup, preserving
    ///    the first error encountered.
    pub async fn shutdown(&self) -> Result<(), WorkerHostError> {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.concurrency.close();

        let drain_deadline = Instant::now()
            .checked_add(self.config.shutdown_drain_timeout)
            .unwrap_or_else(Instant::now);

        let mut first_error: Option<WorkerHostError> = None;
        loop {
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            // Register the waiter BEFORE checking `in_flight == 0` so a concurrent final
            // `InFlightGuard::drop` can never lose its wakeup notification.
            notified.as_mut().enable();
            if self.in_flight.load(Ordering::SeqCst) == 0 {
                break;
            }
            if timeout_at(drain_deadline, notified).await.is_err() {
                first_error = Some(WorkerHostError::ShutdownFailure {
                    worker: "*".to_owned(),
                    message: format!(
                        "timed out draining {} in-flight worker request(s)",
                        self.in_flight.load(Ordering::SeqCst)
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

        if !modules.is_empty() {
            // Give module shutdown its own bounded phase deadline decoupled from `drain_deadline`
            // and launch all shutdown futures concurrently so neither an exhausted drain deadline
            // nor a hung sibling worker can starve module cleanup.
            let module_shutdown_deadline = Instant::now()
                .checked_add(self.config.shutdown_drain_timeout)
                .unwrap_or_else(Instant::now);
            let mut shutdown_tasks = JoinSet::new();
            for (index, (name, module)) in modules.into_iter().enumerate() {
                shutdown_tasks.spawn(async move {
                    let outcome =
                        match timeout_at(module_shutdown_deadline, module.shutdown()).await {
                            Ok(Ok(())) => Ok(()),
                            Ok(Err(error)) => Err(error),
                            Err(_elapsed) => Err(WorkerHostError::ShutdownFailure {
                                worker: name,
                                message: "worker shutdown timed out".to_owned(),
                            }),
                        };
                    (index, outcome)
                });
            }

            let mut module_errors = BTreeMap::new();
            let mut join_error: Option<WorkerHostError> = None;
            while let Some(joined) = shutdown_tasks.join_next().await {
                match joined {
                    Ok((index, Err(error))) => {
                        module_errors.insert(index, error);
                    }
                    Ok((_index, Ok(()))) => {}
                    Err(error) => {
                        if join_error.is_none() {
                            join_error = Some(WorkerHostError::ShutdownFailure {
                                worker: "*".to_owned(),
                                message: format!("worker shutdown task failed: {error}"),
                            });
                        }
                    }
                }
            }

            if first_error.is_none() {
                first_error = module_errors.into_values().next().or(join_error);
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
        in_flight.fetch_add(1, Ordering::SeqCst);
        Self {
            in_flight,
            drain_notify,
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let previous = self.in_flight.fetch_sub(1, Ordering::SeqCst);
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

struct BoundedJsonByteCounter {
    bytes: usize,
    max_bytes: usize,
    exceeded: bool,
}

impl BoundedJsonByteCounter {
    const fn new(max_bytes: usize) -> Self {
        Self {
            bytes: 0,
            max_bytes,
            exceeded: false,
        }
    }
}

impl io::Write for BoundedJsonByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.bytes.saturating_add(buf.len());
        if next > self.max_bytes {
            self.bytes = next;
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "worker JSON payload exceeded byte limit",
            ));
        }
        self.bytes = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn measure_json_bytes(
    value: &Value,
    max_bytes: usize,
    is_response: bool,
) -> Result<usize, WorkerHostError> {
    let mut counter = BoundedJsonByteCounter::new(max_bytes);
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => Ok(counter.bytes),
        Err(_) if counter.exceeded => Err(if is_response {
            WorkerHostError::ResponseTooLarge {
                bytes: counter.bytes,
                max_bytes,
            }
        } else {
            WorkerHostError::PayloadTooLarge {
                bytes: counter.bytes,
                max_bytes,
            }
        }),
        Err(error) => Err(WorkerHostError::InvalidConfig(format!(
            "failed to serialize worker JSON payload: {error}"
        ))),
    }
}
