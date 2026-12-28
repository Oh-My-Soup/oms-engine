#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]
//! OMS v2 Per-User Coordination Daemon (`oms-daemon`, RFC-0001 Phase 2, §3.2, R1, R14).
//!
//! Runs over a per-user Unix socket (`0o600`) or Windows named pipe, speaking length-prefixed JSON
//! IPC frames (`uint32_be` checked against [`MAX_IPC_FRAME`] = 1 MiB prior to allocation), and
//! hosts three coordination services:
//! - [`leases::SessionLeaseService`]: Machine-wide exclusive `session:<id>` leases with
//!   strictly monotonic [`oms_contracts::LeaseEpoch`], TTL heartbeats, explicit takeovers,
//!   and 2PC `MoveState::{Active, Frozen}` gating mutations & daemon self-upgrade.
//! - [`slots::ProviderSlotBroker`]: Cross-process concurrency lanes keyed by
//!   `shared:<provider>:<cred_sha256>` with FIFO fairness, higher-limit waiter pass-through,
//!   and automatic release on disconnect.
//! - [`auth_broker::AuthBrokerService`]: Centralized ETag-versioned credential store with
//!   strict [`auth_broker::redact_for_wire`] scrubbing of `refresh_token`, `client_secret`,
//!   and `dpop_private_key`, plus account cooldown blocks and server-side refresh.

pub mod auth_broker;
pub mod client;
pub mod coordination;
pub mod error;
pub mod leases;
pub mod lifecycle;
pub mod proc_supervisor;
pub mod protocol;
pub mod server;
pub mod slots;
pub mod state_store;
pub mod worker_host;

pub use auth_broker::{
    AuthBrokerService, AuthSnapshotResponse, CredentialRefresher, DEFAULT_REFRESH_TIMEOUT,
    DefaultInProcessRefresher, MAX_COOLDOWN_MS, MAX_STORED_CREDENTIALS, ProviderRefresherRouter,
    RedactedAuthSnapshot, RedactedCredentialEntry, RefreshOutcome, RefreshRequest,
    RefreshedTokenResult, StoredCredential, StoredCredentialInput, UnavailableRefresher,
    redact_for_wire,
};
pub use client::DaemonClient;
pub use coordination::{
    MAX_ACTIVE_MUTEXES, MAX_MUTEX_NAME_LEN, MAX_TRANSCRIPT_ENTRIES, MAX_TRANSCRIPT_LIST_LIMIT,
    MAX_TRANSCRIPT_TITLE_BYTES, MAX_TRANSCRIPT_WORKSPACE_ROOT_BYTES, MutexLeaseRecord,
    MutexRegistry, TranscriptBroker, TranscriptIndexEntry,
};
pub use error::{DaemonError, DaemonErrorCode};
pub use leases::{
    LeaseHolder, MAX_LEASE_DATA_DIR_BYTES, MoveState, SessionLeaseKey, SessionLeaseProbeReport,
    SessionLeaseRecord, SessionLeaseService, normalize_lease_data_dir,
};
pub use lifecycle::{
    DAEMON_DIR_ENV, DEFAULT_AUTO_SPAWN_TIMEOUT, DaemonAutoSpawnBuilder, DaemonAutoSpawnConfig,
    DaemonLockFile, DaemonLockInfo, IdleExitController, daemon_socket_path_in, default_daemon_dir,
    default_daemon_lock_path, default_daemon_socket_path, default_daemon_state_db_path,
    resolve_daemon_dir,
};
pub use proc_supervisor::{
    MAX_IN_MEMORY_LOG_BYTES, MAX_IN_MEMORY_LOG_LINES, MAX_LOG_QUERY_LINES, MAX_RESTART_BACKOFF_MS,
    MAX_SINGLE_LOG_LINE_BYTES, MAX_SUPERVISED_UNITS, MAX_UNIT_ID_LEN, MAX_UNIT_LOG_BYTES,
    ProcUnitSnapshot, ProcUnitSpec, ProcUnitStatus, ProcUnitSupervisor, ReadinessProbe,
    RotatingLogBuffer, UnitRestartPolicy,
};
pub use protocol::{DaemonRequest, DaemonResponse, MAX_IPC_FRAME, read_ipc_frame, write_ipc_frame};
pub use server::{DaemonServer, DaemonServerHandle, DaemonServices};
pub use slots::{ProviderSlotBroker, SlotGrant, SlotLaneSnapshot, format_lane_key};
pub use state_store::DaemonStateStore;
pub use worker_host::{
    DEFAULT_MAX_CONCURRENT_WORKER_REQUESTS, DEFAULT_MAX_WORKER_PAYLOAD_BYTES,
    DEFAULT_WORKER_REQUEST_TIMEOUT, DEFAULT_WORKER_SHUTDOWN_DRAIN_TIMEOUT, DaemonWorkerModule,
    HARD_MAX_CONCURRENT_WORKER_REQUESTS, HARD_MAX_WORKER_PAYLOAD_BYTES, MAX_OPS_PER_WORKER,
    MAX_WORKER_MODULES, MAX_WORKER_NAME_BYTES, MAX_WORKER_OP_BYTES, WorkerDescriptor,
    WorkerDispatchRouter, WorkerHealth, WorkerHealthStatus, WorkerHostError, WorkerRequest,
    WorkerResponse, WorkerRouterConfig,
};
