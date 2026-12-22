#![forbid(unsafe_code)]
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
pub mod error;
pub mod leases;
pub mod protocol;
pub mod server;
pub mod slots;

pub use auth_broker::{
    AuthBrokerService, AuthSnapshotResponse, CredentialRefresher, DefaultInProcessRefresher,
    RedactedAuthSnapshot, RedactedCredentialEntry, RefreshedTokenResult, StoredCredential,
    StoredCredentialInput, redact_for_wire,
};
pub use client::DaemonClient;
pub use error::{DaemonError, DaemonErrorCode};
pub use leases::{LeaseHolder, MoveState, SessionLeaseRecord, SessionLeaseService};
pub use protocol::{
    DaemonRequest, DaemonResponse, MAX_IPC_FRAME, decode_json_frame, encode_json_frame,
    read_ipc_frame, write_ipc_frame,
};
pub use server::{DaemonServer, DaemonServerHandle, DaemonServices};
pub use slots::{
    ProviderSlotBroker, SlotGrant, SlotLaneSnapshot, format_lane_key, validate_lane_key,
};
