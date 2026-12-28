//! Daemon session lease guard (`DaemonSessionLease`) claiming, heartbeating, and releasing
//! an exclusive `session:<id>` lease against a live `oms-daemon` socket (`R14`, `CS-34`).

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use oms_contracts::{EngineId, LeaseEpoch, SessionId};
use oms_daemon::{DaemonClient, DaemonError, LeaseHolder, SessionLeaseKey};
use tokio::task::JoinHandle;

use super::session::now_unix_ms;
use crate::error::RuntimeError;

/// Default lease TTL claimed against `oms-daemon` when opening or recovering a session (60s).
pub const DEFAULT_DAEMON_LEASE_TTL_MS: u64 = 60_000;

/// Minimum background renewal interval (ms) so tight test TTLs do not spin.
const MIN_RENEWAL_INTERVAL_MS: u64 = 50;

/// Active exclusive lease claimed against `oms-daemon`, kept alive by a background heartbeat task
/// that aborts cleanly on drop or explicit [`Self::release`].
pub(super) struct DaemonSessionLease {
    socket_path: PathBuf,
    lease_key: SessionLeaseKey,
    engine_id: EngineId,
    lease_epoch: LeaseEpoch,
    renewal_task: JoinHandle<()>,
}

impl std::fmt::Debug for DaemonSessionLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DaemonSessionLease")
            .field("socket_path", &self.socket_path)
            .field("lease_key", &self.lease_key)
            .field("engine_id", &self.engine_id)
            .field("lease_epoch", &self.lease_epoch)
            .finish_non_exhaustive()
    }
}

impl DaemonSessionLease {
    /// Validate lease parameters and confirm the daemon socket is reachable and responding
    /// before performing local store mutations such as auto-forking a stale-moved session.
    pub(super) async fn preflight(
        socket_path: &Path,
        data_dir: Option<&Path>,
        session_id: SessionId,
        ttl_ms: u64,
    ) -> Result<(), RuntimeError> {
        if ttl_ms == 0 {
            return Err(RuntimeError::InvalidArgument(
                "daemon lease ttl_ms must be > 0".to_owned(),
            ));
        }
        if let Some(dir) = data_dir {
            let _key = SessionLeaseKey::for_dir(dir, session_id).map_err(|error| {
                RuntimeError::InvalidArgument(format!("invalid daemon lease data_dir: {error}"))
            })?;
        }
        let mut client = DaemonClient::connect(socket_path).await.map_err(|error| {
            RuntimeError::Internal(format!(
                "failed to connect to oms-daemon at `{}` for session {session_id}: {error}",
                socket_path.display()
            ))
        })?;
        let _pid = client.ping().await.map_err(|error| {
            RuntimeError::Internal(format!(
                "oms-daemon ping failed at `{}` for session {session_id}: {error}",
                socket_path.display()
            ))
        })?;
        Ok(())
    }

    /// Claim (or take over when `take_over` is `true` and another holder holds the session) an
    /// exclusive lease for `(data_dir, session_id, engine_id)` on `socket_path` and spawn a
    /// background heartbeat renewal task.
    pub(super) async fn acquire(
        socket_path: &Path,
        data_dir: Option<&Path>,
        session_id: SessionId,
        engine_id: EngineId,
        ttl_ms: u64,
        take_over: bool,
    ) -> Result<Self, RuntimeError> {
        if ttl_ms == 0 {
            return Err(RuntimeError::InvalidArgument(
                "daemon lease ttl_ms must be > 0".to_owned(),
            ));
        }
        let lease_key = match data_dir {
            Some(dir) => SessionLeaseKey::for_dir(dir, session_id).map_err(|error| {
                RuntimeError::InvalidArgument(format!("invalid daemon lease data_dir: {error}"))
            })?,
            None => SessionLeaseKey::unscoped(session_id),
        };
        let mut client = DaemonClient::connect(socket_path).await.map_err(|error| {
            RuntimeError::Internal(format!(
                "failed to connect to oms-daemon at `{}` for session {session_id}: {error}",
                socket_path.display()
            ))
        })?;
        let holder = LeaseHolder {
            engine_id,
            pid: std::process::id(),
            started_at_unix_ms: now_unix_ms(),
        };
        let granted = match client
            .claim_lease_for_key(&lease_key, holder.clone(), ttl_ms)
            .await
        {
            Ok(record) => record,
            Err(DaemonError::LeaseConflict(_)) if take_over => client
                .takeover_lease_for_key(&lease_key, holder, ttl_ms, "session_recovery")
                .await
                .map_err(map_daemon_lease_err)?,
            Err(error) => return Err(map_daemon_lease_err(error)),
        };

        let lease_epoch = granted.lease_epoch;
        let renew_interval = Duration::from_millis((ttl_ms / 3).max(MIN_RENEWAL_INTERVAL_MS));
        let renew_socket = socket_path.to_path_buf();
        let renew_key = lease_key.clone();
        let renewal_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(renew_interval);
            ticker.tick().await;
            let mut active_client = Some(client);
            loop {
                ticker.tick().await;
                let connected = match active_client.take() {
                    Some(existing) => Ok(existing),
                    None => DaemonClient::connect(&renew_socket).await,
                };
                let Ok(mut conn) = connected else {
                    continue;
                };
                match conn
                    .heartbeat_lease_for_key(&renew_key, engine_id, lease_epoch, ttl_ms)
                    .await
                {
                    Ok(_) => {
                        active_client = Some(conn);
                    }
                    Err(
                        DaemonError::StaleLeaseEpoch(_)
                        | DaemonError::SessionFrozen(_)
                        | DaemonError::LeaseNotFound(_),
                    ) => {
                        break;
                    }
                    Err(_) => {
                        // Connection dropped or transient error; reconnect on next tick.
                    }
                }
            }
        });

        Ok(Self {
            socket_path: socket_path.to_path_buf(),
            lease_key,
            engine_id,
            lease_epoch,
            renewal_task,
        })
    }

    pub(super) const fn lease_epoch(&self) -> LeaseEpoch {
        self.lease_epoch
    }

    /// Stop background renewal and explicitly release the lease at `oms-daemon`.
    pub(super) async fn release(self) -> Result<(), RuntimeError> {
        self.renewal_task.abort();
        let mut client = DaemonClient::connect(&self.socket_path)
            .await
            .map_err(|error| {
                RuntimeError::Internal(format!(
                    "failed to connect to oms-daemon at `{}` to release lease for session {}: {error}",
                    self.socket_path.display(),
                    self.lease_key.session_id()
                ))
            })?;
        match client
            .release_lease_for_key(&self.lease_key, self.engine_id, self.lease_epoch)
            .await
        {
            Ok(()) | Err(DaemonError::LeaseNotFound(_) | DaemonError::StaleLeaseEpoch(_)) => Ok(()),
            Err(error) => Err(map_daemon_lease_err(error)),
        }
    }
}

impl Drop for DaemonSessionLease {
    fn drop(&mut self) {
        self.renewal_task.abort();
    }
}

fn map_daemon_lease_err(error: DaemonError) -> RuntimeError {
    match error {
        DaemonError::LeaseConflict(msg) | DaemonError::SessionFrozen(msg) => {
            RuntimeError::FenceConflict(msg)
        }
        DaemonError::StaleLeaseEpoch(msg) => RuntimeError::StaleEpoch(msg),
        other => RuntimeError::Internal(format!("oms-daemon lease error: {other}")),
    }
}
