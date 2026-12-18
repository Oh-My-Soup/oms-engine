//! Per-user Unix Domain Socket (`0o600`) IPC server (`DaemonServer`, RFC-0001 Phase 2).

use crate::auth_broker::AuthBrokerService;
use crate::error::DaemonError;
use crate::leases::SessionLeaseService;
use crate::protocol::{
    decode_json_frame, encode_json_frame, read_ipc_frame, write_ipc_frame, DaemonRequest,
    DaemonResponse,
};
use crate::slots::ProviderSlotBroker;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Shared bundle of all three coordination services hosted by [`DaemonServer`].
#[derive(Clone)]
pub struct DaemonServices {
    pub leases: Arc<SessionLeaseService>,
    pub slots: Arc<ProviderSlotBroker>,
    pub auth_broker: Arc<AuthBrokerService>,
}

impl Default for DaemonServices {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonServices {
    pub fn new() -> Self {
        Self {
            leases: Arc::new(SessionLeaseService::new()),
            slots: Arc::new(ProviderSlotBroker::new()),
            auth_broker: Arc::new(AuthBrokerService::default()),
        }
    }
}

/// Handle to a running background [`DaemonServer`] over a Unix domain socket.
pub struct DaemonServerHandle {
    socket_path: PathBuf,
    services: DaemonServices,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl DaemonServerHandle {
    /// Path to the bound Unix domain socket (`0o600`).
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Borrow the underlying coordination services (useful for inspection or local wiring).
    pub fn services(&self) -> &DaemonServices {
        &self.services
    }

    /// Gracefully stop the server and clean up the socket file.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.accept_task.await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Per-user Unix Domain Socket IPC daemon server enforcing `0o600` socket permissions
/// and `MAX_IPC_FRAME` bounds.
pub struct DaemonServer {
    socket_path: PathBuf,
    listener: UnixListener,
    services: DaemonServices,
}

impl DaemonServer {
    /// Bind a Unix domain socket at `socket_path` and strictly enforce `0o600` permissions.
    pub fn bind(
        socket_path: impl AsRef<Path>,
        services: DaemonServices,
    ) -> Result<Self, DaemonError> {
        let path = socket_path.as_ref().to_path_buf();
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| {
                DaemonError::Io(format!(
                    "failed to remove stale socket `{}`: {e}",
                    path.display()
                ))
            })?;
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    DaemonError::Io(format!(
                        "failed to create socket parent dir `{}`: {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        let listener = UnixListener::bind(&path).map_err(|e| {
            DaemonError::Io(format!(
                "failed to bind UnixListener at `{}`: {e}",
                path.display()
            ))
        })?;

        // Restrict socket file strictly to the owning user (`0o600`).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            let _ = std::fs::remove_file(&path);
            DaemonError::Io(format!(
                "failed to chmod 0o600 on socket `{}`: {e}",
                path.display()
            ))
        })?;

        Ok(Self {
            socket_path: path,
            listener,
            services,
        })
    }

    /// Spawn the accept loop onto the current Tokio runtime and return a [`DaemonServerHandle`].
    pub fn spawn(self) -> DaemonServerHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let socket_path = self.socket_path.clone();
        let services = self.services.clone();
        let next_conn_id = Arc::new(AtomicU64::new(1));

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = self.listener.accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                                let svc = self.services.clone();
                                let conn_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    handle_connection(stream, conn_id, svc, conn_shutdown).await;
                                });
                            }
                            Err(_) => {
                                break;
                            }
                        }
                    }
                }
            }
        });

        DaemonServerHandle {
            socket_path,
            services,
            shutdown_tx,
            accept_task,
        }
    }
}

/// RAII cleanup guard ensuring any connection drop releases all active/queued provider slots.
struct ConnectionSlotGuard {
    conn_id: u64,
    slots: Arc<ProviderSlotBroker>,
}

impl Drop for ConnectionSlotGuard {
    fn drop(&mut self) {
        self.slots.release_connection(self.conn_id);
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    conn_id: u64,
    services: DaemonServices,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _slot_guard = ConnectionSlotGuard {
        conn_id,
        slots: Arc::clone(&services.slots),
    };

    loop {
        let frame_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = read_ipc_frame(&mut stream) => res,
        };

        let raw_payload = match frame_res {
            Ok(Some(bytes)) => bytes,
            Ok(None) => break, // Clean client disconnect -> ConnectionSlotGuard frees all slots!
            Err(err) => {
                let resp = DaemonResponse::Error {
                    code: err.code(),
                    message: err.to_string(),
                };
                if let Ok(encoded) = encode_json_frame(&resp) {
                    let _ = write_ipc_frame(&mut stream, &encoded).await;
                }
                break;
            }
        };

        let req: DaemonRequest = match decode_json_frame(&raw_payload) {
            Ok(r) => r,
            Err(err) => {
                let resp = DaemonResponse::Error {
                    code: err.code(),
                    message: err.to_string(),
                };
                if let Ok(encoded) = encode_json_frame(&resp) {
                    let _ = write_ipc_frame(&mut stream, &encoded).await;
                }
                continue;
            }
        };

        let response = dispatch_request(req, conn_id, &services, &mut shutdown_rx).await;
        let encoded = match encode_json_frame(&response) {
            Ok(b) => b,
            Err(err) => {
                let fallback = DaemonResponse::Error {
                    code: err.code(),
                    message: err.to_string(),
                };
                encode_json_frame(&fallback).expect("small error frame always encodes")
            }
        };

        if write_ipc_frame(&mut stream, &encoded).await.is_err() {
            // Peer disconnected before receiving response -> guard releases any granted slot!
            break;
        }
    }
}

async fn dispatch_request(
    req: DaemonRequest,
    conn_id: u64,
    services: &DaemonServices,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> DaemonResponse {
    let now = now_unix_ms();
    let res: Result<DaemonResponse, DaemonError> = match req {
        DaemonRequest::Ping => Ok(DaemonResponse::Pong {
            daemon_pid: std::process::id(),
        }),
        DaemonRequest::LeaseClaim {
            session_id,
            holder,
            ttl_ms,
        } => services
            .leases
            .claim(session_id, holder, ttl_ms, now)
            .map(DaemonResponse::LeaseGranted),
        DaemonRequest::LeaseHeartbeat {
            session_id,
            engine_id,
            lease_epoch,
            ttl_ms,
        } => services
            .leases
            .heartbeat(session_id, engine_id, lease_epoch, ttl_ms, now)
            .map(DaemonResponse::LeaseGranted),
        DaemonRequest::LeaseRelease {
            session_id,
            engine_id,
            lease_epoch,
        } => services
            .leases
            .release(session_id, engine_id, lease_epoch, now)
            .map(|()| DaemonResponse::LeaseReleased { session_id }),
        DaemonRequest::LeaseTakeover {
            session_id,
            new_holder,
            ttl_ms,
            reason: _,
        } => services
            .leases
            .takeover(session_id, new_holder, ttl_ms, now)
            .map(DaemonResponse::LeaseGranted),
        DaemonRequest::LeaseFreeze { session_id, tx_id } => services
            .leases
            .freeze(session_id, tx_id)
            .map(|move_state| DaemonResponse::MoveStateUpdated {
                session_id,
                move_state,
            }),
        DaemonRequest::LeaseThaw { session_id, tx_id } => services
            .leases
            .thaw(session_id, &tx_id)
            .map(|move_state| DaemonResponse::MoveStateUpdated {
                session_id,
                move_state,
            }),
        DaemonRequest::LeaseInspect { session_id } => Ok(DaemonResponse::LeaseInspected {
            record: services.leases.inspect(session_id),
        }),
        DaemonRequest::LeaseValidateMutation {
            session_id,
            engine_id,
            lease_epoch,
        } => services
            .leases
            .validate_mutation(session_id, engine_id, lease_epoch, now)
            .map(|epoch| DaemonResponse::MutationAdmitted {
                session_id,
                lease_epoch: epoch,
            }),
        DaemonRequest::BeginSelfUpgrade => services
            .leases
            .check_self_upgrade_allowed()
            .map(|()| DaemonResponse::SelfUpgradeAllowed),
        DaemonRequest::SlotAcquire {
            lane_key,
            max_concurrency,
        } => match services.slots.enqueue_acquire(&lane_key, conn_id, max_concurrency) {
            Ok(rx) => {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        Err(DaemonError::Io("daemon shutting down".to_owned()))
                    }
                    grant = rx => {
                        match grant {
                            Ok(Ok(g)) => Ok(DaemonResponse::SlotGranted(g)),
                            Ok(Err(e)) => Err(e),
                            Err(_) => Err(DaemonError::Io("slot waiter dropped".to_owned())),
                        }
                    }
                }
            }
            Err(e) => Err(e),
        },
        DaemonRequest::SlotRelease { lease_id } => services
            .slots
            .release(lease_id, conn_id)
            .map(|()| DaemonResponse::SlotReleased { lease_id }),
        DaemonRequest::SlotStatus { lane_key } => services
            .slots
            .lane_status(&lane_key)
            .map(DaemonResponse::SlotLaneStatus),
        DaemonRequest::AuthUpsertCredential { record } => services
            .auth_broker
            .upsert_credential(record)
            .await
            .map(|etag| DaemonResponse::AuthUpdated { etag }),
        DaemonRequest::AuthSnapshot { if_none_match_etag } => {
            let snap = services.auth_broker.snapshot(if_none_match_etag, now).await;
            Ok(DaemonResponse::AuthSnapshot(snap))
        }
        DaemonRequest::AuthBlockAccount {
            credential_id,
            cooldown_ms,
            reason,
        } => services
            .auth_broker
            .block_account(&credential_id, cooldown_ms, reason, now)
            .await
            .map(|etag| DaemonResponse::AuthUpdated { etag }),
        DaemonRequest::AuthRequestRefresh { credential_id } => services
            .auth_broker
            .request_refresh(&credential_id, now)
            .await
            .map(DaemonResponse::AuthRefreshed),
    };

    match res {
        Ok(resp) => resp,
        Err(err) => DaemonResponse::Error {
            code: err.code(),
            message: err.to_string(),
        },
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
