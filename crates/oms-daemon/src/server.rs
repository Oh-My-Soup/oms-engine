//! Per-user Unix Domain Socket (`0o600`) IPC server (`DaemonServer`, RFC-0001 Phase 2).

use std::{
    io::Write,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    net::{UnixListener, UnixStream},
    sync::{mpsc, watch},
    task::JoinHandle,
};

use crate::{
    auth_broker::AuthBrokerService,
    error::DaemonError,
    leases::SessionLeaseService,
    protocol::{
        DaemonRequest, DaemonResponse, decode_json_frame, encode_json_frame, read_ipc_frame,
        write_ipc_frame,
    },
    slots::ProviderSlotBroker,
};

/// Wait after a failed accept. Without free file descriptors every attempt fails at once.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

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
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup: the accept loop may already have ended, and bind removes a leftover socket"
    )]
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.accept_task.await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Per-user Unix Domain Socket IPC daemon server enforcing `0o700` parent directory
/// permissions, `0o600` socket permissions, `SO_PEERCRED` same-UID client verification,
/// and `MAX_IPC_FRAME` bounds.
pub struct DaemonServer {
    socket_path: PathBuf,
    listener: UnixListener,
    services: DaemonServices,
    expected_uid: u32,
}

fn current_process_uid() -> Result<u32, DaemonError> {
    let meta = std::fs::metadata("/proc/self").map_err(|error| {
        DaemonError::Io(format!(
            "failed to read /proc/self metadata for UID: {error}"
        ))
    })?;
    Ok(meta.uid())
}

impl DaemonServer {
    /// Bind a Unix domain socket at `socket_path`, enforcing `0o700` on its non-symlink
    /// parent directory, rejecting non-socket/symlink paths before stale cleanup, and
    /// enforcing `0o600` socket permissions + `SO_PEERCRED` same-UID verification.
    pub fn bind(
        socket_path: impl AsRef<Path>,
        services: DaemonServices,
    ) -> Result<Self, DaemonError> {
        let path = socket_path.as_ref().to_path_buf();
        let expected_uid = current_process_uid()?;

        // 1. Validate & secure parent directory (`0o700`, rejecting symlinks).
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                match std::fs::symlink_metadata(parent) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(DaemonError::Io(format!(
                                "refusing symlinked socket parent directory `{}`",
                                parent.display()
                            )));
                        }
                        if !meta.is_dir() {
                            return Err(DaemonError::Io(format!(
                                "socket parent path `{}` is not a directory",
                                parent.display()
                            )));
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        std::fs::create_dir_all(parent).map_err(|err| {
                            DaemonError::Io(format!(
                                "failed to create socket parent dir `{}`: {err}",
                                parent.display()
                            ))
                        })?;
                    }
                    Err(error) => {
                        return Err(DaemonError::Io(format!(
                            "failed to stat socket parent dir `{}`: {error}",
                            parent.display()
                        )));
                    }
                }

                // Re-check symlink_metadata after creation and enforce strict 0o700 mode.
                let parent_meta = std::fs::symlink_metadata(parent).map_err(|error| {
                    DaemonError::Io(format!(
                        "failed to stat socket parent dir `{}`: {error}",
                        parent.display()
                    ))
                })?;
                if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
                    return Err(DaemonError::Io(format!(
                        "refusing unsafe socket parent directory `{}`",
                        parent.display()
                    )));
                }
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                    |error| {
                        DaemonError::Io(format!(
                            "failed to chmod 0o700 on socket parent dir `{}`: {error}",
                            parent.display()
                        ))
                    },
                )?;
            }
        }

        // 2. Inspect existing path via symlink_metadata; ONLY unlink a genuine stale Unix socket!
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(DaemonError::Io(format!(
                        "refusing to bind over symlink at socket path `{}`",
                        path.display()
                    )));
                }
                if !meta.file_type().is_socket() {
                    return Err(DaemonError::Io(format!(
                        "refusing to remove non-socket file at `{}`",
                        path.display()
                    )));
                }
                std::fs::remove_file(&path).map_err(|error| {
                    DaemonError::Io(format!(
                        "failed to remove stale socket `{}`: {error}",
                        path.display()
                    ))
                })?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(DaemonError::Io(format!(
                    "failed to stat socket path `{}`: {error}",
                    path.display()
                )));
            }
        }

        let listener = UnixListener::bind(&path).map_err(|error| {
            DaemonError::Io(format!(
                "failed to bind UnixListener at `{}`: {error}",
                path.display()
            ))
        })?;

        // Restrict socket file strictly to the owning user (`0o600`).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(
            |error| {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup: the chmod failure is the error to report"
                )]
                let _ = std::fs::remove_file(&path);
                DaemonError::Io(format!(
                    "failed to chmod 0o600 on socket `{}`: {error}",
                    path.display()
                ))
            },
        )?;

        Ok(Self {
            socket_path: path,
            listener,
            services,
            expected_uid,
        })
    }

    /// Spawn the accept loop onto the current Tokio runtime and return a [`DaemonServerHandle`].
    ///
    /// A failed accept is reported on stderr and retried, so the daemon accepts clients again
    /// once, for example, file descriptors are free.
    pub fn spawn(self) -> DaemonServerHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let socket_path = self.socket_path.clone();
        let services = self.services.clone();
        let expected_uid = self.expected_uid;
        let next_conn_id = Arc::new(AtomicU64::new(1));

        let accept_task = tokio::spawn(async move {
            let mut accept_failing = false;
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
                                accept_failing = false;
                                let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                                let svc = self.services.clone();
                                let conn_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    handle_connection(stream, conn_id, expected_uid, svc, conn_shutdown).await;
                                });
                            }
                            Err(error) => {
                                if !accept_failing {
                                    accept_failing = true;
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "a closed stderr must not stop the daemon"
                                    )]
                                    let _ = writeln!(
                                        std::io::stderr(),
                                        "warning: daemon cannot accept connections, retrying: {error}"
                                    );
                                }
                                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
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

/// RAII cleanup guard ensuring the per-connection background reader task is aborted
/// immediately when `handle_connection` exits.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Maximum number of unread pipelined IPC frames buffered per connection before closing
/// the connection so peer EOF detection can never be stalled by a flooding client.
const MAX_BUFFERED_CONNECTION_FRAMES: usize = 16;

enum DispatchOutcome {
    Reply(DaemonResponse),
    Disconnected,
}

async fn wait_for_watch_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    conn_id: u64,
    expected_uid: u32,
    services: DaemonServices,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Enforce kernel SO_PEERCRED same-UID authentication before reading a single byte.
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == expected_uid => {}
        _ => return,
    }

    let _slot_guard = ConnectionSlotGuard {
        conn_id,
        slots: Arc::clone(&services.slots),
    };

    // Split the Unix domain socket into independent read and write halves so a lightweight
    // reader task continuously detects peer EOF/disconnect even while the handler is blocked
    // awaiting a queued `SlotAcquire` grant!
    let (mut read_half, mut write_half) = stream.into_split();
    let (disconnect_tx, disconnect_rx) = watch::channel(false);
    let (frame_tx, mut frame_rx) =
        mpsc::channel::<Result<Vec<u8>, DaemonError>>(MAX_BUFFERED_CONNECTION_FRAMES);

    #[expect(
        clippy::let_underscore_must_use,
        reason = "a send fails only if the handler has ended or its queue is full, and the connection closes either way"
    )]
    let reader_task = tokio::spawn(async move {
        loop {
            match read_ipc_frame(&mut read_half).await {
                Ok(Some(bytes)) => match frame_tx.try_send(Ok(bytes)) {
                    Ok(()) => {}
                    Err(
                        mpsc::error::TrySendError::Full(_) | mpsc::error::TrySendError::Closed(_),
                    ) => {
                        let _ = disconnect_tx.send(true);
                        break;
                    }
                },
                Ok(None) => {
                    // Clean client EOF: immediately signal disconnect to cancel any blocked
                    // slot wait so `ConnectionSlotGuard` frees all held slots promptly!
                    let _ = disconnect_tx.send(true);
                    break;
                }
                Err(err) => {
                    if !matches!(err, DaemonError::Io(_)) {
                        let _ = frame_tx.try_send(Err(err));
                    }
                    let _ = disconnect_tx.send(true);
                    break;
                }
            }
        }
    });
    let _reader_guard = AbortOnDrop(reader_task);

    loop {
        let frame_res = tokio::select! {
            biased;
            () = wait_for_watch_true(&mut shutdown_rx) => {
                break;
            }
            maybe_frame = frame_rx.recv() => match maybe_frame {
                Some(res) => res,
                None => break, // Peer closed connection -> ConnectionSlotGuard frees all slots!
            },
        };

        let raw_payload = match frame_res {
            Ok(bytes) => bytes,
            Err(err) => {
                let resp = DaemonResponse::Error {
                    code: err.code(),
                    message: err.to_string(),
                };
                if let Ok(encoded) = encode_json_frame(&resp) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the connection closes next whether or not the peer gets this error"
                    )]
                    let _ = write_ipc_frame(&mut write_half, &encoded).await;
                }
                break;
            }
        };

        let req: DaemonRequest = match decode_json_frame(&raw_payload) {
            Ok(request) => request,
            Err(err) => {
                let resp = DaemonResponse::Error {
                    code: err.code(),
                    message: err.to_string(),
                };
                if let Ok(encoded) = encode_json_frame(&resp) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a write fails only if the peer is gone, which the reader task detects"
                    )]
                    let _ = write_ipc_frame(&mut write_half, &encoded).await;
                }
                continue;
            }
        };

        let response =
            match dispatch_request(req, conn_id, &services, &mut shutdown_rx, &disconnect_rx).await
            {
                DispatchOutcome::Reply(resp) => resp,
                DispatchOutcome::Disconnected => {
                    // Peer disconnected while request was waiting -> exit immediately so
                    // `_slot_guard` drops and releases ALL held slots for this connection!
                    break;
                }
            };

        #[expect(
            clippy::expect_used,
            reason = "the fallback holds only an error code and a short encoding error, far below MAX_IPC_FRAME"
        )]
        let encoded = match encode_json_frame(&response) {
            Ok(bytes) => bytes,
            Err(err) => {
                let fallback = DaemonResponse::Error {
                    code: err.code(),
                    message: err.to_string(),
                };
                encode_json_frame(&fallback).expect("small error frame always encodes")
            }
        };

        if write_ipc_frame(&mut write_half, &encoded).await.is_err() {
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
    disconnect_rx: &watch::Receiver<bool>,
) -> DispatchOutcome {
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
        } => {
            tokio::select! {
                biased;
                () = wait_for_watch_true(shutdown_rx) => {
                    Err(DaemonError::Io("daemon shutting down".to_owned()))
                }
                grant = services.slots.acquire_slot_cancellable(
                    &lane_key,
                    conn_id,
                    max_concurrency,
                    disconnect_rx.clone(),
                ) => grant.map(DaemonResponse::SlotGranted),
            }
        }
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
        Ok(resp) => DispatchOutcome::Reply(resp),
        Err(DaemonError::Disconnected) => DispatchOutcome::Disconnected,
        Err(err) => DispatchOutcome::Reply(DaemonResponse::Error {
            code: err.code(),
            message: err.to_string(),
        }),
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "milliseconds since the Unix epoch fit in u64 for over 500 million years"
)]
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}
