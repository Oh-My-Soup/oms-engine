//! Per-user IPC server (`DaemonServer`, RFC-0001 Phase 2) on a Unix socket or a Windows named pipe.

mod dispatch;

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use oms_contracts::LeaseEpoch;
use oms_platform_ipc::{LocalListener, LocalStream};
use tokio::{
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
};

use self::dispatch::{DispatchOutcome, dispatch_request, encode_response, error_response};
use crate::{
    auth_broker::{AuthBrokerService, CredentialRefresher, UnavailableRefresher},
    coordination::{MutexRegistry, TranscriptBroker},
    error::DaemonError,
    leases::SessionLeaseService,
    lifecycle::IdleExitController,
    proc_supervisor::ProcUnitSupervisor,
    protocol::{decode_json_frame, read_ipc_frame, write_ipc_frame},
    slots::{ProviderSlotBroker, wait_until_true},
    state_store::DaemonStateStore,
    worker_host::WorkerDispatchRouter,
};

/// Wait after a failed accept. Without free file descriptors every attempt fails at once.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Shared bundle of all coordination services hosted by [`DaemonServer`].
#[derive(Clone)]
pub struct DaemonServices {
    pub leases: Arc<SessionLeaseService>,
    pub slots: Arc<ProviderSlotBroker>,
    pub auth_broker: Arc<AuthBrokerService>,
    pub proc_units: Arc<ProcUnitSupervisor>,
    pub mutexes: Arc<MutexRegistry>,
    pub transcripts: Arc<TranscriptBroker>,
    pub workers: Arc<WorkerDispatchRouter>,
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
            proc_units: Arc::new(ProcUnitSupervisor::new()),
            mutexes: Arc::new(MutexRegistry::new()),
            transcripts: Arc::new(TranscriptBroker::new()),
            workers: Arc::new(WorkerDispatchRouter::new()),
        }
    }

    /// Services of a daemon that other programs rely on.
    ///
    /// Lease epochs start at the current time in milliseconds. They are therefore higher than those
    /// of an earlier daemon, unless the clock was set back in between.
    pub fn for_user() -> Self {
        Self::for_user_with_refresher(Arc::new(UnavailableRefresher))
    }

    /// Services of a per-user daemon wired with a pluggable [`CredentialRefresher`].
    pub fn for_user_with_refresher(refresher: Arc<dyn CredentialRefresher>) -> Self {
        Self {
            leases: Arc::new(SessionLeaseService::with_first_epoch(LeaseEpoch::new(
                now_unix_ms().max(1),
            ))),
            slots: Arc::new(ProviderSlotBroker::new()),
            auth_broker: Arc::new(AuthBrokerService::new(refresher)),
            proc_units: Arc::new(ProcUnitSupervisor::new()),
            mutexes: Arc::new(MutexRegistry::new()),
            transcripts: Arc::new(TranscriptBroker::new()),
            workers: Arc::new(WorkerDispatchRouter::new()),
        }
    }

    /// Persistent per-user daemon services backed by a private `0600` [`DaemonStateStore`]
    /// (so session leases, named mutexes, epochs, and transcript metadata survive daemon restarts)
    /// and a pluggable [`CredentialRefresher`].
    pub fn for_user_persistent(
        state_store: Arc<DaemonStateStore>,
        refresher: Arc<dyn CredentialRefresher>,
    ) -> Result<Self, DaemonError> {
        let min_first_epoch = LeaseEpoch::new(now_unix_ms().max(1));
        let leases = Arc::new(SessionLeaseService::with_state_store(
            Arc::clone(&state_store),
            min_first_epoch,
        )?);
        let mutexes = Arc::new(MutexRegistry::with_state_store(Arc::clone(&state_store))?);
        let transcripts = Arc::new(TranscriptBroker::with_state_store(state_store)?);
        Ok(Self {
            leases,
            slots: Arc::new(ProviderSlotBroker::new()),
            auth_broker: Arc::new(AuthBrokerService::new(refresher)),
            proc_units: Arc::new(ProcUnitSupervisor::new()),
            mutexes,
            transcripts,
            workers: Arc::new(WorkerDispatchRouter::new()),
        })
    }

    /// Replace the configured [`AuthBrokerService`] refresher in this service bundle.
    pub fn with_refresher(mut self, refresher: Arc<dyn CredentialRefresher>) -> Self {
        self.auth_broker = Arc::new(AuthBrokerService::new(refresher));
        self
    }

    /// Attach a custom [`ProcUnitSupervisor`] (for example with a dedicated rotating log root).
    pub fn with_proc_supervisor(mut self, supervisor: Arc<ProcUnitSupervisor>) -> Self {
        self.proc_units = supervisor;
        self
    }

    /// Attach a custom [`WorkerDispatchRouter`] hosting pluggable daemon worker modules.
    pub fn with_workers(mut self, workers: Arc<WorkerDispatchRouter>) -> Self {
        self.workers = workers;
        self
    }
}

/// Handle to a running background [`DaemonServer`]. Dropping it stops the server.
pub struct DaemonServerHandle {
    socket_path: PathBuf,
    services: DaemonServices,
    shutdown_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl DaemonServerHandle {
    /// Path that clients pass to [`crate::client::DaemonClient::connect`].
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Borrow the underlying coordination services (useful for inspection or local wiring).
    pub fn services(&self) -> &DaemonServices {
        &self.services
    }

    /// Wait until the daemon server has finished shutting down (for example due to idle exit).
    pub async fn wait_closed(&self) {
        let mut rx = self.closed_rx.clone();
        wait_until_true(&mut rx).await;
    }

    /// Gracefully stop the server and wait for all active connection tasks and supervised units
    /// to finish so no SQLite or socket handles remain open.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the accept loop may already have ended"
    )]
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for DaemonServerHandle {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "drop cannot propagate errors and the accept loop may already have exited"
    )]
    fn drop(&mut self) {
        // Explicitly signal shutdown so dropping the handle stops the server even when
        // `idle_watchdog` holds a cloned `shutdown_tx`.
        let _ = self.shutdown_tx.send(true);
    }
}

/// Per-user IPC daemon server that only accepts clients of the current user and enforces
/// `MAX_IPC_FRAME` bounds.
pub struct DaemonServer {
    socket_path: PathBuf,
    listener: LocalListener,
    services: DaemonServices,
}

impl DaemonServer {
    /// Listen at `socket_path` with [`LocalListener::bind`], which only admits the current user.
    ///
    /// The parent directory is created if it is missing. On Unix it gets mode `0o700`, the socket
    /// gets mode `0o600`, and a stale socket is replaced. On Windows the path names a pipe. A
    /// symlinked parent directory and any other file at the path are refused.
    pub fn bind(
        socket_path: impl AsRef<Path>,
        services: DaemonServices,
    ) -> Result<Self, DaemonError> {
        let path = socket_path.as_ref();
        let listener =
            LocalListener::bind(path).map_err(|error| DaemonError::Io(error.to_string()))?;
        Ok(Self {
            socket_path: path.to_path_buf(),
            listener,
            services,
        })
    }

    /// Spawn the accept loop onto the current Tokio runtime and return a [`DaemonServerHandle`].
    ///
    /// A failed accept is reported on stderr and retried, so the daemon accepts clients again
    /// once, for example, file descriptors are free.
    pub fn spawn(self) -> DaemonServerHandle {
        self.spawn_with_idle_timeout(None)
    }

    /// Spawn the accept loop with an optional idle auto-exit timeout (`IdleExitController`).
    ///
    /// When `idle_timeout` is `Some(duration)`, the daemon stops accepting and shuts down cleanly
    /// once zero IPC clients, zero live supervised `proc` units, zero active named mutexes, and
    /// zero frozen 2PC session leases remain for `duration`.
    pub fn spawn_with_idle_timeout(mut self, idle_timeout: Option<Duration>) -> DaemonServerHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (closed_tx, closed_rx) = watch::channel(false);
        let socket_path = self.socket_path.clone();
        let services = self.services.clone();
        let next_conn_id = Arc::new(AtomicU64::new(1));
        let clock = SteadyClock::start();
        let idle_controller =
            idle_timeout.map(|duration| Arc::new(IdleExitController::new(duration)));

        let idle_watchdog = idle_controller.as_ref().map(|controller| {
            let proc_units = Arc::clone(&services.proc_units);
            let mutexes = Arc::clone(&services.mutexes);
            let mutex_clock = clock.clone();
            let lease_clock = clock.clone();
            controller.spawn_watchdog_with_clock(
                Arc::clone(&services.leases),
                Arc::new(move || proc_units.live_unit_count()),
                Arc::new(move || mutexes.active_count(mutex_clock.now_unix_ms())),
                Arc::new(move || lease_clock.now_unix_ms()),
                shutdown_tx.clone(),
            )
        });

        let accept_task = tokio::spawn(async move {
            let mut accept_failing = false;
            let mut conn_tasks: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    () = wait_until_true(&mut shutdown_rx) => break,
                    Some(_joined) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
                    accepted = self.listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                accept_failing = false;
                                let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                                let svc = self.services.clone();
                                let conn_shutdown = shutdown_rx.clone();
                                // Enter idle guard synchronously BEFORE spawning so an accepted
                                // client cannot race against the idle watchdog.
                                let idle_guard = idle_controller.clone().map(ConnectionIdleGuard::open);
                                let conn_idle = idle_controller.clone();
                                let conn_clock = clock.clone();
                                conn_tasks.spawn(async move {
                                    let _idle_guard = idle_guard;
                                    handle_connection(
                                        stream,
                                        conn_id,
                                        svc,
                                        conn_shutdown,
                                        conn_clock,
                                        conn_idle,
                                    )
                                    .await;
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
            drop(self.listener);
            if let Some(watchdog) = idle_watchdog {
                watchdog.abort();
                let _joined = watchdog.await;
            }
            // Wait for every active connection task to exit cleanly (releasing any SQLite handles
            // before shutdown returns, preventing Windows sharing violations).
            let drain_deadline = Duration::from_secs(2);
            let _drained = tokio::time::timeout(drain_deadline, async {
                while conn_tasks.join_next().await.is_some() {}
            })
            .await;
            conn_tasks.shutdown().await;
            let _workers_stopped = self.services.workers.shutdown().await;
            self.services.proc_units.stop_all().await;
            let _sent = closed_tx.send(true);
        });

        DaemonServerHandle {
            socket_path,
            services,
            shutdown_tx,
            closed_rx,
            accept_task: Some(accept_task),
        }
    }
}

/// RAII connection tracker for [`IdleExitController`].
struct ConnectionIdleGuard {
    controller: Arc<IdleExitController>,
}

impl ConnectionIdleGuard {
    fn open(controller: Arc<IdleExitController>) -> Self {
        controller.on_connection_open();
        Self { controller }
    }
}

impl Drop for ConnectionIdleGuard {
    fn drop(&mut self) {
        self.controller.on_connection_close();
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

/// Monotonic wall-clock-resynchronized Unix millisecond clock for daemon leases and mutexes.
///
/// Advances by at least monotonic uptime (`Instant::elapsed`) so a backward system-clock step can
/// never revive an expired lease or extend a held one, while catching up to real wall time
/// (`SystemTime::now()`) whenever the host wakes from sleep/suspend so persisted `daemon.sqlite`
/// expiry timestamps remain valid across daemon restarts and external admin queries.
#[derive(Clone)]
struct SteadyClock {
    anchor: Arc<Mutex<ClockAnchor>>,
}

#[derive(Clone, Copy)]
struct ClockAnchor {
    instant: Instant,
    unix_ms: u64,
}

impl SteadyClock {
    fn start() -> Self {
        Self::with_initial(Instant::now(), now_unix_ms())
    }

    fn with_initial(instant: Instant, unix_ms: u64) -> Self {
        Self {
            anchor: Arc::new(Mutex::new(ClockAnchor { instant, unix_ms })),
        }
    }

    fn now_unix_ms(&self) -> u64 {
        self.now_unix_ms_at(now_unix_ms(), Instant::now())
    }

    fn now_unix_ms_at(&self, wall_now_ms: u64, now_instant: Instant) -> u64 {
        let mut guard = self.anchor.lock().unwrap_or_else(PoisonError::into_inner);
        let elapsed_ms = whole_millis(now_instant.saturating_duration_since(guard.instant));
        let monotonic_ms = guard.unix_ms.saturating_add(elapsed_ms);
        let effective = wall_now_ms.max(monotonic_ms);
        guard.instant = now_instant;
        guard.unix_ms = effective;
        effective
    }
}

async fn handle_connection(
    stream: LocalStream,
    conn_id: u64,
    services: DaemonServices,
    mut shutdown_rx: watch::Receiver<bool>,
    clock: SteadyClock,
    idle_controller: Option<Arc<IdleExitController>>,
) {
    let _slot_guard = ConnectionSlotGuard {
        conn_id,
        slots: Arc::clone(&services.slots),
    };

    // Split the connection into independent read and write halves so a lightweight
    // reader task continuously detects peer EOF/disconnect even while the handler is blocked
    // awaiting a queued `SlotAcquire` grant!
    let (mut read_half, mut write_half) = tokio::io::split(stream);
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
            () = wait_until_true(&mut shutdown_rx) => {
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
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the connection closes next whether or not the peer gets this error"
                )]
                let _ =
                    write_ipc_frame(&mut write_half, &encode_response(&error_response(&err))).await;
                break;
            }
        };

        let response = match decode_json_frame(&raw_payload) {
            Ok(request) => {
                if let Some(controller) = &idle_controller {
                    controller.record_activity();
                }
                match dispatch_request(
                    request,
                    conn_id,
                    &services,
                    &mut shutdown_rx,
                    &disconnect_rx,
                    &clock,
                )
                .await
                {
                    DispatchOutcome::Reply(resp) => resp,
                    DispatchOutcome::Disconnected => {
                        // Peer disconnected while request was waiting -> exit immediately so
                        // `_slot_guard` drops and releases ALL held slots for this connection!
                        break;
                    }
                }
            }
            Err(err) => error_response(&err),
        };

        if write_ipc_frame(&mut write_half, &encode_response(&response))
            .await
            .is_err()
        {
            // Peer disconnected or stopped reading before it had the response -> guard releases any granted slot!
            break;
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, whole_millis)
}

/// Milliseconds fit in a `u64` for over 500 million years.
pub(crate) fn whole_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{
        auth_broker::{AuthSnapshotResponse, StoredCredentialInput},
        protocol::{DaemonRequest, DaemonResponse},
    };

    /// Clients compare the end of a token and of a cooldown with these times.
    #[tokio::test]
    async fn credentials_follow_the_system_clock_after_the_computer_slept() {
        const SLEPT_MS: u64 = 8 * 60 * 60 * 1000;
        const COOLDOWN_MS: u64 = 60_000;

        let services = DaemonServices::for_user();
        services
            .auth_broker
            .upsert_credential(StoredCredentialInput {
                credential_id: "cred-1".to_owned(),
                provider: "openai".to_owned(),
                account_label: None,
                access_token: None,
                expires_at_unix_ms: None,
                refresh_token: None,
                client_secret: None,
                dpop_private_key: None,
                metadata: json!({}),
            })
            .await
            .unwrap();
        let before = now_unix_ms();
        let clock = SteadyClock::with_initial(Instant::now(), before.saturating_sub(SLEPT_MS));
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (_disconnect_tx, disconnect_rx) = watch::channel(false);
        let block = DaemonRequest::AuthBlockAccount {
            credential_id: "cred-1".to_owned(),
            cooldown_ms: COOLDOWN_MS,
            reason: "rate limit".to_owned(),
        };
        dispatch_request(
            block,
            1,
            &services,
            &mut shutdown_rx,
            &disconnect_rx,
            &clock,
        )
        .await;
        let read = DaemonRequest::AuthSnapshot {
            if_none_match_etag: None,
        };
        let answer =
            dispatch_request(read, 1, &services, &mut shutdown_rx, &disconnect_rx, &clock).await;

        let DispatchOutcome::Reply(DaemonResponse::AuthSnapshot(AuthSnapshotResponse::Snapshot(
            snapshot,
        ))) = answer
        else {
            panic!("a snapshot without an ETag is complete");
        };
        assert!(snapshot.server_now_ms >= before);
        let blocked_until = snapshot.credentials[0].blocked_until_unix_ms;
        assert!(blocked_until.is_some_and(|until| until >= before + COOLDOWN_MS));
    }

    #[tokio::test]
    async fn leases_and_mutexes_resync_after_host_sleep_survive_restart_and_resist_clock_rollback()
    {
        use oms_contracts::{EngineId, SessionId};

        use crate::{
            coordination::MutexRegistry,
            leases::{LeaseHolder, SessionLeaseService},
            state_store::DaemonStateStore,
        };

        const SLEPT_MS: u64 = 10 * 60 * 1_000;
        const TTL_MS: u64 = 60_000;

        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("daemon.sqlite");
        let store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let services =
            DaemonServices::for_user_persistent(Arc::clone(&store), Arc::new(UnavailableRefresher))
                .unwrap();

        let before = now_unix_ms();
        let clock = SteadyClock::with_initial(Instant::now(), before.saturating_sub(SLEPT_MS));
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (_disconnect_tx, disconnect_rx) = watch::channel(false);

        let session_id = SessionId::new(77);
        let holder = LeaseHolder {
            engine_id: EngineId::new(1),
            pid: std::process::id(),
            started_at_unix_ms: before,
        };

        let lease_reply = dispatch_request(
            DaemonRequest::LeaseClaim {
                session_id,
                data_dir: None,
                holder,
                ttl_ms: TTL_MS,
            },
            1,
            &services,
            &mut shutdown_rx,
            &disconnect_rx,
            &clock,
        )
        .await;
        let DispatchOutcome::Reply(DaemonResponse::LeaseGranted(lease)) = lease_reply else {
            panic!("expected LeaseGranted");
        };
        assert!(
            lease.expires_at_unix_ms >= before.saturating_add(TTL_MS),
            "claimed lease after host sleep must use resynchronized wall time: {lease:?}"
        );

        let mutex_reply = dispatch_request(
            DaemonRequest::MutexAcquire {
                name: "build-lock".to_owned(),
                holder_id: "holder-a".to_owned(),
                ttl_ms: TTL_MS,
            },
            1,
            &services,
            &mut shutdown_rx,
            &disconnect_rx,
            &clock,
        )
        .await;
        let DispatchOutcome::Reply(DaemonResponse::MutexGranted(mutex_rec)) = mutex_reply else {
            panic!("expected MutexGranted");
        };
        assert!(
            mutex_rec.expires_at_unix_ms >= before.saturating_add(TTL_MS),
            "acquired mutex after host sleep must use resynchronized wall time: {mutex_rec:?}"
        );

        // LeaseList and LeaseInspect must return `server_now_unix_ms` in the daemon clock domain.
        let list_reply = dispatch_request(
            DaemonRequest::LeaseList,
            1,
            &services,
            &mut shutdown_rx,
            &disconnect_rx,
            &clock,
        )
        .await;
        let DispatchOutcome::Reply(DaemonResponse::LeasesListed {
            records,
            server_now_unix_ms,
        }) = list_reply
        else {
            panic!("expected LeasesListed");
        };
        assert_eq!(records.len(), 1);
        let srv_now = server_now_unix_ms.expect("LeasesListed must include server_now_unix_ms");
        assert!(records[0].is_held_and_valid(srv_now));

        // Restart daemon on the same `daemon.sqlite` with a fresh `SteadyClock::start()`:
        // hydrated live lease and mutex must remain valid and block competing holders.
        drop(services);
        drop(store);
        let restarted_store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let restarted_leases =
            SessionLeaseService::with_state_store(Arc::clone(&restarted_store), LeaseEpoch::new(1))
                .unwrap();
        let restarted_mutexes = MutexRegistry::with_state_store(restarted_store).unwrap();
        let restart_now = now_unix_ms();

        let conflict_lease = restarted_leases.claim(
            session_id,
            LeaseHolder {
                engine_id: EngineId::new(2),
                pid: std::process::id(),
                started_at_unix_ms: restart_now,
            },
            TTL_MS,
            restart_now,
        );
        assert!(
            matches!(conflict_lease, Err(DaemonError::LeaseConflict(_))),
            "competing holder must be blocked by hydrated live lease after restart: {conflict_lease:?}"
        );

        let conflict_mutex =
            restarted_mutexes.acquire("build-lock", "holder-b", TTL_MS, restart_now);
        assert!(
            matches!(conflict_mutex, Err(DaemonError::MutexConflict(_))),
            "competing holder must be blocked by hydrated live mutex after restart: {conflict_mutex:?}"
        );

        // Backward wall-clock step must never move `SteadyClock` backward or revive expired leases.
        let t0 = Instant::now();
        let monotonic_clock = SteadyClock::with_initial(t0, 500_000);
        let after_rollback = monotonic_clock.now_unix_ms_at(100_000, t0 + Duration::from_secs(5));
        assert_eq!(after_rollback, 505_000);
    }
}
