//! Daemon filesystem paths, single-instance advisory lockfile, detached auto-spawn builder,
//! and idle auto-exit timeout controller.

use std::{
    ffi::OsString,
    fs::{File, TryLockError},
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(not(windows))]
use oms_confinement::ProcessTree;
use oms_platform_user::{data_home, home_dir, private};
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use tokio::process::Child;
use tokio::{process::Command, sync::watch, task::JoinHandle, time::Instant};

use crate::{
    client::DaemonClient, error::DaemonError, leases::SessionLeaseService,
    proc_supervisor::log_buffer::open_private_regular_file,
};

/// Environment variable overriding the per-user daemon runtime directory.
pub const DAEMON_DIR_ENV: &str = "OMS_DAEMON_DIR";

/// Default maximum time [`DaemonAutoSpawnBuilder::ensure_running`] waits for a freshly spawned
/// daemon to accept a `Ping` request.
pub const DEFAULT_AUTO_SPAWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Poll interval between connection probes while waiting for an auto-spawned daemon.
const AUTO_SPAWN_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Default check interval used by [`IdleExitController::spawn_watchdog`].
const DEFAULT_IDLE_CHECK_INTERVAL: Duration = Duration::from_millis(250);

/// Pure path resolver for the per-user daemon runtime directory (suitable for deterministic
/// env-independent tests, `CS-51`).
pub fn resolve_daemon_dir(
    env_override: Option<&str>,
    data_dir: Option<&Path>,
    home: Option<&Path>,
) -> Result<PathBuf, DaemonError> {
    if let Some(custom) = env_override {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Some(dir) = data_dir {
        return Ok(dir.join("oms").join("daemon"));
    }
    if let Some(home_path) = home {
        return Ok(home_path.join(".oms").join("run").join("daemon"));
    }
    Err(DaemonError::Io(
        "could not determine per-user daemon directory (set OMS_DAEMON_DIR)".to_owned(),
    ))
}

/// Resolve the per-user IPC socket / named-pipe path within a specific daemon runtime directory.
pub fn daemon_socket_path_in(dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        dir.join("daemon.sock")
    }
    #[cfg(not(unix))]
    {
        dir.join("daemon")
    }
}

/// Resolve the default per-user runtime directory for `oms-daemon`.
///
/// Honors `OMS_DAEMON_DIR` when non-empty; otherwise uses `<data_home>/oms/daemon` (or
/// `<home_dir>/.oms/run/daemon` if `data_home` is unavailable).
pub fn default_daemon_dir() -> Result<PathBuf, DaemonError> {
    let env_override = std::env::var(DAEMON_DIR_ENV).ok();
    let data = data_home();
    let home = home_dir();
    resolve_daemon_dir(env_override.as_deref(), data.as_deref(), home.as_deref())
}

/// Resolve the default per-user IPC socket / named-pipe path for `oms-daemon`.
///
/// Returns `<daemon_dir>/daemon.sock` on Unix and `<daemon_dir>/daemon` on Windows.
pub fn default_daemon_socket_path() -> Result<PathBuf, DaemonError> {
    Ok(daemon_socket_path_in(&default_daemon_dir()?))
}

/// Resolve the default private (`0600`) SQLite state database path (`<daemon_dir>/daemon.sqlite`).
pub fn default_daemon_state_db_path() -> Result<PathBuf, DaemonError> {
    Ok(default_daemon_dir()?.join("daemon.sqlite"))
}

/// Resolve the default single-instance advisory lockfile path (`<daemon_dir>/daemon.lock`).
pub fn default_daemon_lock_path() -> Result<PathBuf, DaemonError> {
    Ok(default_daemon_dir()?.join("daemon.lock"))
}

/// Metadata written inside the locked `daemon.lock` file for operator inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonLockInfo {
    pub pid: u32,
    pub started_at_unix_ms: u64,
}

/// Single-instance advisory lockfile guard ensuring only one daemon owns a given runtime directory.
///
/// Uses OS advisory locking (`std::fs::File::try_lock`) on a private (`0600`) regular non-symlink
/// file opened without following links, releasing automatically when dropped or on process exit.
#[derive(Debug)]
pub struct DaemonLockFile {
    path: PathBuf,
    file: File,
    info: DaemonLockInfo,
}

impl DaemonLockFile {
    /// Attempt to acquire an exclusive non-blocking advisory lock at `path`.
    ///
    /// Fails closed with [`DaemonError::AlreadyRunning`] if another live process holds the lock,
    /// and refuses symlinks and non-regular files without TOCTOU.
    pub fn acquire(path: impl AsRef<Path>) -> Result<Self, DaemonError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                private::create_dir_all(parent).map_err(|error| {
                    DaemonError::Io(format!(
                        "failed to create daemon lock directory `{}`: {error}",
                        parent.display()
                    ))
                })?;
                private::check_owner_only(parent).map_err(|error| {
                    DaemonError::Io(format!(
                        "untrusted daemon lock directory `{}`: {error}",
                        parent.display()
                    ))
                })?;
            }
        }

        let mut file = open_private_regular_file(path)?;

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(DaemonError::AlreadyRunning(format!(
                    "daemon lock `{}` is already held by another running process",
                    path.display()
                )));
            }
            Err(TryLockError::Error(error)) => {
                return Err(DaemonError::Io(format!(
                    "failed to lock `{}`: {error}",
                    path.display()
                )));
            }
        }

        let info = DaemonLockInfo {
            pid: std::process::id(),
            started_at_unix_ms: now_unix_ms(),
        };
        let payload = serde_json::to_vec(&info)
            .map_err(|error| DaemonError::Internal(format!("lock info encode failed: {error}")))?;
        file.set_len(0)
            .and_then(|()| file.seek(SeekFrom::Start(0)))
            .and_then(|_| file.write_all(&payload))
            .and_then(|()| file.sync_data())
            .map_err(|error| {
                DaemonError::Io(format!(
                    "failed to write daemon lock metadata `{}`: {error}",
                    path.display()
                ))
            })?;

        Ok(Self {
            path: path.to_path_buf(),
            file,
            info,
        })
    }

    /// Borrow the lockfile path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Borrow the PID and start timestamp recorded in the lockfile.
    pub const fn info(&self) -> &DaemonLockInfo {
        &self.info
    }
}

impl Drop for DaemonLockFile {
    fn drop(&mut self) {
        let _unlock_result = self.file.unlock();
    }
}

/// Configuration for detached auto-spawning of `oms-daemon`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonAutoSpawnConfig {
    pub executable: PathBuf,
    pub socket_path: PathBuf,
    pub state_db_path: Option<PathBuf>,
    pub idle_timeout: Option<Duration>,
    pub extra_args: Vec<String>,
    pub startup_timeout: Duration,
}

/// Builder configuring and executing detached auto-spawn of `oms-daemon`.
#[derive(Debug, Clone)]
pub struct DaemonAutoSpawnBuilder {
    config: DaemonAutoSpawnConfig,
}

impl DaemonAutoSpawnBuilder {
    /// Start configuring an auto-spawn command for `executable` listening on `socket_path`.
    pub fn new(executable: impl Into<PathBuf>, socket_path: impl Into<PathBuf>) -> Self {
        Self {
            config: DaemonAutoSpawnConfig {
                executable: executable.into(),
                socket_path: socket_path.into(),
                state_db_path: None,
                idle_timeout: None,
                extra_args: Vec::new(),
                startup_timeout: DEFAULT_AUTO_SPAWN_TIMEOUT,
            },
        }
    }

    /// Attach a persistent state SQLite database path passed to the spawned daemon.
    pub fn with_state_db_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.state_db_path = Some(path.into());
        self
    }

    /// Attach an idle auto-exit timeout passed to the spawned daemon.
    pub const fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.config.idle_timeout = Some(timeout);
        self
    }

    /// Append explicit CLI arguments before `--socket` (e.g. `["daemon", "serve"]`).
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.config.extra_args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Override how long [`Self::ensure_running`] waits for the spawned daemon to answer `Ping`.
    pub const fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.config.startup_timeout = timeout;
        self
    }

    /// Inspect the immutable [`DaemonAutoSpawnConfig`].
    pub const fn config(&self) -> &DaemonAutoSpawnConfig {
        &self.config
    }

    /// Render the detached command-line arguments losslessly as [`OsString`]s (preserving
    /// non-UTF-8 filesystem paths on Unix and Windows).
    pub fn rendered_args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = self.config.extra_args.iter().map(OsString::from).collect();
        args.push(OsString::from("--socket"));
        args.push(self.config.socket_path.as_os_str().to_os_string());
        if let Some(state_db) = &self.config.state_db_path {
            args.push(OsString::from("--state-db"));
            args.push(state_db.as_os_str().to_os_string());
        }
        if let Some(idle) = self.config.idle_timeout {
            args.push(OsString::from("--idle-timeout-ms"));
            args.push(OsString::from(idle.as_millis().to_string()));
        }
        args
    }

    /// Build a detached [`tokio::process::Command`] with null stdio, `kill_on_drop(false)`,
    /// and OS-native process-group/background detachment flags.
    pub fn build_command(&self) -> Result<Command, DaemonError> {
        if self.config.executable.as_os_str().is_empty() {
            return Err(DaemonError::InvalidArgument(
                "daemon auto-spawn executable path must not be empty".to_owned(),
            ));
        }
        if self.config.socket_path.as_os_str().is_empty() {
            return Err(DaemonError::InvalidArgument(
                "daemon auto-spawn socket path must not be empty".to_owned(),
            ));
        }
        if let Some(idle) = self.config.idle_timeout {
            if idle.is_zero() {
                return Err(DaemonError::InvalidArgument(
                    "daemon auto-spawn idle_timeout must be > 0".to_owned(),
                ));
            }
        }
        let mut cmd = Command::new(&self.config.executable);
        cmd.args(self.rendered_args());
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
        cmd.kill_on_drop(false);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        }
        Ok(cmd)
    }

    /// Connect to an already-running daemon on `socket_path`, or spawn one detached via
    /// `ProcessTree` (Unix) / `Command::spawn` (Windows) and wait until it answers `Ping` (bounded
    /// by `startup_timeout`).
    ///
    /// Polls `try_wait()` so an early-exiting child fails immediately (after checking whether a
    /// concurrent daemon won the socket), and detaches the process tree only once healthy.
    pub async fn ensure_running(&self) -> Result<DaemonClient, DaemonError> {
        if let Ok(mut client) = DaemonClient::connect(&self.config.socket_path).await {
            if client.ping().await.is_ok() {
                return Ok(client);
            }
        }

        let mut cmd = self.build_command()?;
        let mut child = AutoSpawnedDaemon::spawn(&mut cmd).map_err(|error| {
            DaemonError::Io(format!(
                "failed to auto-spawn daemon `{}`: {error}",
                self.config.executable.display()
            ))
        })?;

        let started = Instant::now();
        while started.elapsed() < self.config.startup_timeout {
            if let Ok(mut client) = DaemonClient::connect(&self.config.socket_path).await {
                if client.ping().await.is_ok() {
                    child.detach().map_err(|error| {
                        DaemonError::Io(format!("failed to detach auto-spawned daemon: {error}"))
                    })?;
                    return Ok(client);
                }
            }

            if let Some(exit_status) = child.try_wait().map_err(|error| {
                DaemonError::Io(format!(
                    "failed to poll auto-spawned daemon status: {error}"
                ))
            })? {
                // Another concurrent spawner may have won the lock race; try connecting once more.
                if let Ok(mut client) = DaemonClient::connect(&self.config.socket_path).await {
                    if client.ping().await.is_ok() {
                        return Ok(client);
                    }
                }
                return Err(DaemonError::Io(format!(
                    "auto-spawned daemon `{}` exited early with status {exit_status}",
                    self.config.executable.display()
                )));
            }

            tokio::time::sleep(AUTO_SPAWN_POLL_INTERVAL).await;
        }

        let _killed = child.kill().await;
        Err(DaemonError::Io(format!(
            "auto-spawned daemon did not answer Ping on `{}` within {}ms",
            self.config.socket_path.display(),
            self.config.startup_timeout.as_millis()
        )))
    }
}

/// Platform-native handle for an auto-spawned background daemon.
///
/// On Unix, wraps `ProcessTree` for process-group isolation and cleanup on startup timeout.
/// On Windows, spawns directly via [`Command::spawn`] so `CREATE_NEW_PROCESS_GROUP |
/// CREATE_NO_WINDOW` configured in [`DaemonAutoSpawnBuilder::build_command`] is preserved rather
/// than overwritten by `ProcessTree::spawn`.
struct AutoSpawnedDaemon {
    #[cfg(not(windows))]
    inner: ProcessTree,
    #[cfg(windows)]
    inner: Child,
}

impl AutoSpawnedDaemon {
    fn spawn(cmd: &mut Command) -> std::io::Result<Self> {
        #[cfg(not(windows))]
        {
            Ok(Self {
                inner: ProcessTree::spawn(cmd)?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                inner: cmd.spawn()?,
            })
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.inner.try_wait()
    }

    #[cfg_attr(
        windows,
        expect(
            clippy::unnecessary_wraps,
            reason = "same signature as on Unix where ProcessTree::detach returns io::Result"
        )
    )]
    fn detach(self) -> std::io::Result<()> {
        #[cfg(not(windows))]
        {
            self.inner.detach()
        }
        #[cfg(windows)]
        {
            drop(self.inner);
            Ok(())
        }
    }

    async fn kill(&mut self) -> std::io::Result<()> {
        #[cfg(not(windows))]
        {
            let _status = self.inner.kill().await?;
            Ok(())
        }
        #[cfg(windows)]
        {
            self.inner.kill().await
        }
    }
}

#[derive(Debug)]
struct IdleState {
    active_connections: usize,
    last_activity: Instant,
}

/// Idle auto-exit controller tracking active IPC connections, supervised unit liveness, active
/// named mutexes, and frozen 2PC session leases so the daemon exits cleanly once completely idle.
#[derive(Debug)]
pub struct IdleExitController {
    idle_timeout: Duration,
    state: Mutex<IdleState>,
}

impl IdleExitController {
    /// Construct an [`IdleExitController`] with the given `idle_timeout`.
    pub fn new(idle_timeout: Duration) -> Self {
        Self {
            idle_timeout,
            state: Mutex::new(IdleState {
                active_connections: 0,
                last_activity: Instant::now(),
            }),
        }
    }

    /// Configured idle timeout duration.
    pub const fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Record a new active IPC client connection atomically with activity timestamp update.
    pub fn on_connection_open(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.active_connections = guard.active_connections.saturating_add(1);
        guard.last_activity = Instant::now();
    }

    /// Record the closure of an IPC client connection, refreshing `last_activity` atomically
    /// with the decrement so the watchdog can never observe a 0ms premature idle timeout.
    pub fn on_connection_close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.last_activity = Instant::now();
        guard.active_connections = guard.active_connections.saturating_sub(1);
    }

    /// Refresh the last-activity timestamp to `Instant::now()`.
    pub fn record_activity(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.last_activity = Instant::now();
    }

    /// Current number of active IPC connections.
    pub fn active_connections(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_connections
    }

    /// Evaluate whether the daemon has been completely idle for at least `idle_timeout`.
    ///
    /// Never triggers while connections are open, live supervised units are running, any named
    /// mutex is held, or any session lease is frozen under 2PC move (`MoveState::Frozen`).
    pub fn should_exit(
        &self,
        live_units: usize,
        has_frozen_sessions: bool,
        active_mutexes: usize,
    ) -> bool {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.active_connections > 0
            || live_units > 0
            || has_frozen_sessions
            || active_mutexes > 0
        {
            return false;
        }
        guard.last_activity.elapsed() >= self.idle_timeout
    }

    /// Spawn a background watchdog that triggers `shutdown_tx.send(true)` once idle timeout
    /// elapses with zero active connections, zero live supervised units, zero active named
    /// mutexes, zero active unexpired session leases, and zero frozen session leases.
    pub fn spawn_watchdog(
        self: &Arc<Self>,
        leases: Arc<SessionLeaseService>,
        live_units_fn: Arc<dyn Fn() -> usize + Send + Sync>,
        active_mutexes_fn: Arc<dyn Fn() -> usize + Send + Sync>,
        shutdown_tx: watch::Sender<bool>,
    ) -> JoinHandle<()> {
        self.spawn_watchdog_with_clock(
            leases,
            live_units_fn,
            active_mutexes_fn,
            Arc::new(now_unix_ms),
            shutdown_tx,
        )
    }

    /// Spawn the idle watchdog using an explicit clock source matching [`crate::server::DaemonServer`].
    pub(crate) fn spawn_watchdog_with_clock(
        self: &Arc<Self>,
        leases: Arc<SessionLeaseService>,
        live_units_fn: Arc<dyn Fn() -> usize + Send + Sync>,
        active_mutexes_fn: Arc<dyn Fn() -> usize + Send + Sync>,
        now_unix_ms_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
        shutdown_tx: watch::Sender<bool>,
    ) -> JoinHandle<()> {
        let controller = Arc::clone(self);
        let quarter_timeout = self
            .idle_timeout
            .checked_div(4)
            .unwrap_or(Duration::from_millis(10));
        let check_interval =
            quarter_timeout.clamp(Duration::from_millis(10), DEFAULT_IDLE_CHECK_INTERVAL);
        let mut shutdown_rx = shutdown_tx.subscribe();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(check_interval) => {
                        let live_units = live_units_fn();
                        let now = now_unix_ms_fn();
                        let has_leases =
                            leases.has_frozen_sessions() || leases.has_active_leases(now);
                        let active_mutexes = active_mutexes_fn();
                        if live_units > 0 || has_leases || active_mutexes > 0 {
                            // Keep `last_activity` fresh while background units, leases, or
                            // mutexes remain active so the full `idle_timeout` grace window
                            // applies once they settle.
                            controller.record_activity();
                        } else if controller.should_exit(0, false, 0) {
                            let _sent = shutdown_tx.send(true);
                            break;
                        }
                    }
                }
            }
        })
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
