//! Supervised background `proc` unit manager (`ProcUnitSupervisor`, `[P1-01]`).
//!
//! Manages named background processes on behalf of `oms ps` and agent workflows with:
//! - Strictly bounded 25 MiB rotating log buffer + optional `0600` rotating disk files (`CS-37`)
//! - TCP-port and bounded-regex log-line readiness probes
//! - Bounded exponential restart backoff (`CS-36`, `CS-37`)
//! - Clean `list_units` / `inspect_unit` / `unit_logs` / `stop_unit` lifecycle controls

use std::{
    collections::{BTreeMap, VecDeque},
    fs::{File, OpenOptions},
    io::Write,
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use oms_platform_user::private;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    sync::watch,
    task::JoinHandle,
    time::timeout,
};

use crate::error::DaemonError;

/// Hard upper bound on total rotating log bytes per supervised unit (25 MiB, `CS-37`).
pub const MAX_UNIT_LOG_BYTES: usize = 25 * 1024 * 1024;

/// Maximum in-memory line ring retained for fast `oms ps logs` queries (`CS-37`).
pub const MAX_IN_MEMORY_LOG_LINES: usize = 1_000;

/// Maximum bytes retained for the in-memory log ring per unit (`CS-37`).
pub const MAX_IN_MEMORY_LOG_BYTES: usize = 2 * 1024 * 1024;

/// Maximum single log line length captured before truncation (`CS-37`).
pub const MAX_SINGLE_LOG_LINE_BYTES: usize = 8 * 1024;

/// Maximum number of log lines returned per `unit_logs` query (`CS-37`).
pub const MAX_LOG_QUERY_LINES: usize = 1_000;

/// Maximum compiled regex NFA size for readiness probes and log grep filters (`CS-37`).
const MAX_REGEX_SIZE_BYTES: usize = 256 * 1024;

/// Hard upper bound on simultaneously tracked supervised units (`CS-37`).
pub const MAX_SUPERVISED_UNITS: usize = 128;

/// Hard upper bound on restart backoff duration (30 seconds).
pub const MAX_RESTART_BACKOFF_MS: u64 = 30_000;

/// Maximum byte length of a supervised `unit_id`.
pub const MAX_UNIT_ID_LEN: usize = 64;

/// Readiness probe gating transition from [`ProcUnitStatus::Starting`] to [`ProcUnitStatus::Ready`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadinessProbe {
    /// Unit is considered ready immediately after spawn succeeds.
    #[default]
    None,
    /// Poll a local TCP `host:port` until a connection succeeds or `timeout_ms` elapses.
    TcpPort {
        host: String,
        port: u16,
        timeout_ms: u64,
    },
    /// Watch stdout/stderr lines until `pattern` matches or `timeout_ms` elapses.
    LogRegex { pattern: String, timeout_ms: u64 },
    /// Require BOTH a matching log line AND a connectable TCP port before `timeout_ms`.
    Both {
        host: String,
        port: u16,
        pattern: String,
        timeout_ms: u64,
    },
}

/// Restart policy with bounded exponential backoff (`CS-36`, `CS-37`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum UnitRestartPolicy {
    /// Never automatically restart after exit.
    #[default]
    Never,
    /// Restart on non-zero exit up to `max_restarts` times with bounded exponential backoff.
    OnFailure {
        max_restarts: u32,
        base_backoff_ms: u64,
        max_backoff_ms: u64,
    },
    /// Restart on any unexpected exit (not explicitly stopped) up to `max_restarts` times.
    Always {
        max_restarts: u32,
        base_backoff_ms: u64,
        max_backoff_ms: u64,
    },
}

impl UnitRestartPolicy {
    /// Compute the bounded exponential backoff delay for zero-based `attempt` (`0, 1, 2, ...`).
    ///
    /// Returns `None` if `attempt >= max_restarts` or restarting is not enabled for `exit_code`.
    pub fn backoff_delay_ms(self, attempt: u32, exit_code: Option<i32>) -> Option<u64> {
        let (max_restarts, base_ms, max_ms) = match self {
            Self::Never => return None,
            Self::OnFailure {
                max_restarts,
                base_backoff_ms,
                max_backoff_ms,
            } => {
                if exit_code == Some(0) {
                    return None;
                }
                (max_restarts, base_backoff_ms, max_backoff_ms)
            }
            Self::Always {
                max_restarts,
                base_backoff_ms,
                max_backoff_ms,
            } => (max_restarts, base_backoff_ms, max_backoff_ms),
        };
        if attempt >= max_restarts {
            return None;
        }
        let clamped_max = max_ms.clamp(1, MAX_RESTART_BACKOFF_MS);
        let clamped_base = base_ms.clamp(1, clamped_max);
        let shift = attempt.min(20);
        let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        Some(clamped_base.saturating_mul(multiplier).min(clamped_max))
    }
}

/// Launch specification for a daemon-supervised `proc` unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcUnitSpec {
    pub unit_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_label: Option<String>,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_dir: Option<PathBuf>,
    #[serde(default)]
    pub readiness: ReadinessProbe,
    #[serde(default)]
    pub restart_policy: UnitRestartPolicy,
}

impl ProcUnitSpec {
    /// Validate unit identifier, program path, and regex syntax fail-closed (`CS-34`).
    pub fn validate(&self) -> Result<(), DaemonError> {
        validate_unit_id(&self.unit_id)?;
        if self.program.trim().is_empty() {
            return Err(DaemonError::InvalidArgument(
                "proc unit program must not be empty".to_owned(),
            ));
        }
        match &self.readiness {
            ReadinessProbe::None => {}
            ReadinessProbe::TcpPort { host, port, .. } => {
                validate_probe_tcp(host, *port)?;
            }
            ReadinessProbe::LogRegex { pattern, .. } => {
                let _compiled = compile_bounded_regex(pattern)?;
            }
            ReadinessProbe::Both {
                host,
                port,
                pattern,
                ..
            } => {
                validate_probe_tcp(host, *port)?;
                let _compiled = compile_bounded_regex(pattern)?;
            }
        }
        Ok(())
    }
}

/// Lifecycle state of a supervised process unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcUnitStatus {
    Starting,
    Ready,
    Restarting,
    Stopped,
    Failed,
}

impl ProcUnitStatus {
    /// Returns `true` when the unit is actively running or waiting to restart.
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Starting | Self::Ready | Self::Restarting)
    }
}

/// Immutable diagnostic snapshot of one supervised `proc` unit (served to `oms ps`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcUnitSnapshot {
    pub unit_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_label: Option<String>,
    pub program: String,
    pub status: ProcUnitStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub restart_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub ready: bool,
    pub started_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub log_bytes_written: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Bounded rotating log buffer maintaining an in-memory tail ring plus optional `0600` rotating
/// disk files (`output.log` and `output.previous.log`) capped strictly at `max_total_bytes`
/// (default [`MAX_UNIT_LOG_BYTES`] = 25 MiB, `CS-37`).
pub struct RotatingLogBuffer {
    max_file_bytes: usize,
    lines: VecDeque<String>,
    in_memory_bytes: usize,
    total_bytes_written: u64,
    log_dir: Option<PathBuf>,
    current_file: Option<File>,
    current_file_bytes: usize,
}

impl RotatingLogBuffer {
    /// Construct a rotating log buffer bounded at `max_total_bytes` across current + previous
    /// files (clamped to `2..=MAX_UNIT_LOG_BYTES`).
    pub fn new(log_dir: Option<PathBuf>, max_total_bytes: usize) -> Result<Self, DaemonError> {
        let clamped_total = max_total_bytes.clamp(2, MAX_UNIT_LOG_BYTES);
        let max_file_bytes = (clamped_total / 2).max(1);
        let current_file = match &log_dir {
            Some(dir) => {
                private::create_dir_all(dir).map_err(|error| {
                    DaemonError::Io(format!(
                        "failed to create private unit log directory `{}`: {error}",
                        dir.display()
                    ))
                })?;
                let active_path = dir.join("output.log");
                if std::fs::symlink_metadata(&active_path)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(DaemonError::Io(format!(
                        "refusing to write symlinked unit log `{}`",
                        active_path.display()
                    )));
                }
                let file = private::open_or_create_file(&active_path).map_err(|error| {
                    DaemonError::Io(format!(
                        "failed to open unit log `{}`: {error}",
                        active_path.display()
                    ))
                })?;
                private::restrict_existing(&active_path).map_err(|error| {
                    DaemonError::Io(format!(
                        "failed to enforce 0600 on unit log `{}`: {error}",
                        active_path.display()
                    ))
                })?;
                Some(file)
            }
            None => None,
        };
        Ok(Self {
            max_file_bytes,
            lines: VecDeque::new(),
            in_memory_bytes: 0,
            total_bytes_written: 0,
            log_dir,
            current_file,
            current_file_bytes: 0,
        })
    }

    /// Append one output line, rotating disk logs whenever `output.log` reaches half of the
    /// total 25 MiB budget so `output.log + output.previous.log <= max_total_bytes`.
    pub fn push_line(&mut self, raw_line: &str) {
        let line = truncate_utf8(raw_line, MAX_SINGLE_LOG_LINE_BYTES);
        let line_bytes_with_nl = line.len().saturating_add(1);
        self.total_bytes_written = self
            .total_bytes_written
            .saturating_add(u64::try_from(line_bytes_with_nl).unwrap_or(u64::MAX));

        while self.lines.len() >= MAX_IN_MEMORY_LOG_LINES
            || self.in_memory_bytes.saturating_add(line.len()) > MAX_IN_MEMORY_LOG_BYTES
        {
            let Some(evicted) = self.lines.pop_front() else {
                break;
            };
            self.in_memory_bytes = self.in_memory_bytes.saturating_sub(evicted.len());
        }
        self.in_memory_bytes = self.in_memory_bytes.saturating_add(line.len());
        self.lines.push_back(line.clone());

        if self.log_dir.is_some() {
            self.write_to_rotating_file(&line);
        }
    }

    fn write_to_rotating_file(&mut self, line: &str) {
        let write_len = line.len().saturating_add(1);
        if self.current_file_bytes.saturating_add(write_len) > self.max_file_bytes {
            self.rotate_disk_file();
        }
        if let Some(file) = self.current_file.as_mut() {
            if file.write_all(line.as_bytes()).is_ok() && file.write_all(b"\n").is_ok() {
                self.current_file_bytes = self.current_file_bytes.saturating_add(write_len);
            }
        }
    }

    fn rotate_disk_file(&mut self) {
        let Some(dir) = &self.log_dir else {
            return;
        };
        // Drop current handle before renaming (required on Windows!).
        self.current_file = None;
        let active = dir.join("output.log");
        let previous = dir.join("output.previous.log");
        let _removed = std::fs::remove_file(&previous);
        let _renamed = std::fs::rename(&active, &previous);
        if let Ok(file) = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&active)
        {
            let _restricted = private::restrict_existing(&active);
            self.current_file = Some(file);
            self.current_file_bytes = 0;
        }
    }

    /// Return up to `max_lines` (capped at [`MAX_LOG_QUERY_LINES`]) recent log lines, optionally
    /// filtered by a bounded regex `grep`.
    pub fn tail_lines(&self, max_lines: usize, grep: Option<&Regex>) -> Vec<String> {
        let limit = max_lines.clamp(1, MAX_LOG_QUERY_LINES);
        let mut matched: Vec<String> = self
            .lines
            .iter()
            .filter(|line| grep.is_none_or(|pattern| pattern.is_match(line)))
            .cloned()
            .collect();
        if matched.len() > limit {
            let start = matched.len().saturating_sub(limit);
            matched = matched.split_off(start);
        }
        matched
    }

    /// Total bytes written across the unit's lifetime (including rotated bytes).
    pub const fn total_bytes_written(&self) -> u64 {
        self.total_bytes_written
    }
}

struct UnitRuntimeState {
    snapshot: ProcUnitSnapshot,
    logs: RotatingLogBuffer,
    ready_regex_matched: bool,
    ready_port_matched: bool,
    stop_tx: watch::Sender<bool>,
    supervisor_task: Option<JoinHandle<()>>,
}

/// Daemon-owned supervisor for background `proc` units (`oms ps`).
pub struct ProcUnitSupervisor {
    units: Arc<Mutex<BTreeMap<String, Arc<Mutex<UnitRuntimeState>>>>>,
    default_log_root: Option<PathBuf>,
}

impl Default for ProcUnitSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcUnitSupervisor {
    /// Create an in-memory [`ProcUnitSupervisor`] (units use caller-provided `log_dir`, or memory-only).
    pub fn new() -> Self {
        Self {
            units: Arc::new(Mutex::new(BTreeMap::new())),
            default_log_root: None,
        }
    }

    /// Create a [`ProcUnitSupervisor`] persisting rotating unit logs under `default_log_root`.
    pub fn with_log_root(default_log_root: impl Into<PathBuf>) -> Self {
        Self {
            units: Arc::new(Mutex::new(BTreeMap::new())),
            default_log_root: Some(default_log_root.into()),
        }
    }

    fn lock_units(&self) -> MutexGuard<'_, BTreeMap<String, Arc<Mutex<UnitRuntimeState>>>> {
        self.units.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start and supervise a background `proc` unit according to `spec`.
    ///
    /// Fails closed if `unit_id` is already live or if [`MAX_SUPERVISED_UNITS`] would be exceeded.
    pub fn start_unit(&self, spec: ProcUnitSpec) -> Result<ProcUnitSnapshot, DaemonError> {
        spec.validate()?;

        let log_dir = spec.log_dir.clone().or_else(|| {
            self.default_log_root
                .as_ref()
                .map(|root| root.join(&spec.unit_id))
        });
        let logs = RotatingLogBuffer::new(log_dir, MAX_UNIT_LOG_BYTES)?;

        let now = now_unix_ms();
        let initial_ready = matches!(spec.readiness, ReadinessProbe::None);
        let initial_status = if initial_ready {
            ProcUnitStatus::Ready
        } else {
            ProcUnitStatus::Starting
        };
        let snapshot = ProcUnitSnapshot {
            unit_id: spec.unit_id.clone(),
            scope_label: spec.scope_label.clone(),
            program: spec.program.clone(),
            status: initial_status,
            pid: None,
            restart_count: 0,
            exit_code: None,
            ready: initial_ready,
            started_at_unix_ms: now,
            updated_at_unix_ms: now,
            log_bytes_written: 0,
            last_error: None,
        };

        let (stop_tx, stop_rx) = watch::channel(false);
        let state = Arc::new(Mutex::new(UnitRuntimeState {
            snapshot: snapshot.clone(),
            logs,
            ready_regex_matched: matches!(
                spec.readiness,
                ReadinessProbe::None | ReadinessProbe::TcpPort { .. }
            ),
            ready_port_matched: matches!(
                spec.readiness,
                ReadinessProbe::None | ReadinessProbe::LogRegex { .. }
            ),
            stop_tx,
            supervisor_task: None,
        }));

        {
            let mut units = self.lock_units();
            if let Some(existing) = units.get(&spec.unit_id) {
                let is_live = existing
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .snapshot
                    .status
                    .is_live();
                if is_live {
                    return Err(DaemonError::UnitConflict(format!(
                        "unit `{}` is already running",
                        spec.unit_id
                    )));
                }
            } else if units.len() >= MAX_SUPERVISED_UNITS {
                return Err(DaemonError::InvalidArgument(format!(
                    "supervised unit limit ({MAX_SUPERVISED_UNITS}) reached"
                )));
            }
            units.insert(spec.unit_id.clone(), Arc::clone(&state));
        }

        let task_state = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            supervise_unit_loop(spec, task_state, stop_rx).await;
        });
        state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .supervisor_task = Some(handle);

        Ok(snapshot)
    }

    /// List snapshots for all tracked supervised units in deterministic `unit_id ASC` order.
    pub fn list_units(&self) -> Vec<ProcUnitSnapshot> {
        let unit_handles: Vec<Arc<Mutex<UnitRuntimeState>>> =
            self.lock_units().values().cloned().collect();
        unit_handles
            .into_iter()
            .map(|entry| {
                entry
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .snapshot
                    .clone()
            })
            .collect()
    }

    /// Inspect a single unit's snapshot by `unit_id`.
    pub fn inspect_unit(&self, unit_id: &str) -> Option<ProcUnitSnapshot> {
        let entry = self.lock_units().get(unit_id).cloned()?;
        let snapshot = entry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .snapshot
            .clone();
        Some(snapshot)
    }

    /// Count units currently in a live state (`Starting`, `Ready`, or `Restarting`).
    pub fn live_unit_count(&self) -> usize {
        self.list_units()
            .into_iter()
            .filter(|snapshot| snapshot.status.is_live())
            .count()
    }

    /// Read up to `max_lines` recent log lines from `unit_id`, optionally filtered by a bounded
    /// regex `grep`.
    pub fn unit_logs(
        &self,
        unit_id: &str,
        max_lines: usize,
        grep: Option<&str>,
    ) -> Result<Vec<String>, DaemonError> {
        let compiled_grep = grep.map(compile_bounded_regex).transpose()?;
        let entry = self
            .lock_units()
            .get(unit_id)
            .cloned()
            .ok_or_else(|| DaemonError::UnitNotFound(unit_id.to_owned()))?;
        let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.logs.tail_lines(max_lines, compiled_grep.as_ref()))
    }

    /// Request graceful/forced termination of a supervised unit and wait for its supervisor task
    /// to settle.
    pub async fn stop_unit(&self, unit_id: &str) -> Result<ProcUnitSnapshot, DaemonError> {
        let entry = self
            .lock_units()
            .get(unit_id)
            .cloned()
            .ok_or_else(|| DaemonError::UnitNotFound(unit_id.to_owned()))?;
        let task_handle = {
            let mut guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
            let _sent = guard.stop_tx.send(true);
            guard.supervisor_task.take()
        };
        if let Some(handle) = task_handle {
            let _joined = handle.await;
        }
        let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.snapshot.clone())
    }

    /// Stop all supervised units cleanly (called on daemon shutdown).
    pub async fn stop_all(&self) {
        let ids: Vec<String> = self.lock_units().keys().cloned().collect();
        for unit_id in ids {
            let _stopped = self.stop_unit(&unit_id).await;
        }
    }
}

async fn supervise_unit_loop(
    spec: ProcUnitSpec,
    state: Arc<Mutex<UnitRuntimeState>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let compiled_ready_regex = match &spec.readiness {
        ReadinessProbe::LogRegex { pattern, .. } | ReadinessProbe::Both { pattern, .. } => {
            compile_bounded_regex(pattern).ok()
        }
        ReadinessProbe::None | ReadinessProbe::TcpPort { .. } => None,
    };
    let mut attempt: u32 = 0;

    loop {
        if *stop_rx.borrow() {
            mark_unit_stopped(&state, None);
            return;
        }

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args);
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        for (key, value) in &spec.env {
            cmd.env(key, value);
        }
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd.kill_on_drop(true);

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(error) => {
                let message = format!("failed to spawn `{}`: {error}", spec.program);
                if let Some(delay_ms) = spec.restart_policy.backoff_delay_ms(attempt, None) {
                    attempt = attempt.saturating_add(1);
                    mark_unit_restarting(&state, attempt, None, Some(message));
                    if wait_backoff_or_stop(&mut stop_rx, Duration::from_millis(delay_ms)).await {
                        mark_unit_stopped(&state, None);
                        return;
                    }
                    continue;
                }
                mark_unit_failed(&state, None, message);
                return;
            }
        };

        let child_pid = child.id();
        {
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.snapshot.pid = child_pid;
            guard.snapshot.updated_at_unix_ms = now_unix_ms();
            guard.ready_regex_matched = matches!(
                spec.readiness,
                ReadinessProbe::None | ReadinessProbe::TcpPort { .. }
            );
            guard.ready_port_matched = matches!(
                spec.readiness,
                ReadinessProbe::None | ReadinessProbe::LogRegex { .. }
            );
            guard.snapshot.ready = guard.ready_regex_matched && guard.ready_port_matched;
            guard.snapshot.status = if guard.snapshot.ready {
                ProcUnitStatus::Ready
            } else {
                ProcUnitStatus::Starting
            };
        }

        let stdout_task = child.stdout.take().map(|stdout| {
            spawn_log_reader(stdout, Arc::clone(&state), compiled_ready_regex.clone())
        });
        let stderr_task = child.stderr.take().map(|stderr| {
            spawn_log_reader(stderr, Arc::clone(&state), compiled_ready_regex.clone())
        });

        let tcp_probe_task = match &spec.readiness {
            ReadinessProbe::TcpPort {
                host,
                port,
                timeout_ms,
            }
            | ReadinessProbe::Both {
                host,
                port,
                timeout_ms,
                ..
            } => Some(spawn_tcp_probe(
                host.clone(),
                *port,
                Duration::from_millis(*timeout_ms),
                Arc::clone(&state),
                stop_rx.clone(),
            )),
            ReadinessProbe::None | ReadinessProbe::LogRegex { .. } => None,
        };

        let exit_status = tokio::select! {
            biased;
            () = wait_stop_signal(&mut stop_rx) => {
                let _killed = child.kill().await;
                let status = child.wait().await.ok();
                if let Some(probe) = tcp_probe_task {
                    probe.abort();
                }
                if let Some(task) = stdout_task {
                    let _done = task.await;
                }
                if let Some(task) = stderr_task {
                    let _done = task.await;
                }
                mark_unit_stopped(&state, status.and_then(|st| st.code()));
                return;
            }
            waited = child.wait() => waited.ok(),
        };

        if let Some(probe) = tcp_probe_task {
            probe.abort();
        }
        if let Some(task) = stdout_task {
            let _done = task.await;
        }
        if let Some(task) = stderr_task {
            let _done = task.await;
        }

        let exit_code = exit_status.and_then(|status| status.code());
        if *stop_rx.borrow() {
            mark_unit_stopped(&state, exit_code);
            return;
        }

        if let Some(delay_ms) = spec.restart_policy.backoff_delay_ms(attempt, exit_code) {
            attempt = attempt.saturating_add(1);
            mark_unit_restarting(&state, attempt, exit_code, None);
            if wait_backoff_or_stop(&mut stop_rx, Duration::from_millis(delay_ms)).await {
                mark_unit_stopped(&state, exit_code);
                return;
            }
            continue;
        }

        if exit_code == Some(0) {
            mark_unit_stopped(&state, exit_code);
        } else {
            mark_unit_failed(
                &state,
                exit_code,
                format!("process exited with code {exit_code:?}"),
            );
        }
        return;
    }
}

fn spawn_log_reader<R>(
    reader: R,
    state: Arc<Mutex<UnitRuntimeState>>,
    ready_regex: Option<Regex>,
) -> JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.logs.push_line(&line);
            guard.snapshot.log_bytes_written = guard.logs.total_bytes_written();
            guard.snapshot.updated_at_unix_ms = now_unix_ms();
            if let Some(pattern) = &ready_regex {
                if !guard.ready_regex_matched && pattern.is_match(&line) {
                    guard.ready_regex_matched = true;
                    if guard.ready_port_matched {
                        guard.snapshot.ready = true;
                        if guard.snapshot.status == ProcUnitStatus::Starting {
                            guard.snapshot.status = ProcUnitStatus::Ready;
                        }
                    }
                }
            }
        }
    })
}

fn spawn_tcp_probe(
    host: String,
    port: u16,
    probe_timeout: Duration,
    state: Arc<Mutex<UnitRuntimeState>>,
    mut stop_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let deadline = Instant::now()
            .checked_add(probe_timeout)
            .unwrap_or_else(Instant::now);
        let addr = format!("{host}:{port}");
        while Instant::now() < deadline {
            if *stop_rx.borrow() {
                return;
            }
            if let Ok(Ok(_stream)) =
                timeout(Duration::from_millis(200), TcpStream::connect(&addr)).await
            {
                let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.ready_port_matched = true;
                guard.snapshot.updated_at_unix_ms = now_unix_ms();
                if guard.ready_regex_matched {
                    guard.snapshot.ready = true;
                    if guard.snapshot.status == ProcUnitStatus::Starting {
                        guard.snapshot.status = ProcUnitStatus::Ready;
                    }
                }
                return;
            }
            tokio::select! {
                biased;
                () = wait_stop_signal(&mut stop_rx) => return,
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    })
}

async fn wait_stop_signal(stop_rx: &mut watch::Receiver<bool>) {
    loop {
        if *stop_rx.borrow_and_update() {
            return;
        }
        if stop_rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_backoff_or_stop(stop_rx: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        biased;
        () = wait_stop_signal(stop_rx) => true,
        () = tokio::time::sleep(delay) => false,
    }
}

fn mark_unit_restarting(
    state: &Arc<Mutex<UnitRuntimeState>>,
    restart_count: u32,
    exit_code: Option<i32>,
    last_error: Option<String>,
) {
    let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
    guard.snapshot.status = ProcUnitStatus::Restarting;
    guard.snapshot.pid = None;
    guard.snapshot.ready = false;
    guard.snapshot.restart_count = restart_count;
    guard.snapshot.exit_code = exit_code;
    guard.snapshot.last_error = last_error;
    guard.snapshot.updated_at_unix_ms = now_unix_ms();
}

fn mark_unit_stopped(state: &Arc<Mutex<UnitRuntimeState>>, exit_code: Option<i32>) {
    let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
    guard.snapshot.status = ProcUnitStatus::Stopped;
    guard.snapshot.pid = None;
    guard.snapshot.exit_code = exit_code;
    guard.snapshot.updated_at_unix_ms = now_unix_ms();
}

fn mark_unit_failed(state: &Arc<Mutex<UnitRuntimeState>>, exit_code: Option<i32>, reason: String) {
    let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
    guard.snapshot.status = ProcUnitStatus::Failed;
    guard.snapshot.pid = None;
    guard.snapshot.ready = false;
    guard.snapshot.exit_code = exit_code;
    guard.snapshot.last_error = Some(reason);
    guard.snapshot.updated_at_unix_ms = now_unix_ms();
}

fn validate_unit_id(unit_id: &str) -> Result<(), DaemonError> {
    if unit_id.is_empty() || unit_id.len() > MAX_UNIT_ID_LEN {
        return Err(DaemonError::InvalidArgument(format!(
            "unit_id must be 1..={MAX_UNIT_ID_LEN} bytes"
        )));
    }
    let Some(first) = unit_id.bytes().next() else {
        return Err(DaemonError::InvalidArgument(
            "unit_id must not be empty".to_owned(),
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(DaemonError::InvalidArgument(format!(
            "unit_id `{unit_id}` must start with an ASCII letter or digit"
        )));
    }
    if !unit_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(DaemonError::InvalidArgument(format!(
            "unit_id `{unit_id}` contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_probe_tcp(host: &str, port: u16) -> Result<(), DaemonError> {
    if host.trim().is_empty() || host.chars().any(char::is_whitespace) {
        return Err(DaemonError::InvalidArgument(format!(
            "invalid readiness probe TCP host `{host}`"
        )));
    }
    if port == 0 {
        return Err(DaemonError::InvalidArgument(
            "readiness probe TCP port must be >= 1".to_owned(),
        ));
    }
    Ok(())
}

fn compile_bounded_regex(pattern: &str) -> Result<Regex, DaemonError> {
    if pattern.is_empty() {
        return Err(DaemonError::InvalidArgument(
            "regex pattern must not be empty".to_owned(),
        ));
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE_BYTES)
        .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
        .build()
        .map_err(|error| {
            DaemonError::InvalidArgument(format!("invalid regex `{pattern}`: {error}"))
        })
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let cut = input.floor_char_boundary(max_bytes);
    input.get(..cut).unwrap_or_default().to_owned()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
