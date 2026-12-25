//! Supervised background `proc` unit manager (`ProcUnitSupervisor`).
//!
//! Manages named background processes on behalf of `oms ps` and agent workflows with:
//! - Strictly bounded 25 MiB rotating log buffer + optional `0600` rotating disk files (`CS-37`)
//! - Clean-environment child launches in process groups / Windows Job Objects
//! - Loopback TCP-port and bounded-regex log-line readiness probes with timeout enforcement
//! - Bounded exponential restart backoff (`CS-36`, `CS-37`)
//! - Clean `list_units` / `inspect_unit` / `unit_logs` / `stop_unit` lifecycle controls

pub(crate) mod log_buffer;
mod runner;

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{sync::watch, task::JoinHandle};

pub use self::log_buffer::RotatingLogBuffer;
use self::runner::{LoopbackTcpTarget, supervise_unit_loop};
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

/// Hard upper bound on readiness probe timeouts (1 hour, `CS-36`/`CS-37`).
pub const MAX_READINESS_PROBE_TIMEOUT_MS: u64 = 3_600_000;

/// Maximum byte length of a supervised `unit_id`.
pub const MAX_UNIT_ID_LEN: usize = 64;

/// Readiness probe gating transition from [`ProcUnitStatus::Starting`] to [`ProcUnitStatus::Ready`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadinessProbe {
    /// Unit is considered ready immediately after spawn succeeds.
    #[default]
    None,
    /// Poll a local loopback TCP `host:port` until a connection succeeds or `timeout_ms` elapses.
    TcpPort {
        host: String,
        port: u16,
        timeout_ms: u64,
    },
    /// Watch stdout/stderr lines until `pattern` matches or `timeout_ms` elapses.
    LogRegex { pattern: String, timeout_ms: u64 },
    /// Require BOTH a matching log line AND a connectable loopback TCP port before `timeout_ms`.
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
    /// Validate unit identifier, program path, loopback TCP target, probe timeout, and regex
    /// syntax fail-closed (`CS-34`).
    pub fn validate(&self) -> Result<(), DaemonError> {
        validate_unit_id(&self.unit_id)?;
        if self.program.trim().is_empty() {
            return Err(DaemonError::InvalidArgument(
                "proc unit program must not be empty".to_owned(),
            ));
        }
        match &self.readiness {
            ReadinessProbe::None => {}
            ReadinessProbe::TcpPort {
                host,
                port,
                timeout_ms,
            } => {
                validate_probe_timeout(*timeout_ms)?;
                let _target = LoopbackTcpTarget::parse(host, *port)?;
            }
            ReadinessProbe::LogRegex {
                pattern,
                timeout_ms,
            } => {
                validate_probe_timeout(*timeout_ms)?;
                let _compiled = compile_bounded_regex(pattern)?;
            }
            ReadinessProbe::Both {
                host,
                port,
                pattern,
                timeout_ms,
            } => {
                validate_probe_timeout(*timeout_ms)?;
                let _target = LoopbackTcpTarget::parse(host, *port)?;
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

pub(crate) struct UnitRuntimeState {
    pub(crate) snapshot: ProcUnitSnapshot,
    pub(crate) logs: RotatingLogBuffer,
    pub(crate) ready_regex_matched: bool,
    pub(crate) ready_port_matched: bool,
    stop_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
    supervisor_task: Option<JoinHandle<()>>,
}

impl UnitRuntimeState {
    fn is_active_or_unsettled(&self) -> bool {
        self.snapshot.status.is_live() || !*self.done_rx.borrow()
    }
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
    /// Fails closed if `unit_id` is already live/unsettled, if `spec.log_dir` tries to override
    /// a configured `default_log_root`, or if [`MAX_SUPERVISED_UNITS`] live units are running.
    pub fn start_unit(&self, spec: ProcUnitSpec) -> Result<ProcUnitSnapshot, DaemonError> {
        self.start_unit_checked(spec, true)
    }

    /// Start a supervised unit on behalf of an IPC client.
    ///
    /// Strictly refuses caller-supplied `spec.log_dir` overrides over IPC (`CS-34`).
    pub(crate) fn start_unit_ipc(
        &self,
        spec: ProcUnitSpec,
    ) -> Result<ProcUnitSnapshot, DaemonError> {
        self.start_unit_checked(spec, false)
    }

    fn start_unit_checked(
        &self,
        spec: ProcUnitSpec,
        allow_custom_log_dir: bool,
    ) -> Result<ProcUnitSnapshot, DaemonError> {
        spec.validate()?;

        if spec.log_dir.is_some() && (!allow_custom_log_dir || self.default_log_root.is_some()) {
            return Err(DaemonError::InvalidArgument(
                "custom spec.log_dir override is not permitted".to_owned(),
            ));
        }

        // Perform conflict checks and completed-unit eviction BEFORE mutating disk or spawning.
        let mut units = self.lock_units();
        if let Some(existing) = units.get(&spec.unit_id) {
            let active = existing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_active_or_unsettled();
            if active {
                return Err(DaemonError::UnitConflict(format!(
                    "unit `{}` is already running",
                    spec.unit_id
                )));
            }
        } else if units.len() >= MAX_SUPERVISED_UNITS {
            evict_oldest_completed_units(&mut units, MAX_SUPERVISED_UNITS.saturating_sub(1));
            if units.len() >= MAX_SUPERVISED_UNITS {
                return Err(DaemonError::InvalidArgument(format!(
                    "supervised unit limit ({MAX_SUPERVISED_UNITS}) reached"
                )));
            }
        }

        let log_dir = spec.log_dir.clone().or_else(|| {
            self.default_log_root
                .as_ref()
                .map(|root| root.join(unit_log_dir_name(&spec.unit_id)))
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
        let (done_tx, done_rx) = watch::channel(false);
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
            done_rx,
            supervisor_task: None,
        }));

        // Populate `supervisor_task` before making the unit visible in `units` so a concurrent
        // `stop_unit` can never observe a missing task handle.
        let unit_id = spec.unit_id.clone();
        let task_state = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            supervise_unit_loop(spec, task_state, stop_rx, done_tx).await;
        });
        state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .supervisor_task = Some(handle);
        units.insert(unit_id, state);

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

    /// Request termination of a supervised unit's entire process tree and wait until its
    /// supervisor task settles.
    pub async fn stop_unit(&self, unit_id: &str) -> Result<ProcUnitSnapshot, DaemonError> {
        let entry = self
            .lock_units()
            .get(unit_id)
            .cloned()
            .ok_or_else(|| DaemonError::UnitNotFound(unit_id.to_owned()))?;
        let (task_handle, mut done_rx) = {
            let mut guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
            let _sent = guard.stop_tx.send(true);
            (guard.supervisor_task.take(), guard.done_rx.clone())
        };
        if let Some(handle) = task_handle {
            let _joined = handle.await;
        }
        // Even if another caller took `supervisor_task`, wait until the supervisor exits cleanly.
        while !*done_rx.borrow_and_update() {
            if done_rx.changed().await.is_err() {
                break;
            }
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

fn evict_oldest_completed_units(
    units: &mut BTreeMap<String, Arc<Mutex<UnitRuntimeState>>>,
    target_max_len: usize,
) {
    if units.len() <= target_max_len {
        return;
    }
    let mut completed: Vec<(u64, String)> = units
        .iter()
        .filter_map(|(id, entry)| {
            let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.is_active_or_unsettled() {
                None
            } else {
                Some((guard.snapshot.updated_at_unix_ms, id.clone()))
            }
        })
        .collect();
    completed.sort_unstable();
    let to_remove = units.len().saturating_sub(target_max_len);
    for (_, unit_id) in completed.into_iter().take(to_remove) {
        units.remove(&unit_id);
    }
}

/// Compute a deterministic, case-insensitive-filesystem-safe log directory name for `unit_id`.
///
/// Pure lowercase non-reserved IDs map to themselves (`"api"` -> `"api"`). Any ID containing
/// uppercase ASCII, a trailing dot, or a Windows reserved device name receives a `+<sha256_prefix>`
/// suffix (`+` is disallowed in `unit_id`, so distinct-case units such as `"Api"` and `"api"` can
/// never collide on APFS or NTFS); Windows reserved stems before `.` (such as `"con.api"` or
/// `"NUL"`) are additionally prefixed with `u-` so the resulting directory name never begins with
/// a reserved device stem.
pub(crate) fn unit_log_dir_name(unit_id: &str) -> String {
    let has_uppercase = unit_id.bytes().any(|byte| byte.is_ascii_uppercase());
    let ends_with_dot = unit_id.ends_with('.');
    let stem = unit_id.split('.').next().unwrap_or(unit_id);
    let is_windows_reserved = matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    );
    if !has_uppercase && !ends_with_dot && !is_windows_reserved {
        return unit_id.to_owned();
    }
    let digest = Sha256::digest(unit_id.as_bytes());
    let mut suffix = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        let _written = write!(suffix, "{byte:02x}");
    }
    let lower_trimmed = unit_id.to_ascii_lowercase();
    let safe_prefix = lower_trimmed.trim_end_matches('.');
    if is_windows_reserved {
        format!("u-{safe_prefix}+{suffix}")
    } else {
        format!("{safe_prefix}+{suffix}")
    }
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

fn validate_probe_timeout(timeout_ms: u64) -> Result<(), DaemonError> {
    if timeout_ms == 0 || timeout_ms > MAX_READINESS_PROBE_TIMEOUT_MS {
        return Err(DaemonError::InvalidArgument(format!(
            "readiness probe timeout_ms must be in 1..={MAX_READINESS_PROBE_TIMEOUT_MS}"
        )));
    }
    Ok(())
}

pub(crate) fn compile_bounded_regex(pattern: &str) -> Result<Regex, DaemonError> {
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

pub(crate) fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let cut = input.floor_char_boundary(max_bytes);
    input.get(..cut).unwrap_or_default().to_owned()
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::unit_log_dir_name;

    #[test]
    fn unit_log_dir_name_isolates_mixed_case_trailing_dots_and_windows_reserved_stems() {
        assert_eq!(unit_log_dir_name("api"), "api");

        let upper_api = unit_log_dir_name("Api");
        let all_caps_api = unit_log_dir_name("API");
        assert_ne!(upper_api.to_ascii_lowercase(), "api");
        assert_ne!(
            upper_api.to_ascii_lowercase(),
            all_caps_api.to_ascii_lowercase()
        );

        let trailing_dot = unit_log_dir_name("foo.");
        assert!(!trailing_dot.ends_with('.'));
        assert!(trailing_dot.starts_with("foo+"));

        for reserved in ["con.api", "nul.log", "COM1.svc", "NUL", "lpt9.txt"] {
            let mapped = unit_log_dir_name(reserved);
            assert!(
                mapped.starts_with("u-"),
                "reserved unit_id `{reserved}` must be prefixed to avoid Windows device stems: {mapped}"
            );
            let mapped_stem = mapped.split('.').next().unwrap_or(&mapped);
            assert!(
                !matches!(
                    mapped_stem.to_ascii_lowercase().as_str(),
                    "con"
                        | "prn"
                        | "aux"
                        | "nul"
                        | "com1"
                        | "com2"
                        | "com3"
                        | "com4"
                        | "com5"
                        | "com6"
                        | "com7"
                        | "com8"
                        | "com9"
                        | "lpt1"
                        | "lpt2"
                        | "lpt3"
                        | "lpt4"
                        | "lpt5"
                        | "lpt6"
                        | "lpt7"
                        | "lpt8"
                        | "lpt9"
                ),
                "mapped directory `{mapped}` for `{reserved}` still has a Windows reserved stem"
            );
        }
    }
}
