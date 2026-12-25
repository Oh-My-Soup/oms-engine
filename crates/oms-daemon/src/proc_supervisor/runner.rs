//! Supervised child process runner, clean environment launcher, bounded non-UTF-8-tolerant log
//! drain, and readiness probing with timeout enforcement.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use oms_confinement::{CHILD_LOCALE, StdioConfig, default_search_path, spawn_clean_env};
use regex::Regex;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::TcpStream,
    sync::watch,
    task::JoinHandle,
    time::timeout,
};

use crate::{
    error::DaemonError,
    proc_supervisor::{
        MAX_READINESS_PROBE_TIMEOUT_MS, MAX_SINGLE_LOG_LINE_BYTES, ProcUnitSpec, ProcUnitStatus,
        ReadinessProbe, UnitRuntimeState, compile_bounded_regex, now_unix_ms,
    },
};

/// Maximum time to drain remaining stdout/stderr bytes after a child process tree exits or is
/// killed before aborting stuck reader tasks (for example if a grandchild left the process group).
const LOG_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Chunk size used by the bounded log reader.
const LOG_READ_CHUNK_BYTES: usize = 4_096;

/// Validated loopback TCP target for readiness probes (no DNS SSRF, supports bare IPv6).
#[derive(Debug, Clone)]
pub(crate) enum LoopbackTcpTarget {
    Localhost(u16),
    Address(SocketAddr),
}

impl LoopbackTcpTarget {
    pub(crate) fn parse(host: &str, port: u16) -> Result<Self, DaemonError> {
        let trimmed = host.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            return Err(DaemonError::InvalidArgument(format!(
                "invalid readiness probe TCP host `{host}`"
            )));
        }
        if port == 0 {
            return Err(DaemonError::InvalidArgument(
                "readiness probe TCP port must be >= 1".to_owned(),
            ));
        }
        if trimmed.eq_ignore_ascii_case("localhost") {
            return Ok(Self::Localhost(port));
        }

        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(trimmed);
        let ip: IpAddr = unbracketed.parse().map_err(|_err| {
            DaemonError::InvalidArgument(format!(
                "readiness probe TCP host `{host}` must be `localhost` or a loopback IP address"
            ))
        })?;
        if !ip.is_loopback() {
            return Err(DaemonError::InvalidArgument(format!(
                "readiness probe TCP host `{host}` must be a loopback address"
            )));
        }
        Ok(Self::Address(SocketAddr::new(ip, port)))
    }

    async fn connect(&self) -> std::io::Result<TcpStream> {
        match self {
            Self::Address(addr) => TcpStream::connect(*addr).await,
            Self::Localhost(port) => {
                let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port);
                match TcpStream::connect(v4).await {
                    Ok(stream) => Ok(stream),
                    Err(v4_err) => {
                        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), *port);
                        TcpStream::connect(v6).await.map_err(|_| v4_err)
                    }
                }
            }
        }
    }
}

struct DoneSignalGuard(watch::Sender<bool>);

impl Drop for DoneSignalGuard {
    fn drop(&mut self) {
        let _sent = self.0.send(true);
    }
}

enum RunEvent {
    Stopped,
    ReadinessTimedOut(u64),
    Exited(Option<i32>),
}

fn build_child_env(spec: &ProcUnitSpec) -> Vec<(String, String)> {
    let mut env = Vec::with_capacity(spec.env.len().saturating_add(2));
    let has_path = spec.env.keys().any(|key| key.eq_ignore_ascii_case("PATH"));
    if !has_path {
        env.push(("PATH".to_owned(), default_search_path()));
    }
    let has_lang = spec.env.keys().any(|key| key.eq_ignore_ascii_case("LANG"));
    if !has_lang {
        env.push(("LANG".to_owned(), CHILD_LOCALE.to_owned()));
    }
    for (key, value) in &spec.env {
        env.push((key.clone(), value.clone()));
    }
    env
}

pub(crate) async fn supervise_unit_loop(
    spec: ProcUnitSpec,
    state: Arc<Mutex<UnitRuntimeState>>,
    mut stop_rx: watch::Receiver<bool>,
    done_tx: watch::Sender<bool>,
) {
    let _done_guard = DoneSignalGuard(done_tx);

    let compiled_ready_regex = match &spec.readiness {
        ReadinessProbe::LogRegex { pattern, .. } | ReadinessProbe::Both { pattern, .. } => {
            compile_bounded_regex(pattern).ok()
        }
        ReadinessProbe::None | ReadinessProbe::TcpPort { .. } => None,
    };
    let probe_target = match &spec.readiness {
        ReadinessProbe::TcpPort { host, port, .. } | ReadinessProbe::Both { host, port, .. } => {
            LoopbackTcpTarget::parse(host, *port).ok()
        }
        ReadinessProbe::None | ReadinessProbe::LogRegex { .. } => None,
    };
    let probe_timeout_ms = match &spec.readiness {
        ReadinessProbe::None => None,
        ReadinessProbe::TcpPort { timeout_ms, .. }
        | ReadinessProbe::LogRegex { timeout_ms, .. }
        | ReadinessProbe::Both { timeout_ms, .. } => {
            Some((*timeout_ms).clamp(1, MAX_READINESS_PROBE_TIMEOUT_MS))
        }
    };
    let child_env = build_child_env(&spec);
    let mut attempt: u32 = 0;

    loop {
        if *stop_rx.borrow() {
            mark_unit_stopped(&state, None);
            return;
        }

        let mut tree = match spawn_clean_env(
            Path::new(&spec.program),
            &spec.args,
            spec.cwd.as_deref(),
            &child_env,
            StdioConfig::NullStdinPipedOutputs,
        ) {
            Ok(tree) => tree,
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

        let child_pid = tree.id();
        let initial_ready = matches!(spec.readiness, ReadinessProbe::None);
        let (ready_tx, ready_rx) = watch::channel(initial_ready);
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

        let stdout_task = tree.take_stdout().map(|stdout| {
            spawn_log_reader(
                stdout,
                Arc::clone(&state),
                compiled_ready_regex.clone(),
                ready_tx.clone(),
            )
        });
        let stderr_task = tree.take_stderr().map(|stderr| {
            spawn_log_reader(
                stderr,
                Arc::clone(&state),
                compiled_ready_regex.clone(),
                ready_tx.clone(),
            )
        });

        let tcp_probe_task = match (&probe_target, probe_timeout_ms) {
            (Some(target), Some(timeout_ms)) => Some(spawn_tcp_probe(
                target.clone(),
                Duration::from_millis(timeout_ms),
                Arc::clone(&state),
                stop_rx.clone(),
                ready_tx.clone(),
            )),
            _ => None,
        };

        #[cfg(unix)]
        let event = tokio::select! {
            biased;
            () = wait_stop_signal(&mut stop_rx) => RunEvent::Stopped,
            () = wait_readiness_deadline(probe_timeout_ms, ready_rx) => {
                RunEvent::ReadinessTimedOut(probe_timeout_ms.unwrap_or(0))
            }
            waited = tree.wait() => {
                RunEvent::Exited(waited.ok().and_then(|status| status.code()))
            }
        };

        #[cfg(windows)]
        let event = tokio::select! {
            biased;
            () = wait_stop_signal(&mut stop_rx) => RunEvent::Stopped,
            () = wait_readiness_deadline(probe_timeout_ms, ready_rx) => {
                RunEvent::ReadinessTimedOut(probe_timeout_ms.unwrap_or(0))
            }
            () = wait_leader_exit_windows(child_pid) => {
                // Terminate the Job Object BEFORE reaping the leader so any surviving
                // grandchildren are killed while GetExitCodeProcess still reports the leader's
                // true exit code.
                let code = tree.kill().await.ok().and_then(|status| status.code());
                RunEvent::Exited(code)
            }
        };

        #[cfg(not(any(unix, windows)))]
        let event = tokio::select! {
            biased;
            () = wait_stop_signal(&mut stop_rx) => RunEvent::Stopped,
            () = wait_readiness_deadline(probe_timeout_ms, ready_rx) => {
                RunEvent::ReadinessTimedOut(probe_timeout_ms.unwrap_or(0))
            }
            waited = tree.wait() => {
                RunEvent::Exited(waited.ok().and_then(|status| status.code()))
            }
        };

        if let Some(probe) = tcp_probe_task {
            probe.abort();
        }

        match event {
            RunEvent::Stopped => {
                let status = tree.kill().await.ok();
                drain_or_abort_readers(stdout_task, stderr_task).await;
                mark_unit_stopped(&state, status.and_then(|st| st.code()));
                return;
            }
            RunEvent::ReadinessTimedOut(timeout_ms) => {
                let status = tree.kill().await.ok();
                drain_or_abort_readers(stdout_task, stderr_task).await;
                let exit_code = status.and_then(|st| st.code());
                let reason = format!("readiness probe timed out after {timeout_ms}ms");
                if *stop_rx.borrow() {
                    mark_unit_stopped(&state, exit_code);
                    return;
                }
                if let Some(delay_ms) = spec.restart_policy.backoff_delay_ms(attempt, None) {
                    attempt = attempt.saturating_add(1);
                    mark_unit_restarting(&state, attempt, exit_code, Some(reason));
                    if wait_backoff_or_stop(&mut stop_rx, Duration::from_millis(delay_ms)).await {
                        mark_unit_stopped(&state, exit_code);
                        return;
                    }
                    continue;
                }
                mark_unit_failed(&state, exit_code, reason);
                return;
            }
            RunEvent::Exited(exit_code) => {
                // Kill any grandchildren that outlived the exited unit leader before draining
                // pipes so orphaned background helpers cannot linger or block log EOF.
                #[cfg(unix)]
                if let Some(pid) = child_pid {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup of any surviving grandchildren in the exited process group"
                    )]
                    let _ = oms_confinement::kill_process_group(pid);
                }
                drain_or_abort_readers(stdout_task, stderr_task).await;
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
    }
}

async fn drain_or_abort_readers(
    stdout_task: Option<JoinHandle<()>>,
    stderr_task: Option<JoinHandle<()>>,
) {
    for mut task in [stdout_task, stderr_task].into_iter().flatten() {
        if timeout(LOG_DRAIN_GRACE, &mut task).await.is_err() {
            task.abort();
            let _joined = task.await;
        }
    }
}

async fn wait_readiness_deadline(timeout_ms: Option<u64>, mut ready_rx: watch::Receiver<bool>) {
    let Some(ms) = timeout_ms else {
        std::future::pending::<()>().await;
        return;
    };
    if *ready_rx.borrow() {
        std::future::pending::<()>().await;
        return;
    }
    let sleep = tokio::time::sleep(Duration::from_millis(ms));
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            biased;
            changed = ready_rx.changed() => {
                if changed.is_err() || *ready_rx.borrow() {
                    std::future::pending::<()>().await;
                    return;
                }
            }
            () = &mut sleep => {
                if *ready_rx.borrow() {
                    std::future::pending::<()>().await;
                }
                return;
            }
        }
    }
}

fn spawn_log_reader<R>(
    mut reader: R,
    state: Arc<Mutex<UnitRuntimeState>>,
    ready_regex: Option<Regex>,
    ready_tx: watch::Sender<bool>,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut chunk = [0u8; LOG_READ_CHUNK_BYTES];
        let mut line_buf: Vec<u8> = Vec::with_capacity(256);
        let mut discarding_overlong = false;

        loop {
            let bytes_read = match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            let Some(slice) = chunk.get(..bytes_read) else {
                break;
            };
            for &byte in slice {
                if byte == b'\n' {
                    if line_buf.last() == Some(&b'\r') {
                        line_buf.pop();
                    }
                    let line = String::from_utf8_lossy(&line_buf);
                    record_log_line(&state, &line, ready_regex.as_ref(), &ready_tx);
                    line_buf.clear();
                    discarding_overlong = false;
                } else if !discarding_overlong {
                    if line_buf.len() < MAX_SINGLE_LOG_LINE_BYTES {
                        line_buf.push(byte);
                    } else {
                        discarding_overlong = true;
                    }
                }
            }
        }

        if !line_buf.is_empty() {
            if line_buf.last() == Some(&b'\r') {
                line_buf.pop();
            }
            let line = String::from_utf8_lossy(&line_buf);
            record_log_line(&state, &line, ready_regex.as_ref(), &ready_tx);
        }
    })
}

fn record_log_line(
    state: &Arc<Mutex<UnitRuntimeState>>,
    line: &str,
    ready_regex: Option<&Regex>,
    ready_tx: &watch::Sender<bool>,
) {
    let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
    if let Err(error) = guard.logs.try_push_line(line) {
        if guard.snapshot.last_error.is_none() {
            guard.snapshot.last_error = Some(error.to_string());
        }
    }
    guard.snapshot.log_bytes_written = guard.logs.total_bytes_written();
    guard.snapshot.updated_at_unix_ms = now_unix_ms();
    if let Some(pattern) = ready_regex {
        if !guard.ready_regex_matched && pattern.is_match(line) {
            guard.ready_regex_matched = true;
            if guard.ready_port_matched {
                guard.snapshot.ready = true;
                if guard.snapshot.status == ProcUnitStatus::Starting {
                    guard.snapshot.status = ProcUnitStatus::Ready;
                }
                let _sent = ready_tx.send(true);
            }
        }
    }
}

fn spawn_tcp_probe(
    target: LoopbackTcpTarget,
    probe_timeout: Duration,
    state: Arc<Mutex<UnitRuntimeState>>,
    mut stop_rx: watch::Receiver<bool>,
    ready_tx: watch::Sender<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let started = Instant::now();
        while started.elapsed() < probe_timeout {
            if *stop_rx.borrow() {
                return;
            }
            if let Ok(Ok(_stream)) = timeout(Duration::from_millis(200), target.connect()).await {
                let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.ready_port_matched = true;
                guard.snapshot.updated_at_unix_ms = now_unix_ms();
                if guard.ready_regex_matched {
                    guard.snapshot.ready = true;
                    if guard.snapshot.status == ProcUnitStatus::Starting {
                        guard.snapshot.status = ProcUnitStatus::Ready;
                    }
                    let _sent = ready_tx.send(true);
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

#[cfg(windows)]
async fn wait_leader_exit_windows(child_pid: Option<u32>) {
    let Some(pid) = child_pid else {
        return;
    };
    while oms_confinement::process_is_running(pid) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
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
    guard.snapshot.ready = false;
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
