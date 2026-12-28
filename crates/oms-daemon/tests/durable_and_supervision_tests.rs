//! Integration tests covering durable lease and mutex persistence, pluggable OAuth refresh
//! routing, single-instance advisory lockfiles, detached auto-spawn builder, idle exit controller,
//! supervised `proc` units, cross-session named mutexes, and transcript metadata indexing.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

#[cfg(unix)]
use std::time::Instant;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{ContentDigest, EngineId, LeaseEpoch, SessionId};
use oms_daemon::{
    AuthBrokerService, AuthSnapshotResponse, CredentialRefresher, DaemonAutoSpawnBuilder,
    DaemonClient, DaemonError, DaemonLockFile, DaemonServer, DaemonServices, DaemonStateStore,
    IdleExitController, LeaseHolder, MAX_ACTIVE_MUTEXES, MAX_STORED_CREDENTIALS,
    MAX_TRANSCRIPT_TITLE_BYTES, MoveState, MutexRegistry, ProcUnitSpec, ProviderRefresherRouter,
    ReadinessProbe, RefreshOutcome, RefreshRequest, RefreshedTokenResult, RotatingLogBuffer,
    StoredCredentialInput, TranscriptBroker, TranscriptIndexEntry, UnitRestartPolicy,
    daemon_socket_path_in, resolve_daemon_dir,
};
#[cfg(unix)]
use oms_daemon::{ProcUnitStatus, ProcUnitSupervisor};
use serde_json::json;
#[cfg(unix)]
use tokio::net::TcpListener;
use tokio::sync::Notify;

fn sample_holder(engine: u64, pid: u32) -> LeaseHolder {
    LeaseHolder {
        engine_id: EngineId::new(engine),
        pid,
        started_at_unix_ms: 1_700_000_000_000,
    }
}

struct StubOAuthRefresher {
    outcome: RefreshOutcome,
}

#[async_trait]
impl CredentialRefresher for StubOAuthRefresher {
    async fn refresh(&self, _req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
        Ok(self.outcome.clone())
    }
}

struct BlockingOrFailingRefresher {
    started: Arc<Notify>,
    release: Arc<Notify>,
    error_message: Option<String>,
}

#[async_trait]
impl CredentialRefresher for BlockingOrFailingRefresher {
    async fn refresh(&self, _req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
        self.started.notify_one();
        self.release.notified().await;
        if let Some(msg) = &self.error_message {
            return Err(DaemonError::RefreshFailed(msg.clone()));
        }
        Ok(RefreshOutcome::Refreshed(RefreshedTokenResult {
            new_access_token: "fresh-token".to_owned(),
            new_expires_at_unix_ms: Some(9_000_000),
            rotated_refresh_token: None,
        }))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn durable_leases_and_frozen_state_survive_daemon_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("daemon.sqlite");
    let sock_path = tmp.path().join("daemon.sock");
    let session_active = SessionId::new(11);
    let session_frozen = SessionId::new(22);

    let active_epoch;
    {
        let state_store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let services = DaemonServices::for_user_persistent(
            state_store,
            Arc::new(oms_daemon::UnavailableRefresher),
        )
        .unwrap();
        let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();

        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
        let claimed = client
            .claim_lease(session_active, sample_holder(1, 1001), 60_000)
            .await
            .unwrap();
        active_epoch = claimed.lease_epoch;

        let _frozen_claimed = client
            .claim_lease(session_frozen, sample_holder(2, 1002), 60_000)
            .await
            .unwrap();
        let freeze_state = client
            .freeze_session(session_frozen, "tx-persist-1")
            .await
            .unwrap();
        assert_eq!(freeze_state, MoveState::Frozen);

        drop(client);
        handle.shutdown().await;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "daemon state db must have private 0600 mode");
    }

    // Restart a brand-new daemon instance backed by the same durable state store.
    {
        let state_store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let services = DaemonServices::for_user_persistent(
            state_store,
            Arc::new(oms_daemon::UnavailableRefresher),
        )
        .unwrap();
        let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();

        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
        let leases = client.list_leases().await.unwrap();
        assert_eq!(leases.len(), 2);

        let restored_active = client.inspect_lease(session_active).await.unwrap().unwrap();
        assert_eq!(restored_active.lease_epoch, active_epoch);
        assert_eq!(restored_active.move_state, MoveState::Active);

        let restored_frozen = client.inspect_lease(session_frozen).await.unwrap().unwrap();
        assert_eq!(restored_frozen.move_state, MoveState::Frozen);
        assert_eq!(
            restored_frozen.freeze_tx_id.as_deref(),
            Some("tx-persist-1")
        );

        let upgrade_err = client.begin_self_upgrade().await.unwrap_err();
        assert!(matches!(upgrade_err, DaemonError::UpgradeBlocked(_)));

        let brand_new = client
            .claim_lease(SessionId::new(33), sample_holder(3, 1003), 60_000)
            .await
            .unwrap();
        assert!(brand_new.lease_epoch.as_u64() > active_epoch.as_u64());

        drop(client);
        handle.shutdown().await;
    }
}

#[tokio::test]
async fn pluggable_provider_refresher_router_refreshes_rotates_and_applies_cooldown() {
    let openai_refresher = Arc::new(StubOAuthRefresher {
        outcome: RefreshOutcome::Refreshed(RefreshedTokenResult {
            new_access_token: "fresh-openai-access-token".to_owned(),
            new_expires_at_unix_ms: Some(9_000_000),
            rotated_refresh_token: Some("rotated-secret-rt-999".to_owned()),
        }),
    });
    let anthropic_cooldown = Arc::new(StubOAuthRefresher {
        outcome: RefreshOutcome::Cooldown {
            retry_after_ms: 45_000,
            reason: "upstream 429 retry-after with claude-rt-secret-value".to_owned(),
        },
    });
    let router = Arc::new(
        ProviderRefresherRouter::new()
            .register_provider("openai", openai_refresher)
            .register_provider("anthropic", anthropic_cooldown),
    );
    let broker = AuthBrokerService::new(router);

    broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "acct-openai".to_owned(),
            provider: "openai".to_owned(),
            account_label: Some("work".to_owned()),
            access_token: Some("stale-token".to_owned()),
            expires_at_unix_ms: Some(1_000),
            refresh_token: Some("initial-secret-rt".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();
    broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "acct-anthropic".to_owned(),
            provider: "anthropic".to_owned(),
            account_label: None,
            access_token: Some("claude-old".to_owned()),
            expires_at_unix_ms: None,
            refresh_token: Some("claude-rt-secret-value".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();
    broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "acct-unknown".to_owned(),
            provider: "unconfigured".to_owned(),
            account_label: None,
            access_token: Some("unchanged".to_owned()),
            expires_at_unix_ms: None,
            refresh_token: Some("rt-unconfigured".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();

    let refreshed = broker.request_refresh("acct-openai", 5_000).await.unwrap();
    assert_eq!(
        refreshed.access_token.as_deref(),
        Some("fresh-openai-access-token")
    );
    assert_eq!(refreshed.refresh_count, 1);
    let serialized = serde_json::to_string(&refreshed).unwrap();
    assert!(!serialized.contains("rotated-secret-rt-999"));

    let cooldown_err = broker
        .request_refresh("acct-anthropic", 10_000)
        .await
        .unwrap_err();
    assert!(matches!(cooldown_err, DaemonError::RefreshFailed(_)));
    assert!(
        !cooldown_err.to_string().contains("claude-rt-secret-value"),
        "refresh cooldown error must redact stored secret material"
    );
    let AuthSnapshotResponse::Snapshot(snap) = broker.snapshot(None, 12_000).await else {
        panic!("expected full snapshot");
    };
    let claude = snap
        .credentials
        .iter()
        .find(|entry| entry.credential_id == "acct-anthropic")
        .unwrap();
    assert!(claude.is_blocked);
    assert_eq!(claude.blocked_until_unix_ms, Some(55_000));
    assert!(
        !claude
            .block_reason
            .as_deref()
            .unwrap_or_default()
            .contains("claude-rt-secret-value"),
        "stored block_reason must redact secret material"
    );

    let fallback_err = broker
        .request_refresh("acct-unknown", 10_000)
        .await
        .unwrap_err();
    assert!(matches!(fallback_err, DaemonError::RefreshFailed(_)));
}

#[tokio::test]
async fn auth_broker_does_not_stall_snapshot_during_refresh_and_enforces_overflow_and_bounds() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let refresher = Arc::new(BlockingOrFailingRefresher {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
        error_message: Some("upstream rejected refresh_token=super-secret-rt-token-99".to_owned()),
    });
    let broker = Arc::new(AuthBrokerService::new(refresher));
    broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "acct-slow".to_owned(),
            provider: "openai".to_owned(),
            account_label: None,
            access_token: Some("acc-old".to_owned()),
            expires_at_unix_ms: None,
            refresh_token: Some("super-secret-rt-token-99".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();

    let refresh_broker = Arc::clone(&broker);
    let refresh_task =
        tokio::spawn(async move { refresh_broker.request_refresh("acct-slow", 10_000).await });
    started.notified().await;

    // While `request_refresh` is blocked in network I/O, `snapshot` must return immediately.
    let snap = tokio::time::timeout(Duration::from_secs(1), broker.snapshot(None, 10_000))
        .await
        .expect("snapshot must not stall behind an in-flight network refresh");
    assert!(matches!(snap, AuthSnapshotResponse::Snapshot(_)));

    release.notify_one();
    let refresh_err = refresh_task.await.unwrap().unwrap_err();
    assert!(
        !refresh_err.to_string().contains("super-secret-rt-token-99"),
        "error from refresher must scrub secrets before IPC"
    );

    // Overflowing retry_after_ms must clamp and still enforce cooldown rather than skipping it.
    let overflow_broker = AuthBrokerService::new(Arc::new(StubOAuthRefresher {
        outcome: RefreshOutcome::Cooldown {
            retry_after_ms: u64::MAX,
            reason: "rate limit".to_owned(),
        },
    }));
    overflow_broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "acct-ovf".to_owned(),
            provider: "openai".to_owned(),
            account_label: None,
            access_token: None,
            expires_at_unix_ms: None,
            refresh_token: Some("rt-ovf".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();
    let _err = overflow_broker
        .request_refresh("acct-ovf", 10_000)
        .await
        .unwrap_err();
    let AuthSnapshotResponse::Snapshot(ovf_snap) = overflow_broker.snapshot(None, 10_001).await
    else {
        panic!("expected snapshot");
    };
    assert!(
        ovf_snap.credentials[0].is_blocked,
        "huge retry_after_ms must still enforce cooldown"
    );

    // Stored credential count is strictly bounded by MAX_STORED_CREDENTIALS.
    let bounded_broker = AuthBrokerService::default();
    for idx in 0..MAX_STORED_CREDENTIALS {
        bounded_broker
            .upsert_credential(StoredCredentialInput {
                credential_id: format!("cred-{idx}"),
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
    }
    let overflow_insert = bounded_broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "cred-overflow".to_owned(),
            provider: "openai".to_owned(),
            account_label: None,
            access_token: None,
            expires_at_unix_ms: None,
            refresh_token: None,
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await;
    assert!(matches!(
        overflow_insert,
        Err(DaemonError::InvalidArgument(_))
    ));
}

#[test]
fn advisory_lockfile_enforces_single_instance_releases_on_drop_and_refuses_dirs_and_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let lock_path = tmp.path().join("daemon.lock");

    let first_lock = DaemonLockFile::acquire(&lock_path).unwrap();
    assert_eq!(first_lock.info().pid, std::process::id());

    let second_attempt = DaemonLockFile::acquire(&lock_path);
    assert!(
        matches!(second_attempt, Err(DaemonError::AlreadyRunning(_))),
        "expected AlreadyRunning while lock is held, got {second_attempt:?}"
    );

    drop(first_lock);

    let reacquired = DaemonLockFile::acquire(&lock_path).unwrap();
    assert_eq!(reacquired.path(), lock_path.as_path());
    drop(reacquired);

    // Directories (non-regular files) must be refused.
    let dir_path = tmp.path().join("lock-as-dir");
    std::fs::create_dir(&dir_path).unwrap();
    assert!(DaemonLockFile::acquire(&dir_path).is_err());

    #[cfg(unix)]
    {
        let target = tmp.path().join("real-target");
        std::fs::write(&target, b"real").unwrap();
        let link = tmp.path().join("symlink.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(DaemonLockFile::acquire(&link).is_err());
    }
}

#[test]
fn daemon_path_resolution_and_auto_spawn_builder_format_detached_args_losslessly() {
    let custom_dir = resolve_daemon_dir(
        Some("/custom/daemon/dir"),
        Some(Path::new("/data")),
        Some(Path::new("/home/u")),
    )
    .unwrap();
    assert_eq!(custom_dir, PathBuf::from("/custom/daemon/dir"));

    let data_dir =
        resolve_daemon_dir(None, Some(Path::new("/data")), Some(Path::new("/home/u"))).unwrap();
    assert_eq!(data_dir, PathBuf::from("/data/oms/daemon"));
    let sock = daemon_socket_path_in(&data_dir);
    assert!(sock.starts_with(&data_dir));

    let builder = DaemonAutoSpawnBuilder::new("/usr/local/bin/oms", "/tmp/oms-test/daemon.sock")
        .with_args(["daemon", "serve"])
        .with_state_db_path("/tmp/oms-test/daemon.sqlite")
        .with_idle_timeout(Duration::from_secs(300));
    let rendered = builder.rendered_args();
    let expected: Vec<OsString> = [
        "daemon",
        "serve",
        "--socket",
        "/tmp/oms-test/daemon.sock",
        "--state-db",
        "/tmp/oms-test/daemon.sqlite",
        "--idle-timeout-ms",
        "300000",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    assert_eq!(rendered, expected);
    assert!(builder.build_command().is_ok());

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let non_utf8 = PathBuf::from(OsString::from_vec(b"/tmp/oms-\xff/daemon.sock".to_vec()));
        let non_utf8_builder = DaemonAutoSpawnBuilder::new("/usr/local/bin/oms", &non_utf8);
        let non_utf8_args = non_utf8_builder.rendered_args();
        assert_eq!(non_utf8_args[1], non_utf8.as_os_str());
    }
}

#[tokio::test(start_paused = true)]
async fn idle_exit_controller_respects_connections_units_mutexes_and_frozen_sessions() {
    let controller = IdleExitController::new(Duration::from_millis(40));
    controller.on_connection_open();
    tokio::time::advance(Duration::from_millis(60)).await;
    assert!(!controller.should_exit(0, false, 0));

    // Closing resets last_activity atomically with decrement so elapsed is 0ms, never premature.
    controller.on_connection_close();
    assert!(!controller.should_exit(0, false, 0));

    tokio::time::advance(Duration::from_millis(60)).await;
    assert!(!controller.should_exit(1, false, 0));
    assert!(!controller.should_exit(0, true, 0));
    assert!(!controller.should_exit(0, false, 1));
    assert!(controller.should_exit(0, false, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_exit_watchdog_waits_for_active_mutex_and_closes_cleanly_once_released() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("idle-daemon.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn_with_idle_timeout(Some(Duration::from_millis(60)));

    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    let mutex = client
        .acquire_mutex("job:active", "worker-1", 60_000)
        .await
        .unwrap();
    drop(client);

    // Wait briefly beyond idle_timeout: active mutex must keep daemon alive!
    let closed_early = tokio::time::timeout(Duration::from_millis(140), handle.wait_closed()).await;
    assert!(
        closed_early.is_err(),
        "daemon must not idle-exit while a named mutex is held"
    );

    let mut client2 = DaemonClient::connect(handle.socket_path()).await.unwrap();
    client2
        .release_mutex("job:active", "worker-1", mutex.lease_epoch)
        .await
        .unwrap();
    drop(client2);

    tokio::time::timeout(Duration::from_secs(5), handle.wait_closed())
        .await
        .expect("idle daemon should shut down automatically once all locks and clients drain");
    assert!(DaemonClient::connect(handle.socket_path()).await.is_err());
    handle.shutdown().await;
}

#[test]
fn rotating_log_buffer_enforces_budget_preserves_reopen_offset_and_refuses_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let log_dir = tmp.path().join("unit-logs");
    let mut buffer = RotatingLogBuffer::new(Some(log_dir.clone()), 512).unwrap();

    for idx in 0..40 {
        buffer
            .try_push_line(&format!("line-{idx:02} status=ok payload=0123456789abcdef"))
            .unwrap();
    }

    let current_size = std::fs::metadata(log_dir.join("output.log")).map_or(0, |meta| meta.len());
    let prev_size =
        std::fs::metadata(log_dir.join("output.previous.log")).map_or(0, |meta| meta.len());
    assert!(
        prev_size > 0,
        "log file must have rotated to output.previous.log"
    );
    assert!(
        current_size + prev_size <= 512,
        "rotating disk logs must stay within bounded byte budget ({current_size} + {prev_size})"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(log_dir.join("output.log"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "rotated output.log must remain mode 0600");
    }

    // Reopening must seek to EOF and account for existing bytes instead of overwriting offset 0.
    let prior_len = usize::try_from(current_size).unwrap();
    let mut reopened = RotatingLogBuffer::new(Some(log_dir.clone()), 512).unwrap();
    assert_eq!(reopened.current_file_bytes(), prior_len);
    reopened.try_push_line("reopened-append").unwrap();
    let disk_after = std::fs::read_to_string(log_dir.join("output.log")).unwrap();
    assert!(disk_after.contains("reopened-append"));

    let grep = regex::Regex::new("line-3[5-9]").unwrap();
    let filtered = buffer.tail_lines(10, Some(&grep));
    assert_eq!(filtered.len(), 5);
    assert!(filtered.first().unwrap().contains("line-35"));
    assert!(filtered.last().unwrap().contains("line-39"));

    #[cfg(unix)]
    {
        let sym_dir = tmp.path().join("symlink-rotation");
        let mut sym_buf = RotatingLogBuffer::new(Some(sym_dir.clone()), 64).unwrap();
        let outside = tmp.path().join("outside-target");
        std::fs::write(&outside, b"do-not-overwrite").unwrap();
        std::os::unix::fs::symlink(&outside, sym_dir.join("output.previous.log")).unwrap();
        let err = sym_buf.try_push_line("this-line-exceeds-half-budget-to-trigger-rotation-now");
        assert!(
            err.is_err(),
            "rotation must refuse symlinked output.previous.log"
        );
        assert_eq!(std::fs::read(&outside).unwrap(), b"do-not-overwrite");
    }
}

#[test]
fn restart_policy_computes_bounded_exponential_backoff() {
    let on_failure = UnitRestartPolicy::OnFailure {
        max_restarts: 4,
        base_backoff_ms: 500,
        max_backoff_ms: 2_500,
    };
    assert_eq!(on_failure.backoff_delay_ms(0, Some(0)), None);
    assert_eq!(on_failure.backoff_delay_ms(0, Some(1)), Some(500));
    assert_eq!(on_failure.backoff_delay_ms(1, Some(1)), Some(1_000));
    assert_eq!(on_failure.backoff_delay_ms(2, Some(1)), Some(2_000));
    assert_eq!(on_failure.backoff_delay_ms(3, Some(1)), Some(2_500));
    assert_eq!(on_failure.backoff_delay_ms(4, Some(1)), None);
}

#[test]
fn proc_unit_spec_rejects_non_loopback_ssrf_hosts_and_accepts_ipv6_loopback() {
    let mut spec = ProcUnitSpec {
        unit_id: "probe-check".to_owned(),
        scope_label: None,
        program: "/bin/true".to_owned(),
        args: Vec::new(),
        cwd: None,
        env: BTreeMap::new(),
        log_dir: None,
        readiness: ReadinessProbe::TcpPort {
            host: "169.254.169.254".to_owned(),
            port: 80,
            timeout_ms: 1_000,
        },
        restart_policy: UnitRestartPolicy::Never,
    };
    assert!(spec.validate().is_err());

    spec.readiness = ReadinessProbe::TcpPort {
        host: "example.com".to_owned(),
        port: 443,
        timeout_ms: 1_000,
    };
    assert!(spec.validate().is_err());

    spec.readiness = ReadinessProbe::TcpPort {
        host: "::1".to_owned(),
        port: 8080,
        timeout_ms: 1_000,
    };
    assert!(spec.validate().is_ok());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn proc_unit_supervisor_tracks_probes_isolates_env_kills_grandchildren_and_times_out() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("proc-daemon.sock");
    let log_root = tmp.path().join("unit-logs");
    let supervisor = Arc::new(ProcUnitSupervisor::with_log_root(&log_root));
    let services = DaemonServices::new().with_proc_supervisor(Arc::clone(&supervisor));
    let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();
    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();

    // Custom spec.log_dir overrides must be rejected without creating the directory.
    let rogue_dir = tmp.path().join("rogue-log-dir");
    let rogue_spec = ProcUnitSpec {
        unit_id: "rogue".to_owned(),
        scope_label: None,
        program: "/bin/true".to_owned(),
        args: Vec::new(),
        cwd: None,
        env: BTreeMap::new(),
        log_dir: Some(rogue_dir.clone()),
        readiness: ReadinessProbe::None,
        restart_policy: UnitRestartPolicy::Never,
    };
    assert!(supervisor.start_unit(rogue_spec).is_err());
    assert!(!rogue_dir.exists());

    // Bind a local TCP listener to satisfy the TCP readiness probe deterministically.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let _conn = tcp_listener.accept().await;
    });

    // Spawn a unit that also spawns a background grandchild holding stdout open, emits raw
    // non-UTF-8 bytes before READY, and prints an explicit custom env variable only.
    let mut env = BTreeMap::new();
    env.insert("EXPLICIT_UNIT_VAR".to_owned(), "visible-value".to_owned());
    let spec = ProcUnitSpec {
        unit_id: "web-dev".to_owned(),
        scope_label: Some("project:demo".to_owned()),
        program: "/bin/sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            "printf '\\377\\376binary\\n'; echo \"EXPLICIT=$EXPLICIT_UNIT_VAR HOME_PRESENT=${HOME:+yes}\"; echo 'READY listening'; (sleep 60) & wait".to_owned(),
        ],
        cwd: None,
        env,
        log_dir: None,
        readiness: ReadinessProbe::Both {
            host: "127.0.0.1".to_owned(),
            port: tcp_port,
            pattern: "READY listening".to_owned(),
            timeout_ms: 5_000,
        },
        restart_policy: UnitRestartPolicy::Never,
    };

    let started = supervisor.start_unit(spec).unwrap();
    assert_eq!(started.unit_id, "web-dev");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready_snapshot = started;
    while Instant::now() < deadline {
        if let Some(current) = client.inspect_unit("web-dev").await.unwrap() {
            ready_snapshot = current;
            if ready_snapshot.ready && ready_snapshot.status == ProcUnitStatus::Ready {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ready_snapshot.ready,
        "unit should become ready even after non-UTF-8 output: {ready_snapshot:?}"
    );
    assert_eq!(ready_snapshot.status, ProcUnitStatus::Ready);

    let all_logs = client.unit_logs("web-dev", 50, None).await.unwrap();
    assert!(
        all_logs
            .iter()
            .any(|line| line.contains("EXPLICIT=visible-value HOME_PRESENT=")
                && !line.contains("HOME_PRESENT=yes")),
        "clean env must pass explicit vars and omit daemon ambient HOME: {all_logs:?}"
    );

    let ready_logs = client
        .unit_logs("web-dev", 50, Some("READY".to_owned()))
        .await
        .unwrap();
    assert_eq!(ready_logs, vec!["READY listening".to_owned()]);

    // stop_unit must kill the entire process group (including grandchild holding stdout open)
    // promptly and clear ready=false.
    let stopped = tokio::time::timeout(Duration::from_secs(5), client.stop_unit("web-dev"))
        .await
        .expect("stop_unit must not hang on grandchildren holding stdio pipes")
        .unwrap();
    assert_eq!(stopped.status, ProcUnitStatus::Stopped);
    assert!(!stopped.ready);

    // LogRegex readiness timeout must transition out of Starting to Failed (never hang forever).
    let timeout_spec = ProcUnitSpec {
        unit_id: "slow-start".to_owned(),
        scope_label: None,
        program: "/bin/sh".to_owned(),
        args: vec!["-c".to_owned(), "sleep 30".to_owned()],
        cwd: None,
        env: BTreeMap::new(),
        log_dir: None,
        readiness: ReadinessProbe::LogRegex {
            pattern: "NEVER_EMITTED".to_owned(),
            timeout_ms: 120,
        },
        restart_policy: UnitRestartPolicy::Never,
    };
    let _ = supervisor.start_unit(timeout_spec).unwrap();
    let timeout_deadline = Instant::now() + Duration::from_secs(5);
    let mut final_timeout_snap = None;
    while Instant::now() < timeout_deadline {
        if let Some(snap) = client.inspect_unit("slow-start").await.unwrap() {
            if snap.status == ProcUnitStatus::Failed {
                final_timeout_snap = Some(snap);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let failed = final_timeout_snap.expect("LogRegex readiness timeout must mark unit Failed");
    assert!(!failed.ready);
    assert!(
        failed
            .last_error
            .as_deref()
            .unwrap_or_default()
            .contains("timed out")
    );

    accept_task.abort();
    drop(client);
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mutex_registry_and_transcript_broker_coordinate_across_ipc_eviction_and_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("coord.sqlite");
    let sock_path = tmp.path().join("coord.sock");

    // Unit-level TTL expiry, monotonic epoch across eviction, and no regression to 1.
    let registry = MutexRegistry::new();
    let lock1 = registry
        .acquire("build:workspace", "sess-1", 500, 1_000)
        .unwrap();
    assert_eq!(lock1.lease_epoch, LeaseEpoch::initial());
    let conflict = registry.acquire("build:workspace", "sess-2", 500, 1_200);
    assert!(matches!(conflict, Err(DaemonError::MutexConflict(_))));
    let lock2 = registry
        .acquire("build:workspace", "sess-2", 500, 1_600)
        .unwrap();
    assert_eq!(lock2.lease_epoch.as_u64(), 2);
    registry
        .release("build:workspace", "sess-2", lock2.lease_epoch, 1_700)
        .unwrap();
    assert_eq!(registry.list_active(1_750).len(), 0);

    // Fill to MAX_ACTIVE_MUTEXES with expired records, trigger eviction, and verify re-acquiring
    // `build:workspace` strictly increases epoch instead of regressing to 1.
    for idx in 1..MAX_ACTIVE_MUTEXES {
        let _ = registry
            .acquire(&format!("tmp:{idx}"), "holder", 10, 1_700)
            .unwrap();
    }
    let post_eviction = registry
        .acquire("build:workspace", "sess-3", 500, 2_000)
        .unwrap();
    assert!(
        post_eviction.lease_epoch.as_u64() > lock2.lease_epoch.as_u64(),
        "eviction must never regress mutex lease_epoch"
    );

    // TranscriptBroker persistence, field bounds, IPC workspace relocation, and durable mutexes.
    let digest = ContentDigest::from_hex("a".repeat(64)).unwrap();
    let entry = TranscriptIndexEntry {
        session_id: SessionId::new(42),
        workspace_root: "/workspaces/old-project".to_owned(),
        title: Some("Refactor storage".to_owned()),
        message_count: 14,
        updated_at_unix_ms: 1_735_000_000_000,
        digest: digest.clone(),
    };
    let held_mutex_epoch;
    {
        let store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let services =
            DaemonServices::for_user_persistent(store, Arc::new(oms_daemon::UnavailableRefresher))
                .unwrap();
        let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();
        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();

        let lock = client
            .acquire_mutex("repo:sync", "engine-1", 60_000)
            .await
            .unwrap();
        held_mutex_epoch = lock.lease_epoch;
        let inspected = client.inspect_mutex("repo:sync").await.unwrap().unwrap();
        assert_eq!(inspected.holder_id.as_deref(), Some("engine-1"));

        // Oversized title must be rejected (CS-37).
        let oversized = TranscriptIndexEntry {
            session_id: SessionId::new(99),
            workspace_root: "/workspaces/ok".to_owned(),
            title: Some("x".repeat(MAX_TRANSCRIPT_TITLE_BYTES + 1)),
            message_count: 1,
            updated_at_unix_ms: 1_735_000_000_000,
            digest: digest.clone(),
        };
        assert!(client.upsert_transcript(oversized).await.is_err());

        let updated_id = client.upsert_transcript(entry.clone()).await.unwrap();
        assert_eq!(updated_id, SessionId::new(42));
        let listed = client
            .list_transcripts(Some("/workspaces/old-project".to_owned()), 10)
            .await
            .unwrap();
        assert_eq!(listed, vec![entry.clone()]);

        // Relocate workspace atomically over IPC.
        let moved = client
            .relocate_transcript_workspace("/workspaces/old-project", "/workspaces/new-project")
            .await
            .unwrap();
        assert_eq!(moved, 1);

        drop(client);
        handle.shutdown().await;
    }

    // Reopen state store and verify both durable mutex and relocated transcript survived restart.
    {
        let store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let restored_mutexes = MutexRegistry::with_state_store(Arc::clone(&store)).unwrap();
        let restored_lock = restored_mutexes.inspect("repo:sync").unwrap();
        assert_eq!(restored_lock.holder_id.as_deref(), Some("engine-1"));
        assert_eq!(restored_lock.lease_epoch, held_mutex_epoch);

        let broker = TranscriptBroker::with_state_store(store).unwrap();
        assert_eq!(
            broker.get(SessionId::new(42)).unwrap().workspace_root,
            "/workspaces/new-project"
        );
    }
}

#[test]
fn state_store_fails_closed_on_corrupt_high_water_epoch_and_wal_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("corrupt.sqlite");
    let store = DaemonStateStore::open(&db_path).unwrap();
    drop(store);

    // Corrupt high_water_lease_epoch directly in SQLite; save_lease must fail closed (CS-34).
    {
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        raw_conn
            .execute(
                "INSERT INTO daemon_meta (key, value) VALUES ('high_water_lease_epoch', 'not-a-number')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )
            .unwrap();
    }
    let reopened = DaemonStateStore::open(&db_path).unwrap();
    let err = reopened.save_lease(&oms_daemon::SessionLeaseRecord {
        lease_key: "session:1".to_owned(),
        session_id: SessionId::new(1),
        data_dir: None,
        holder: Some(sample_holder(1, 1234)),
        lease_epoch: LeaseEpoch::initial(),
        expires_at_unix_ms: 99_999,
        move_state: MoveState::Active,
        freeze_tx_id: None,
    });
    assert!(
        matches!(err, Err(DaemonError::StorageError(_))),
        "corrupt high_water_lease_epoch must fail closed instead of resetting to 0"
    );
    drop(reopened);

    #[cfg(unix)]
    {
        let sym_db = tmp.path().join("wal-symlink.sqlite");
        let outside = tmp.path().join("outside.wal");
        std::fs::write(&outside, b"outside").unwrap();
        let mut wal_name = sym_db.as_os_str().to_os_string();
        wal_name.push("-wal");
        std::os::unix::fs::symlink(&outside, PathBuf::from(wal_name)).unwrap();
        assert!(
            DaemonStateStore::open(&sym_db).is_err(),
            "DaemonStateStore::open must refuse symlinked -wal sidecar"
        );
    }
}

#[tokio::test]
async fn readiness_probe_rejects_unbounded_timeout_and_dropping_idle_server_handle_stops_daemon() {
    // 1. Unbounded ReadinessProbe timeout_ms (e.g. u64::MAX) must fail validation fail-closed.
    let spec = ProcUnitSpec {
        unit_id: "probe-overflow".to_owned(),
        scope_label: None,
        program: "echo".to_owned(),
        args: vec!["hi".to_owned()],
        cwd: None,
        env: BTreeMap::new(),
        log_dir: None,
        readiness: ReadinessProbe::TcpPort {
            host: "127.0.0.1".to_owned(),
            port: 9,
            timeout_ms: u64::MAX,
        },
        restart_policy: UnitRestartPolicy::Never,
    };
    let err = spec
        .validate()
        .expect_err("u64::MAX readiness timeout must fail closed");
    assert!(matches!(err, DaemonError::InvalidArgument(_)), "{err:?}");

    // 2. Dropping DaemonServerHandle with idle_timeout = Some(...) must still shut down the server
    //    promptly instead of leaking accept_task / socket / idle_watchdog.
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("drop-idle.sock");
    let server = DaemonServer::bind(&sock, DaemonServices::for_user()).unwrap();
    let handle = server.spawn_with_idle_timeout(Some(Duration::from_secs(3600)));

    let mut client = DaemonClient::connect(&sock).await.unwrap();
    client.ping().await.unwrap();
    drop(client);

    // Drop the handle (NOT calling shutdown().await) and confirm the server shuts down promptly.
    drop(handle);
    let mut stopped = false;
    for _ in 0..40 {
        if DaemonClient::connect(&sock).await.is_err() {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        stopped,
        "dropping DaemonServerHandle with idle_timeout=Some(_) must shut down the server"
    );
}

#[tokio::test]
async fn auth_broker_prevents_stale_refresh_from_overwriting_or_cooling_down_concurrently_upserted_credential()
 {
    use tokio::sync::Notify;

    struct BarrierRefresher {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        outcome: std::sync::Mutex<Option<RefreshOutcome>>,
    }

    #[async_trait]
    impl CredentialRefresher for BarrierRefresher {
        async fn refresh(&self, _req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(self.outcome.lock().unwrap().take().unwrap())
        }
    }

    for (case_label, stale_outcome) in [
        (
            "stale_token_overwrite",
            RefreshOutcome::Refreshed(RefreshedTokenResult {
                new_access_token: "stale-revoked-access-token".to_owned(),
                new_expires_at_unix_ms: Some(1_000),
                rotated_refresh_token: Some("stale-rt".to_owned()),
            }),
        ),
        (
            "stale_cooldown_poison",
            RefreshOutcome::Cooldown {
                retry_after_ms: 60_000,
                reason: "revoked token rate limit".to_owned(),
            },
        ),
    ] {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let refresher = Arc::new(BarrierRefresher {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            outcome: std::sync::Mutex::new(Some(stale_outcome)),
        });
        let broker = Arc::new(AuthBrokerService::new(refresher));
        broker
            .upsert_credential(StoredCredentialInput {
                credential_id: "acct-1".to_owned(),
                provider: "openai".to_owned(),
                account_label: Some("old-label".to_owned()),
                access_token: Some("old-access".to_owned()),
                expires_at_unix_ms: Some(100),
                refresh_token: Some("revoked-rt".to_owned()),
                client_secret: None,
                dpop_private_key: None,
                metadata: json!({}),
            })
            .await
            .unwrap();

        let broker_bg = Arc::clone(&broker);
        let refresh_task =
            tokio::spawn(async move { broker_bg.request_refresh("acct-1", 500).await });

        entered.notified().await;

        // Concurrently replace the revoked credential with fresh credentials.
        broker
            .upsert_credential(StoredCredentialInput {
                credential_id: "acct-1".to_owned(),
                provider: "openai".to_owned(),
                account_label: Some("fresh-label".to_owned()),
                access_token: Some("fresh-valid-token".to_owned()),
                expires_at_unix_ms: Some(9_999_999),
                refresh_token: Some("fresh-rt".to_owned()),
                client_secret: None,
                dpop_private_key: None,
                metadata: json!({}),
            })
            .await
            .unwrap();

        release.notify_one();
        let refresh_res = refresh_task.await.unwrap();
        assert!(
            matches!(refresh_res, Err(DaemonError::RefreshFailed(_))),
            "{case_label}: stale in-flight refresh must fail closed on generation mismatch"
        );

        let AuthSnapshotResponse::Snapshot(snap) = broker.snapshot(None, 600).await else {
            panic!("expected full snapshot");
        };
        assert_eq!(snap.credentials.len(), 1);
        let entry = &snap.credentials[0];
        assert_eq!(entry.account_label.as_deref(), Some("fresh-label"));
        assert_eq!(entry.expires_at_unix_ms, Some(9_999_999));
        assert!(
            entry.blocked_until_unix_ms.is_none(),
            "{case_label}: stale refresh must not put freshly upserted credential on cooldown"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn rotating_log_buffer_rejects_ancestor_symlink_and_exited_unit_kills_grandchildren() {
    let tmp = tempfile::tempdir().unwrap();
    let real_target = tmp.path().join("outside-target");
    std::fs::create_dir_all(&real_target).unwrap();
    let sym_root = tmp.path().join("sym-log-root");
    std::os::unix::fs::symlink(&real_target, &sym_root).unwrap();

    // 1. RotatingLogBuffer::new must reject symlinked ancestor/default_log_root before create_dir_all.
    let nested_under_symlink = sym_root.join("unit-a");
    assert!(
        RotatingLogBuffer::new(Some(nested_under_symlink), 4096).is_err(),
        "RotatingLogBuffer::new must refuse symlinked ancestor directory"
    );

    // 2. When a unit leader exits leaving a background grandchild alive, the supervisor must kill
    //    the remaining process group so the grandchild does not outlive the unit.
    let pid_file = tmp.path().join("grandchild.pid");
    let script = format!(
        "sleep 30 >/dev/null 2>&1 & echo $! > \"{}\"; exit 0",
        pid_file.display()
    );
    let supervisor = ProcUnitSupervisor::new();
    supervisor
        .start_unit(ProcUnitSpec {
            unit_id: "leader-with-grandchild".to_owned(),
            scope_label: None,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), script],
            cwd: None,
            env: BTreeMap::new(),
            log_dir: None,
            readiness: ReadinessProbe::None,
            restart_policy: UnitRestartPolicy::Never,
        })
        .unwrap();

    // Wait for unit leader to settle as Stopped.
    let mut settled = false;
    for _ in 0..80 {
        if let Some(snap) = supervisor.inspect_unit("leader-with-grandchild") {
            if snap.status == ProcUnitStatus::Stopped {
                settled = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(settled, "unit leader should exit and settle cleanly");

    let gc_pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut gc_dead = false;
    for _ in 0..40 {
        if !oms_confinement::process_is_running(gc_pid) {
            gc_dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        gc_dead,
        "grandchild process {gc_pid} must be killed when unit leader exits"
    );

    // 3. When a unit leader exits with a non-zero exit code (42) while leaving a background
    //    grandchild alive, terminating the process group BEFORE reaping must kill the grandchild
    //    AND preserve the leader's true non-zero exit code (42) without clobbering it.
    let nz_pid_file = tmp.path().join("grandchild-nonzero.pid");
    let nz_script = format!(
        "sleep 30 >/dev/null 2>&1 & echo $! > \"{}\"; exit 42",
        nz_pid_file.display()
    );
    supervisor
        .start_unit(ProcUnitSpec {
            unit_id: "leader-nonzero-with-grandchild".to_owned(),
            scope_label: None,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), nz_script],
            cwd: None,
            env: BTreeMap::new(),
            log_dir: None,
            readiness: ReadinessProbe::None,
            restart_policy: UnitRestartPolicy::Never,
        })
        .unwrap();

    let mut failed_snap = None;
    for _ in 0..80 {
        if let Some(snap) = supervisor.inspect_unit("leader-nonzero-with-grandchild") {
            if snap.status == ProcUnitStatus::Failed {
                failed_snap = Some(snap);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let failed_snap = failed_snap.expect("unit leader exiting 42 should settle as Failed");
    assert_eq!(
        failed_snap.exit_code,
        Some(42),
        "pre-reap process group kill must preserve leader's original exit code"
    );

    let nz_gc_pid: u32 = std::fs::read_to_string(&nz_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut nz_gc_dead = false;
    for _ in 0..40 {
        if !oms_confinement::process_is_running(nz_gc_pid) {
            nz_gc_dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        nz_gc_dead,
        "grandchild process {nz_gc_pid} must be killed before leader is reaped"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn session_leases_scoped_by_data_dir_do_not_collide_across_profiles_and_survive_restart() {
    use oms_daemon::{SessionLeaseKey, UnavailableRefresher};

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("scoped-daemon.sqlite");
    let sock_path = tmp.path().join("scoped-daemon.sock");
    let profile_a = tmp.path().join("profile-a");
    let profile_b = tmp.path().join("profile-b");
    std::fs::create_dir_all(&profile_a).unwrap();
    std::fs::create_dir_all(&profile_b).unwrap();

    let sid = SessionId::new(1);
    let key_a = SessionLeaseKey::for_dir(&profile_a, sid).unwrap();
    let key_b = SessionLeaseKey::for_dir(&profile_b, sid).unwrap();
    let profile_a_trailing = PathBuf::from(format!("{}/", profile_a.display()));

    let epoch_a_taken;
    let epoch_b;
    let epoch_unscoped;
    {
        let state_store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let services =
            DaemonServices::for_user_persistent(state_store, Arc::new(UnavailableRefresher))
                .unwrap();
        let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();
        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();

        // Two distinct profiles and a legacy unscoped caller all claim session_id = 1 cleanly.
        let lease_a = client
            .acquire_session_lease_for_dir(&profile_a, sid, sample_holder(1, 1001), 60_000)
            .await
            .unwrap();
        let lease_b = client
            .acquire_session_lease_for_dir(&profile_b, sid, sample_holder(2, 2002), 60_000)
            .await
            .unwrap();
        let lease_unscoped = client
            .claim_lease(sid, sample_holder(3, 3003), 60_000)
            .await
            .unwrap();
        epoch_b = lease_b.lease_epoch;
        epoch_unscoped = lease_unscoped.lease_epoch;

        assert_ne!(lease_a.lease_key, lease_b.lease_key);
        assert_eq!(lease_unscoped.lease_key, "session:1");
        assert_eq!(lease_unscoped.data_dir, None);
        assert_eq!(lease_a.data_dir.as_deref(), key_a.data_dir());
        assert_eq!(lease_b.data_dir.as_deref(), key_b.data_dir());

        // Same (data_dir, session_id = 1) with trailing slash MUST collide and fence cleanly!
        let conflict = client
            .acquire_session_lease_for_dir(&profile_a_trailing, sid, sample_holder(4, 4004), 60_000)
            .await;
        assert!(
            matches!(conflict, Err(DaemonError::LeaseConflict(_))),
            "competing writer for the same data_dir must conflict: {conflict:?}"
        );

        // Takeover in profile_a fences out holder 1 while leaving profile_b and unscoped intact.
        let taken = client
            .takeover_lease_for_key(&key_a, sample_holder(4, 4004), 60_000, "takeover-a")
            .await
            .unwrap();
        epoch_a_taken = taken.lease_epoch;
        assert!(epoch_a_taken > lease_a.lease_epoch);

        let stale = client
            .validate_mutation_for_key(&key_a, EngineId::new(1), lease_a.lease_epoch)
            .await;
        assert!(matches!(stale, Err(DaemonError::StaleLeaseEpoch(_))));

        assert_eq!(
            client
                .validate_mutation_for_key(&key_b, EngineId::new(2), epoch_b)
                .await
                .unwrap(),
            epoch_b
        );
        assert_eq!(
            client
                .validate_mutation(sid, EngineId::new(3), epoch_unscoped)
                .await
                .unwrap(),
            epoch_unscoped
        );

        // Freezing profile_a blocks profile_a mutations while profile_b remains active.
        assert_eq!(
            client
                .freeze_session_for_key(&key_a, "tx-move-a")
                .await
                .unwrap(),
            MoveState::Frozen
        );
        assert!(matches!(
            client
                .validate_mutation_for_key(&key_a, EngineId::new(4), epoch_a_taken)
                .await,
            Err(DaemonError::SessionFrozen(_))
        ));
        let renewed_b = client
            .heartbeat_lease_for_key(&key_b, EngineId::new(2), epoch_b, 60_000)
            .await
            .unwrap();
        assert_eq!(renewed_b.lease_epoch, epoch_b);

        drop(client);
        handle.shutdown().await;
    }

    // Restart daemon on the same SQLite DB and verify all three leases survive independently.
    {
        let state_store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let services =
            DaemonServices::for_user_persistent(state_store, Arc::new(UnavailableRefresher))
                .unwrap();
        let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();
        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();

        let all = client.list_leases().await.unwrap();
        assert_eq!(all.len(), 3, "all three session_id=1 scopes must persist");

        let restored_a = client.inspect_lease_for_key(&key_a).await.unwrap().unwrap();
        assert_eq!(restored_a.lease_epoch, epoch_a_taken);
        assert_eq!(restored_a.move_state, MoveState::Frozen);
        assert_eq!(restored_a.freeze_tx_id.as_deref(), Some("tx-move-a"));

        let restored_b = client.inspect_lease_for_key(&key_b).await.unwrap().unwrap();
        assert_eq!(restored_b.lease_epoch, epoch_b);
        assert_eq!(restored_b.move_state, MoveState::Active);

        let restored_unscoped = client.inspect_lease(sid).await.unwrap().unwrap();
        assert_eq!(restored_unscoped.lease_epoch, epoch_unscoped);
        assert_eq!(restored_unscoped.data_dir, None);

        // Thaw & release profile_a; profile_b stays held.
        assert_eq!(
            client
                .thaw_session_for_key(&key_a, "tx-move-a")
                .await
                .unwrap(),
            MoveState::Active
        );
        client
            .release_lease_for_key(&key_a, EngineId::new(4), epoch_a_taken)
            .await
            .unwrap();
        assert_eq!(
            client
                .validate_mutation_for_key(&key_b, EngineId::new(2), epoch_b)
                .await
                .unwrap(),
            epoch_b
        );

        drop(client);
        handle.shutdown().await;
    }
}

#[test]
fn legacy_v1_session_leases_schema_migrates_in_place_and_accepts_scoped_leases() {
    use oms_daemon::{SessionLeaseKey, SessionLeaseService};

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-v1.sqlite");

    // Seed a legacy v1 daemon.sqlite whose `session_leases` table has `session_id INTEGER PRIMARY KEY`
    // and no `data_dir` column.
    {
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TABLE daemon_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE session_leases (
                     session_id         INTEGER PRIMARY KEY CHECK (session_id >= 1),
                     lease_key          TEXT NOT NULL,
                     holder_json        TEXT,
                     lease_epoch        INTEGER NOT NULL CHECK (lease_epoch >= 1),
                     expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms >= 0),
                     move_state         TEXT NOT NULL CHECK (move_state IN ('active', 'frozen')),
                     freeze_tx_id       TEXT
                 );
                 INSERT INTO daemon_meta (key, value) VALUES ('high_water_lease_epoch', '5');
                 INSERT INTO session_leases VALUES
                     (1, 'session:1', NULL, 4, 1000, 'active', NULL),
                     (2, 'session:2', NULL, 5, 2000, 'frozen', 'tx-legacy');",
            )
            .unwrap();
    }

    let store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
    let service =
        SessionLeaseService::with_state_store(Arc::clone(&store), LeaseEpoch::new(1)).unwrap();

    let legacy_one = service.inspect(SessionId::new(1)).unwrap();
    assert_eq!(legacy_one.lease_key, "session:1");
    assert_eq!(legacy_one.data_dir, None);
    assert_eq!(legacy_one.lease_epoch, LeaseEpoch::new(4));

    let legacy_two = service.inspect(SessionId::new(2)).unwrap();
    assert_eq!(legacy_two.move_state, MoveState::Frozen);
    assert_eq!(legacy_two.freeze_tx_id.as_deref(), Some("tx-legacy"));

    // Scoped leases for session_id = 1 in two distinct profiles persist alongside migrated session:1.
    let key_a = SessionLeaseKey::from_parts(Some("/profiles/a"), SessionId::new(1)).unwrap();
    let key_b = SessionLeaseKey::from_parts(Some("/profiles/b"), SessionId::new(1)).unwrap();
    let claimed_a = service
        .claim_for_key(&key_a, sample_holder(10, 10), 60_000, 10_000)
        .unwrap();
    let claimed_b = service
        .claim_for_key(&key_b, sample_holder(20, 20), 60_000, 10_000)
        .unwrap();
    assert!(claimed_a.lease_epoch.as_u64() > 5);
    assert!(claimed_b.lease_epoch.as_u64() > 5);
    assert_eq!(store.load_all_leases().unwrap().len(), 4);
}
