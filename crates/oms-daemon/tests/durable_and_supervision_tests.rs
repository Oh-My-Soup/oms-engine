//! Integration tests covering durable lease persistence, pluggable OAuth refresh routing,
//! single-instance advisory lockfiles, detached auto-spawn builder, idle exit controller,
//! supervised `proc` units, cross-session named mutexes, and transcript metadata indexing.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{EngineId, LeaseEpoch, SessionId};
use oms_daemon::{
    AuthBrokerService, AuthSnapshotResponse, CredentialRefresher, DaemonAutoSpawnBuilder,
    DaemonClient, DaemonError, DaemonLockFile, DaemonServer, DaemonServices, DaemonStateStore,
    IdleExitController, LeaseHolder, MoveState, MutexRegistry, ProcUnitSpec, ProcUnitStatus,
    ProcUnitSupervisor, ProviderRefresherRouter, ReadinessProbe, RefreshOutcome, RefreshRequest,
    RefreshedTokenResult, RotatingLogBuffer, StoredCredentialInput, TranscriptBroker,
    TranscriptIndexEntry, UnitRestartPolicy, default_daemon_socket_path,
};
use serde_json::json;
use tokio::net::TcpListener;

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

        // Self-upgrade must still be blocked by the persisted frozen session!
        let upgrade_err = client.begin_self_upgrade().await.unwrap_err();
        assert!(matches!(upgrade_err, DaemonError::UpgradeBlocked(_)));

        // New sessions receive strictly higher epochs than persisted high-water epoch.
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
            reason: "upstream 429 retry-after".to_owned(),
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
            refresh_token: Some("claude-rt".to_owned()),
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
            refresh_token: Some("rt".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();

    // Routed OpenAI refresh updates access token and keeps rotated refresh token strictly server-side.
    let refreshed = broker.request_refresh("acct-openai", 5_000).await.unwrap();
    assert_eq!(
        refreshed.access_token.as_deref(),
        Some("fresh-openai-access-token")
    );
    assert_eq!(refreshed.refresh_count, 1);
    let serialized = serde_json::to_string(&refreshed).unwrap();
    assert!(!serialized.contains("rotated-secret-rt-999"));

    // Routed Anthropic cooldown marks the account blocked for 45s.
    let cooldown_err = broker
        .request_refresh("acct-anthropic", 10_000)
        .await
        .unwrap_err();
    assert!(matches!(cooldown_err, DaemonError::RefreshFailed(_)));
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

    // Unconfigured provider falls back fail-closed to UnavailableRefresher.
    let fallback_err = broker
        .request_refresh("acct-unknown", 10_000)
        .await
        .unwrap_err();
    assert!(matches!(fallback_err, DaemonError::RefreshFailed(_)));
}

#[test]
fn advisory_lockfile_enforces_single_instance_and_releases_on_drop() {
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
}

#[test]
fn default_socket_path_and_auto_spawn_builder_format_detached_args() {
    let default_sock = default_daemon_socket_path().unwrap();
    assert!(!default_sock.as_os_str().is_empty());

    let builder = DaemonAutoSpawnBuilder::new("/usr/local/bin/oms", "/tmp/oms-test/daemon.sock")
        .with_args(["daemon", "serve"])
        .with_state_db_path("/tmp/oms-test/daemon.sqlite")
        .with_idle_timeout(Duration::from_secs(300));
    let rendered = builder.rendered_args();
    assert_eq!(
        rendered,
        vec![
            "daemon",
            "serve",
            "--socket",
            "/tmp/oms-test/daemon.sock",
            "--state-db",
            "/tmp/oms-test/daemon.sqlite",
            "--idle-timeout-ms",
            "300000",
        ]
    );
    assert!(builder.build_command().is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_exit_controller_shuts_down_server_after_idle_window_only_when_unfrozen() {
    let controller = IdleExitController::new(Duration::from_millis(40));
    controller.on_connection_open();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!controller.should_exit(0, false));
    controller.on_connection_close();
    assert!(!controller.should_exit(0, false));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!controller.should_exit(1, false));
    assert!(!controller.should_exit(0, true));
    assert!(controller.should_exit(0, false));

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("idle-daemon.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn_with_idle_timeout(Some(Duration::from_millis(80)));

    // Ping keeps it alive briefly, then disconnect and let the 80ms idle watchdog shut down
    // the server without reconnecting and resetting the idle timer.
    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    let _pid = client.ping().await.unwrap();
    drop(client);

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        DaemonClient::connect(handle.socket_path()).await.is_err(),
        "idle daemon should shut down automatically once idle timeout elapses"
    );
    handle.shutdown().await;
}

#[test]
fn rotating_log_buffer_enforces_bounded_disk_budget_and_grep_filtering() {
    let tmp = tempfile::tempdir().unwrap();
    let log_dir = tmp.path().join("unit-logs");
    let mut buffer = RotatingLogBuffer::new(Some(log_dir.clone()), 512).unwrap();

    for idx in 0..40 {
        buffer.push_line(&format!("line-{idx:02} status=ok payload=0123456789abcdef"));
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

    let grep = regex::Regex::new("line-3[5-9]").unwrap();
    let filtered = buffer.tail_lines(10, Some(&grep));
    assert_eq!(filtered.len(), 5);
    assert!(filtered.first().unwrap().contains("line-35"));
    assert!(filtered.last().unwrap().contains("line-39"));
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

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn proc_unit_supervisor_tracks_log_regex_and_tcp_readiness_over_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("proc-daemon.sock");
    let log_root = tmp.path().join("unit-logs");
    let services = DaemonServices::new()
        .with_proc_supervisor(Arc::new(ProcUnitSupervisor::with_log_root(&log_root)));
    let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();
    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();

    // Bind a local TCP listener to satisfy the TCP readiness probe deterministically.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let _conn = tcp_listener.accept().await;
    });

    let spec = ProcUnitSpec {
        unit_id: "web-dev".to_owned(),
        scope_label: Some("project:demo".to_owned()),
        program: "/bin/sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            "echo 'booting service'; echo 'READY listening'; sleep 30".to_owned(),
        ],
        cwd: None,
        env: BTreeMap::new(),
        log_dir: None,
        readiness: ReadinessProbe::Both {
            host: "127.0.0.1".to_owned(),
            port: tcp_port,
            pattern: "READY listening".to_owned(),
            timeout_ms: 5_000,
        },
        restart_policy: UnitRestartPolicy::Never,
    };

    let started = client.start_unit(spec).await.unwrap();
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
        "unit should become ready once log regex and TCP probe both match: {ready_snapshot:?}"
    );
    assert_eq!(ready_snapshot.status, ProcUnitStatus::Ready);

    let units = client.list_units().await.unwrap();
    assert_eq!(units.len(), 1);
    let logs = client
        .unit_logs("web-dev", 50, Some("READY".to_owned()))
        .await
        .unwrap();
    assert_eq!(logs, vec!["READY listening".to_owned()]);

    let stopped = client.stop_unit("web-dev").await.unwrap();
    assert_eq!(stopped.status, ProcUnitStatus::Stopped);

    accept_task.abort();
    drop(client);
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mutex_registry_and_transcript_broker_coordinate_across_ipc_and_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("coord.sqlite");
    let sock_path = tmp.path().join("coord.sock");

    // Unit-level TTL expiry and monotonic epoch checks on MutexRegistry.
    let registry = MutexRegistry::new();
    let lock1 = registry
        .acquire("build:workspace", "sess-1", 500, 1_000)
        .unwrap();
    assert_eq!(lock1.lease_epoch, LeaseEpoch::initial());
    let conflict = registry.acquire("build:workspace", "sess-2", 500, 1_200);
    assert!(matches!(conflict, Err(DaemonError::MutexConflict(_))));
    // After expiry, sess-2 acquires with strictly incremented epoch.
    let lock2 = registry
        .acquire("build:workspace", "sess-2", 500, 1_600)
        .unwrap();
    assert_eq!(lock2.lease_epoch.as_u64(), 2);
    registry
        .release("build:workspace", "sess-2", lock2.lease_epoch, 1_700)
        .unwrap();
    assert_eq!(registry.list_active(1_750).len(), 0);

    // TranscriptBroker persistence across daemon restarts + workspace relocation.
    let entry = TranscriptIndexEntry {
        session_id: SessionId::new(42),
        workspace_root: "/workspaces/old-project".to_owned(),
        title: Some("Refactor storage".to_owned()),
        message_count: 14,
        updated_at_unix_ms: 1_735_000_000_000,
        digest_hex: "a".repeat(64),
    };
    {
        let store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let services =
            DaemonServices::for_user_persistent(store, Arc::new(oms_daemon::UnavailableRefresher))
                .unwrap();
        let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();
        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();

        let _lock = client
            .acquire_mutex("repo:sync", "engine-1", 30_000)
            .await
            .unwrap();
        let inspected = client.inspect_mutex("repo:sync").await.unwrap().unwrap();
        assert_eq!(inspected.holder_id.as_deref(), Some("engine-1"));
        client
            .release_mutex("repo:sync", "engine-1", inspected.lease_epoch)
            .await
            .unwrap();

        let updated_id = client.upsert_transcript(entry.clone()).await.unwrap();
        assert_eq!(updated_id, SessionId::new(42));
        let listed = client
            .list_transcripts(Some("/workspaces/old-project".to_owned()), 10)
            .await
            .unwrap();
        assert_eq!(listed, vec![entry.clone()]);

        drop(client);
        handle.shutdown().await;
    }

    // Reopen state store and verify TranscriptBroker hydrated and can relocate workspace paths.
    {
        let store = Arc::new(DaemonStateStore::open(&db_path).unwrap());
        let broker = TranscriptBroker::with_state_store(store).unwrap();
        assert_eq!(broker.get(SessionId::new(42)), Some(entry));
        let moved = broker
            .relocate_workspace("/workspaces/old-project", "/workspaces/new-project")
            .unwrap();
        assert_eq!(moved, 1);
        assert_eq!(
            broker.get(SessionId::new(42)).unwrap().workspace_root,
            "/workspaces/new-project"
        );
    }
}
