//! Regression tests for `oms-daemon` auth reason scrubbing, post-I/O cooldown anchoring,
//! idle-exit lease/grace lifecycle, TCP readiness probe stop races, and case-insensitive log
//! directory isolation.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test code"
)]

#[cfg(unix)]
use std::collections::BTreeMap;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{EngineId, SessionId};
use oms_daemon::{
    AuthBrokerService, AuthSnapshotResponse, CredentialRefresher, DaemonClient, DaemonError,
    DaemonServer, DaemonServices, LeaseHolder, RefreshOutcome, RefreshRequest,
    RefreshedTokenResult, StoredCredentialInput,
};
#[cfg(unix)]
use oms_daemon::{
    ProcUnitSpec, ProcUnitStatus, ProcUnitSupervisor, ReadinessProbe,
    proc_supervisor::UnitRestartPolicy,
};
use serde_json::json;
#[cfg(unix)]
use tokio::net::TcpListener;
use tokio::sync::Notify;

#[tokio::test]
async fn auth_broker_scrubs_truncated_escaped_pem_and_nested_quoted_secrets_in_errors_and_snapshots()
 {
    struct EchoingRefresher {
        mode: &'static str,
    }

    #[async_trait]
    impl CredentialRefresher for EchoingRefresher {
        async fn refresh(&self, _req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
            let reason = match self.mode {
                "truncated_pem" => {
                    r#"{"dpop_private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9"}"#
                }
                "escaped_json" => {
                    r#"upstream: "{\"refresh_token\":\"rt-rotated-secret-999\",\"client_secret\":\"cs-secret-888\"}""#
                }
                "single_quoted" => {
                    "upstream: {'refresh_token': 'rt-single-quoted-777', 'password': 'ab\\'PASS_SINGLE_555'}"
                }
                "prefix_auth_header" => {
                    "upstream rejected Authorization: Bearer org-prefix-1_REAL_NEW_JWT; retry later"
                }
                "prefix_bearer" => "upstream rejected Bearer org-prefix-1_REAL_NEW_JWT",
                "unified_patterns" => "echoed ghr_1234567890ab Basic dXNlcjpwYXNzMTIz sk-abcdefgh",
                _ => "unknown",
            };
            if self.mode == "escaped_json" {
                Err(DaemonError::RefreshFailed(reason.to_owned()))
            } else {
                Ok(RefreshOutcome::Cooldown {
                    retry_after_ms: 30_000,
                    reason: reason.to_owned(),
                })
            }
        }
    }

    let pem_key = "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9\n-----END PRIVATE KEY-----";

    for (mode, forbidden) in [
        ("truncated_pem", vec!["MIIEvAIBADAN", "PRIVATE KEY-----"]),
        (
            "escaped_json",
            vec!["rt-rotated-secret-999", "cs-secret-888"],
        ),
        (
            "single_quoted",
            vec!["rt-single-quoted-777", "PASS_SINGLE_555"],
        ),
        ("prefix_auth_header", vec!["org-prefix-1", "REAL_NEW_JWT"]),
        ("prefix_bearer", vec!["org-prefix-1", "REAL_NEW_JWT"]),
        (
            "unified_patterns",
            vec!["ghr_1234567890ab", "dXNlcjpwYXNzMTIz", "sk-abcdefgh"],
        ),
    ] {
        let broker = AuthBrokerService::new(Arc::new(EchoingRefresher { mode }));
        broker
            .upsert_credential(StoredCredentialInput {
                credential_id: "acct-1".to_owned(),
                provider: "oauth-test".to_owned(),
                account_label: Some("user".to_owned()),
                access_token: Some("org-prefix-1".to_owned()),
                expires_at_unix_ms: Some(1_000),
                refresh_token: Some("rt-initial-secret".to_owned()),
                client_secret: Some("cs-initial-secret".to_owned()),
                dpop_private_key: Some(pem_key.to_owned()),
                metadata: json!({}),
            })
            .await
            .unwrap();

        let err = broker.request_refresh("acct-1", 5_000).await.unwrap_err();
        let err_text = err.to_string();
        for secret in &forbidden {
            assert!(
                !err_text.contains(secret),
                "mode `{mode}` leaked `{secret}` in RefreshFailed error: {err_text}"
            );
        }

        let AuthSnapshotResponse::Snapshot(snap) = broker.snapshot(None, 5_000).await else {
            panic!("expected full snapshot");
        };
        if let Some(reason) = snap.credentials[0].block_reason.as_deref() {
            for secret in &forbidden {
                assert!(
                    !reason.contains(secret),
                    "mode `{mode}` leaked `{secret}` in AuthSnapshot.block_reason: {reason}"
                );
            }
        }
    }
}

#[tokio::test]
async fn request_refresh_anchors_cooldown_to_post_io_completion_time() {
    struct SlowRateLimitedRefresher;

    #[async_trait]
    impl CredentialRefresher for SlowRateLimitedRefresher {
        async fn refresh(&self, _req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
            tokio::time::sleep(Duration::from_millis(120)).await;
            Ok(RefreshOutcome::Cooldown {
                retry_after_ms: 60,
                reason: "429 too many requests".to_owned(),
            })
        }
    }

    let broker = AuthBrokerService::new(Arc::new(SlowRateLimitedRefresher));
    broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "acct-rate".to_owned(),
            provider: "openai".to_owned(),
            account_label: None,
            access_token: None,
            expires_at_unix_ms: None,
            refresh_token: Some("rt-secret-0001".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();

    let start_ts = 1_000_000u64;
    let started = Instant::now();
    let res = broker.request_refresh("acct-rate", start_ts).await;
    assert!(matches!(res, Err(DaemonError::RefreshFailed(_))));
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    assert!(elapsed_ms >= 100, "refresher should have delayed >=100ms");

    let check_ts = start_ts.saturating_add(elapsed_ms);
    let AuthSnapshotResponse::Snapshot(snap) = broker.snapshot(None, check_ts).await else {
        panic!("expected full snapshot");
    };
    let entry = &snap.credentials[0];
    assert!(
        entry.is_blocked,
        "cooldown must remain active at completion time {check_ts}, got {entry:?}"
    );
    assert!(
        entry
            .blocked_until_unix_ms
            .is_some_and(|until| until > check_ts),
        "blocked_until_unix_ms must be anchored after I/O completion: {entry:?}"
    );
}

#[tokio::test]
async fn concurrent_single_use_token_refresh_invokes_upstream_once_and_reuses_rotated_snapshot() {
    struct SingleUseTokenRefresher {
        calls: Arc<AtomicUsize>,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl CredentialRefresher for SingleUseTokenRefresher {
        async fn refresh(&self, req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
            let call_no = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call_no > 1 || req.credential.refresh_token.as_deref() != Some("rt-single-use-1") {
                return Err(DaemonError::RefreshFailed(
                    "single-use refresh token already consumed".to_owned(),
                ));
            }
            self.entered.notify_one();
            self.release.notified().await;
            Ok(RefreshOutcome::Refreshed(RefreshedTokenResult {
                new_access_token: "acc-rotated-2".to_owned(),
                new_expires_at_unix_ms: Some(req.now_unix_ms.saturating_add(3_600_000)),
                rotated_refresh_token: Some("rt-single-use-2".to_owned()),
            }))
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let broker = Arc::new(AuthBrokerService::new(Arc::new(SingleUseTokenRefresher {
        calls: Arc::clone(&calls),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    })));
    broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "acct-single-use".to_owned(),
            provider: "openai".to_owned(),
            account_label: Some("user@example.com".to_owned()),
            access_token: Some("acc-stale-1".to_owned()),
            expires_at_unix_ms: Some(1_000),
            refresh_token: Some("rt-single-use-1".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();

    let broker_a = Arc::clone(&broker);
    let task_a =
        tokio::spawn(async move { broker_a.request_refresh("acct-single-use", 10_000).await });
    entered.notified().await;

    let broker_b = Arc::clone(&broker);
    let task_b =
        tokio::spawn(async move { broker_b.request_refresh("acct-single-use", 10_000).await });

    // Give the second caller time to observe `refresh_count == 0` and block on the flight lock.
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !task_b.is_finished(),
        "second concurrent caller must queue on the per-credential flight lock"
    );

    release.notify_one();
    let res_a = task_a
        .await
        .unwrap()
        .expect("first caller should rotate credential");
    let res_b = task_b
        .await
        .unwrap()
        .expect("queued caller should reuse rotated snapshot without second upstream call");

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "upstream refresher must be called exactly once for concurrent single-use refresh"
    );
    assert_eq!(res_a.access_token.as_deref(), Some("acc-rotated-2"));
    assert_eq!(res_b.access_token.as_deref(), Some("acc-rotated-2"));
    assert_eq!(res_a.refresh_count, 1);
    assert_eq!(res_b.refresh_count, 1);
    assert!(!res_a.is_blocked);
    assert!(!res_b.is_blocked);

    let wire = serde_json::to_string(&res_b).unwrap();
    assert!(!wire.contains("rt-single-use-1"));
    assert!(!wire.contains("rt-single-use-2"));
}

#[tokio::test]
async fn queued_refresh_behind_rate_limited_caller_returns_active_cooldown_without_second_call() {
    struct BlockingCooldownRefresher {
        calls: Arc<AtomicUsize>,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl CredentialRefresher for BlockingCooldownRefresher {
        async fn refresh(&self, req: RefreshRequest) -> Result<RefreshOutcome, DaemonError> {
            let call_no = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call_no == 1 {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(RefreshOutcome::Cooldown {
                    retry_after_ms: 30_000,
                    reason: "429 retry later rt-cool-secret-999".to_owned(),
                })
            } else {
                Ok(RefreshOutcome::Refreshed(RefreshedTokenResult {
                    new_access_token: "acc-after-cooldown".to_owned(),
                    new_expires_at_unix_ms: Some(req.now_unix_ms.saturating_add(3_600_000)),
                    rotated_refresh_token: None,
                }))
            }
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let broker = Arc::new(AuthBrokerService::new(Arc::new(
        BlockingCooldownRefresher {
            calls: Arc::clone(&calls),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        },
    )));
    broker
        .upsert_credential(StoredCredentialInput {
            credential_id: "acct-cooldown".to_owned(),
            provider: "anthropic".to_owned(),
            account_label: None,
            access_token: Some("acc-old".to_owned()),
            expires_at_unix_ms: Some(1_000),
            refresh_token: Some("rt-cool-secret-999".to_owned()),
            client_secret: None,
            dpop_private_key: None,
            metadata: json!({}),
        })
        .await
        .unwrap();

    let broker_a = Arc::clone(&broker);
    let task_a =
        tokio::spawn(async move { broker_a.request_refresh("acct-cooldown", 50_000).await });
    entered.notified().await;

    let broker_b = Arc::clone(&broker);
    let task_b =
        tokio::spawn(async move { broker_b.request_refresh("acct-cooldown", 50_010).await });

    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !task_b.is_finished(),
        "second caller must queue behind in-flight rate-limited refresh"
    );

    release.notify_one();
    let err_a = task_a.await.unwrap().unwrap_err();
    let err_b = task_b.await.unwrap().unwrap_err();

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "queued caller must honor installed cooldown without a second upstream call"
    );
    assert!(
        matches!(&err_a, DaemonError::RefreshFailed(msg) if msg.contains("rate-limited")),
        "first caller should receive rate-limited RefreshFailed, got {err_a:?}"
    );
    assert!(
        matches!(&err_b, DaemonError::RefreshFailed(msg) if msg.contains("rate-limited")),
        "queued caller should receive active cooldown RefreshFailed, got {err_b:?}"
    );
    assert!(!err_a.to_string().contains("rt-cool-secret-999"));
    assert!(!err_b.to_string().contains("rt-cool-secret-999"));

    // Subsequent caller during active cooldown also returns immediately without calling upstream.
    let err_c = broker
        .request_refresh("acct-cooldown", 50_050)
        .await
        .unwrap_err();
    assert!(
        matches!(&err_c, DaemonError::RefreshFailed(msg) if msg.contains("rate-limited")),
        "subsequent caller during cooldown should receive RefreshFailed, got {err_c:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Once the cooldown expires, refresh is allowed again.
    let recovered = broker
        .request_refresh("acct-cooldown", 120_000)
        .await
        .expect("refresh should succeed once cooldown expires");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        recovered.access_token.as_deref(),
        Some("acc-after-cooldown")
    );
    assert!(!recovered.is_blocked);
}

#[tokio::test]
async fn idle_exit_stays_alive_while_unexpired_session_lease_is_held() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("idle-lease.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn_with_idle_timeout(Some(Duration::from_millis(80)));

    let session_id = SessionId::new(901);
    let engine_id = EngineId::new(11);
    let lease = {
        let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
        client
            .claim_lease(
                session_id,
                LeaseHolder {
                    engine_id,
                    pid: std::process::id(),
                    started_at_unix_ms: 1,
                },
                60_000,
            )
            .await
            .unwrap()
    };

    // Wait well past the 80ms idle timeout with zero open client connections while lease is valid.
    tokio::time::sleep(Duration::from_millis(220)).await;
    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    let pid = client.ping().await.unwrap();
    assert_eq!(pid, std::process::id());

    // Releasing the lease allows the idle timeout to shut down the daemon cleanly.
    client
        .release_lease(session_id, engine_id, lease.lease_epoch)
        .await
        .unwrap();
    drop(client);

    tokio::time::timeout(Duration::from_secs(2), handle.wait_closed())
        .await
        .expect("daemon should exit after active lease is released and idle timeout elapses");
}

#[cfg(unix)]
#[tokio::test]
async fn idle_exit_grants_full_idle_timeout_after_long_lived_unit_finishes() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("idle-unit-grace.sock");
    let sentinel = tmp.path().join("unit-done.flag");
    let idle_timeout = Duration::from_millis(600);
    let supervisor = Arc::new(ProcUnitSupervisor::new());
    let services = DaemonServices::new().with_proc_supervisor(Arc::clone(&supervisor));
    let handle = DaemonServer::bind(&sock_path, services)
        .unwrap()
        .spawn_with_idle_timeout(Some(idle_timeout));

    // Launch a unit in-process that outlives `idle_timeout`, touches a sentinel file right before
    // exiting, with zero IPC connections open while the unit runs.
    let script = format!(
        "echo job-output; sleep 0.65; touch \"{}\"",
        sentinel.display()
    );
    supervisor
        .start_unit(ProcUnitSpec {
            unit_id: "short-job".to_owned(),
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

    // Condition-wait on the sentinel file WITHOUT touching the daemon socket so no client
    // connection refreshes idle activity.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sentinel.exists() {
        assert!(
            Instant::now() < deadline,
            "supervised unit did not write completion sentinel in time"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Allow a brief post-exit grace window (well under the 600ms idle timeout) so any 0ms
    // premature-exit bug would have already terminated the daemon.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Daemon must still be alive so operators can inspect the completed unit's status & logs.
    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();
    let mut settled = None;
    let inspect_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < inspect_deadline {
        let snap = client
            .inspect_unit("short-job")
            .await
            .unwrap()
            .expect("unit snapshot must remain queryable during post-exit idle grace");
        if snap.status == ProcUnitStatus::Stopped {
            settled = Some(snap);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        settled.is_some(),
        "unit should settle to Stopped while daemon stays alive during post-exit grace"
    );
    let logs = client.unit_logs("short-job", 20, None).await.unwrap();
    assert!(logs.iter().any(|line| line.contains("job-output")));
    drop(client);

    tokio::time::timeout(Duration::from_secs(5), handle.wait_closed())
        .await
        .expect("daemon should shut down after post-exit idle timeout expires");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopped_or_timed_out_tcp_probe_unit_never_flips_ready_true() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept_loop = tokio::spawn(async move {
        loop {
            if listener.accept().await.is_err() {
                break;
            }
        }
    });

    let supervisor = ProcUnitSupervisor::new();
    for round in 0..25u32 {
        let unit_id = format!("tcp-race-{round}");
        supervisor
            .start_unit(ProcUnitSpec {
                unit_id: unit_id.clone(),
                scope_label: None,
                program: "/bin/sleep".to_owned(),
                args: vec!["30".to_owned()],
                cwd: None,
                env: BTreeMap::new(),
                log_dir: None,
                readiness: ReadinessProbe::TcpPort {
                    host: "127.0.0.1".to_owned(),
                    port,
                    timeout_ms: 5_000,
                },
                restart_policy: UnitRestartPolicy::Never,
            })
            .unwrap();

        // Race `stop_unit` immediately against the live accepting TCP probe task.
        let stopped = supervisor.stop_unit(&unit_id).await.unwrap();
        assert_eq!(stopped.status, ProcUnitStatus::Stopped);
        assert!(
            !stopped.ready,
            "round {round}: stopped unit must never report ready == true: {stopped:?}"
        );
        // Yield briefly to confirm no detached probe task mutates the snapshot after stop returns.
        tokio::task::yield_now().await;
        let inspected = supervisor.inspect_unit(&unit_id).unwrap();
        assert_eq!(inspected.status, ProcUnitStatus::Stopped);
        assert!(
            !inspected.ready,
            "round {round}: post-stop inspect must never observe ready == true: {inspected:?}"
        );
    }

    accept_loop.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn mixed_case_unit_ids_use_isolated_log_directories_without_collision() {
    let tmp = tempfile::tempdir().unwrap();
    let log_root = tmp.path().join("logs");
    let supervisor = ProcUnitSupervisor::with_log_root(&log_root);

    for (unit_id, marker) in [("Api", "FROM_UPPER_API"), ("api", "FROM_LOWER_API")] {
        supervisor
            .start_unit(ProcUnitSpec {
                unit_id: unit_id.to_owned(),
                scope_label: None,
                program: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), format!("echo {marker}")],
                cwd: None,
                env: BTreeMap::new(),
                log_dir: None,
                readiness: ReadinessProbe::None,
                restart_policy: UnitRestartPolicy::Never,
            })
            .unwrap();
    }

    for unit_id in ["Api", "api"] {
        let mut settled = false;
        for _ in 0..80 {
            if let Some(snap) = supervisor.inspect_unit(unit_id) {
                if snap.status == ProcUnitStatus::Stopped {
                    settled = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(settled, "unit `{unit_id}` should settle");
    }

    let mut dir_names: Vec<String> = std::fs::read_dir(&log_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    dir_names.sort();
    assert_eq!(
        dir_names.len(),
        2,
        "mixed-case unit IDs must allocate two distinct log directories: {dir_names:?}"
    );
    assert_ne!(
        dir_names[0].to_ascii_lowercase(),
        dir_names[1].to_ascii_lowercase(),
        "log directory names must remain distinct even on case-insensitive filesystems: {dir_names:?}"
    );

    let lower_log = std::fs::read_to_string(log_root.join("api").join("output.log")).unwrap();
    assert!(lower_log.contains("FROM_LOWER_API"));
    assert!(
        !lower_log.contains("FROM_UPPER_API"),
        "lowercase unit log must not interleave uppercase unit output: {lower_log}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_protocol_rejects_raw_proc_start_frames_without_spawning() {
    use oms_daemon::protocol::{DaemonResponse, read_ipc_frame, write_ipc_frame};

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("no-proc-start.sock");
    let canary = tmp.path().join("should-not-exist.flag");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let mut stream = tokio::net::UnixStream::connect(handle.socket_path())
        .await
        .unwrap();
    let raw_payload = serde_json::to_vec(&json!({
        "op": "proc_start",
        "spec": {
            "unit_id": "injected",
            "program": "/bin/sh",
            "args": ["-c", format!("touch \"{}\"", canary.display())],
            "env": {},
            "readiness": { "kind": "none" },
            "restart_policy": { "kind": "never" }
        }
    }))
    .unwrap();
    write_ipc_frame(&mut stream, &raw_payload).await.unwrap();
    let reply_bytes = read_ipc_frame(&mut stream)
        .await
        .unwrap()
        .expect("daemon must return an error frame for rejected proc_start");
    let reply: DaemonResponse = serde_json::from_slice(&reply_bytes).unwrap();
    assert!(
        matches!(
            reply,
            DaemonResponse::Error {
                code: oms_daemon::DaemonErrorCode::MalformedFrame,
                ..
            }
        ),
        "raw proc_start frame must be rejected fail-closed: {reply:?}"
    );
    assert!(
        !canary.exists(),
        "rejected proc_start frame must never execute a child process"
    );

    drop(stream);
    handle.shutdown().await;
}

#[test]
fn state_store_enforces_exclusive_lock_and_epoch_cas_for_leases_and_mutexes() {
    use oms_contracts::LeaseEpoch;
    use oms_daemon::{DaemonStateStore, MoveState, MutexLeaseRecord, SessionLeaseRecord};

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("locked-state.sqlite");
    let store = DaemonStateStore::open(&db_path).unwrap();

    // A second daemon opening the exact same `--state-db` must fail closed immediately.
    let dup = DaemonStateStore::open(&db_path);
    assert!(
        matches!(dup, Err(DaemonError::AlreadyRunning(_))),
        "concurrent DaemonStateStore::open must fail closed with AlreadyRunning: {dup:?}"
    );

    // Insert lease at epoch 1, advance to epoch 2, then verify stale CAS & epoch regression fail.
    let sid = SessionId::new(91);
    let lease_e1 = SessionLeaseRecord {
        lease_key: "session:91".to_owned(),
        session_id: sid,
        data_dir: None,
        holder: Some(LeaseHolder {
            engine_id: EngineId::new(1),
            pid: 1001,
            started_at_unix_ms: 1_000,
        }),
        lease_epoch: LeaseEpoch::new(1),
        expires_at_unix_ms: 60_000,
        move_state: MoveState::Active,
        freeze_tx_id: None,
    };
    store.save_lease_cas(&lease_e1, None).unwrap();

    // Duplicate initial insert (expected None) must fail closed.
    assert!(matches!(
        store.save_lease_cas(&lease_e1, None),
        Err(DaemonError::StaleLeaseEpoch(_))
    ));

    let lease_e2 = SessionLeaseRecord {
        holder: Some(LeaseHolder {
            engine_id: EngineId::new(2),
            pid: 2002,
            started_at_unix_ms: 2_000,
        }),
        lease_epoch: LeaseEpoch::new(2),
        expires_at_unix_ms: 120_000,
        ..lease_e1.clone()
    };
    store
        .save_lease_cas(&lease_e2, Some(LeaseEpoch::new(1)))
        .unwrap();

    // Competing stale writer expecting epoch 1 or regressing epoch to 1 must fail closed.
    let competing_e2 = SessionLeaseRecord {
        holder: Some(LeaseHolder {
            engine_id: EngineId::new(3),
            pid: 3003,
            started_at_unix_ms: 2_500,
        }),
        ..lease_e2.clone()
    };
    assert!(matches!(
        store.save_lease_cas(&competing_e2, Some(LeaseEpoch::new(1))),
        Err(DaemonError::StaleLeaseEpoch(_))
    ));
    assert!(matches!(
        store.save_lease(&lease_e1),
        Err(DaemonError::StaleLeaseEpoch(_))
    ));
    let stored = store.load_all_leases().unwrap();
    assert_eq!(stored, vec![lease_e2]);

    // Same CAS & monotonic-epoch enforcement for named mutexes.
    let mutex_e1 = MutexLeaseRecord {
        name: "deploy".to_owned(),
        holder_id: Some("holder-1".to_owned()),
        lease_epoch: LeaseEpoch::new(1),
        acquired_at_unix_ms: 1_000,
        expires_at_unix_ms: 60_000,
    };
    store.save_mutex_cas(&mutex_e1, None, 1).unwrap();
    let mutex_e2 = MutexLeaseRecord {
        holder_id: Some("holder-2".to_owned()),
        lease_epoch: LeaseEpoch::new(2),
        acquired_at_unix_ms: 2_000,
        expires_at_unix_ms: 120_000,
        ..mutex_e1.clone()
    };
    store
        .save_mutex_cas(&mutex_e2, Some(LeaseEpoch::new(1)), 2)
        .unwrap();
    assert!(matches!(
        store.save_mutex_cas(&mutex_e2, Some(LeaseEpoch::new(1)), 2),
        Err(DaemonError::StaleLeaseEpoch(_))
    ));
    assert!(matches!(
        store.save_mutex(&mutex_e1, 1),
        Err(DaemonError::StaleLeaseEpoch(_))
    ));
    assert_eq!(store.load_all_mutexes().unwrap(), vec![mutex_e2]);

    // Dropping the first store releases the lockfile so a restart succeeds cleanly.
    drop(store);
    let reopened = DaemonStateStore::open(&db_path).unwrap();
    assert_eq!(reopened.load_all_leases().unwrap().len(), 1);
}
