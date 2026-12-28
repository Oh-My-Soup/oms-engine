//! Integration tests for `oms-daemon`'s pluggable `DaemonWorkerModule` / `WorkerDispatchRouter`
//! and non-mutating `session lease` probe helper.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "integration tests"
)]

use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{EngineId, SessionId};
use oms_daemon::{
    DaemonClient, DaemonServer, DaemonServices, DaemonWorkerModule, LeaseHolder,
    WorkerDispatchRouter, WorkerHealth, WorkerHealthStatus, WorkerHostError, WorkerRequest,
    WorkerResponse, WorkerRouterConfig,
};
use serde_json::{Value, json};
use tokio::sync::{Barrier, Notify};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _clean = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

struct MockWorker {
    name: &'static str,
    ops: &'static [&'static str],
    active: AtomicUsize,
    peak_active: AtomicUsize,
    calls: AtomicUsize,
    shutdown_called: AtomicBool,
    shutdown_completed: AtomicBool,
    post_shutdown_entries: AtomicUsize,
    gate: Option<Arc<Notify>>,
    entered: Option<Arc<Notify>>,
    barrier: Option<Arc<Barrier>>,
    sleep_for: Option<Duration>,
    shutdown_sleep_for: Option<Duration>,
    shutdown_error: Option<&'static str>,
    oversized_response: bool,
    spoof_response_worker: Option<&'static str>,
    spoof_response_op: Option<&'static str>,
}

impl MockWorker {
    fn new(name: &'static str, ops: &'static [&'static str]) -> Self {
        Self {
            name,
            ops,
            active: AtomicUsize::new(0),
            peak_active: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            shutdown_called: AtomicBool::new(false),
            shutdown_completed: AtomicBool::new(false),
            post_shutdown_entries: AtomicUsize::new(0),
            gate: None,
            entered: None,
            barrier: None,
            sleep_for: None,
            shutdown_sleep_for: None,
            shutdown_error: None,
            oversized_response: false,
            spoof_response_worker: None,
            spoof_response_op: None,
        }
    }
}

#[async_trait]
impl DaemonWorkerModule for MockWorker {
    fn name(&self) -> &str {
        self.name
    }

    fn supported_ops(&self) -> &[&str] {
        self.ops
    }

    async fn handle_request(&self, req: WorkerRequest) -> Result<WorkerResponse, WorkerHostError> {
        if self.shutdown_called.load(Ordering::SeqCst) {
            self.post_shutdown_entries.fetch_add(1, Ordering::SeqCst);
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        let now_active = self.active.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        let mut current_peak = self.peak_active.load(Ordering::SeqCst);
        while now_active > current_peak {
            match self.peak_active.compare_exchange(
                current_peak,
                now_active,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(observed) => current_peak = observed,
            }
        }

        if let Some(entered) = &self.entered {
            entered.notify_waiters();
        }
        if let Some(barrier) = &self.barrier {
            barrier.wait().await;
        }
        if let Some(gate) = &self.gate {
            gate.notified().await;
        }
        if let Some(delay) = self.sleep_for {
            tokio::time::sleep(delay).await;
        }

        self.active.fetch_sub(1, Ordering::SeqCst);

        let payload: Value = if self.oversized_response {
            json!({ "blob": "x".repeat(2_048) })
        } else {
            json!({
                "echo": req.payload,
                "request_id": req.request_id,
            })
        };
        Ok(WorkerResponse {
            worker: self
                .spoof_response_worker
                .map_or(req.worker, ToOwned::to_owned),
            op: self.spoof_response_op.map_or(req.op, ToOwned::to_owned),
            payload,
        })
    }

    async fn health(&self) -> WorkerHealth {
        WorkerHealth {
            worker: self.name.to_owned(),
            status: WorkerHealthStatus::Healthy,
            message: Some("ready".to_owned()),
            supported_ops: self.ops.iter().map(|op| (*op).to_owned()).collect(),
        }
    }

    async fn shutdown(&self) -> Result<(), WorkerHostError> {
        self.shutdown_called.store(true, Ordering::SeqCst);
        if let Some(delay) = self.shutdown_sleep_for {
            tokio::time::sleep(delay).await;
        }
        self.shutdown_completed.store(true, Ordering::SeqCst);
        if let Some(message) = self.shutdown_error {
            return Err(WorkerHostError::ShutdownFailure {
                worker: self.name.to_owned(),
                message: message.to_owned(),
            });
        }
        Ok(())
    }
}

#[tokio::test]
async fn worker_router_enforces_deduplication_and_rejects_unknown_workers_and_ops() {
    let router = WorkerDispatchRouter::new();
    let worker = Arc::new(MockWorker::new("lsp", &["hover", "definition"]));

    let desc = router.register(worker.clone()).unwrap();
    assert_eq!(desc.name, "lsp");
    assert_eq!(desc.supported_ops, vec!["definition", "hover"]);

    // Duplicate worker registration fails closed.
    assert!(matches!(
        router.register(worker.clone()),
        Err(WorkerHostError::DuplicateWorker { .. })
    ));

    // Duplicate op inside a worker fails closed.
    let dup_op_worker = Arc::new(MockWorker::new("dup-ops", &["ping", "ping"]));
    assert!(matches!(
        router.register(dup_op_worker),
        Err(WorkerHostError::DuplicateOp { .. })
    ));

    // Empty supported ops fails closed.
    let empty_ops_worker = Arc::new(MockWorker::new("empty-ops", &[]));
    assert!(matches!(
        router.register(empty_ops_worker),
        Err(WorkerHostError::EmptySupportedOps { .. })
    ));

    // Invalid worker / op names fail closed.
    for bad_name in ["", "BadCaps", "../escape", "has space"] {
        let bad = Arc::new(MockWorker::new(bad_name, &["ok"]));
        assert!(matches!(
            router.register(bad),
            Err(WorkerHostError::InvalidWorkerName { .. })
        ));
    }
    for bad_ops in [&[""][..], &["BadOp"][..], &["../op"][..], &["op space"][..]] {
        let bad = Arc::new(MockWorker::new("good-worker", bad_ops));
        assert!(matches!(
            router.register(bad),
            Err(WorkerHostError::InvalidOpName { .. })
        ));
    }

    // Valid dispatch succeeds.
    let reply = router
        .dispatch("lsp", "hover", json!({ "line": 42 }))
        .await
        .unwrap();
    assert_eq!(reply.worker, "lsp");
    assert_eq!(reply.op, "hover");
    assert_eq!(
        reply.payload.pointer("/echo/line").and_then(Value::as_i64),
        Some(42)
    );

    // Unknown worker and unknown op fail closed without touching the worker.
    assert!(matches!(
        router.dispatch("unknown-worker", "hover", json!({})).await,
        Err(WorkerHostError::UnknownWorker { .. })
    ));
    assert!(matches!(
        router.dispatch("lsp", "unsupported-op", json!({})).await,
        Err(WorkerHostError::UnknownOp { .. })
    ));
    assert_eq!(worker.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn worker_router_enforces_payload_bounds_concurrency_semaphore_and_request_timeout() {
    let config = WorkerRouterConfig {
        max_payload_bytes: 256,
        max_concurrent_requests: 2,
        request_timeout: Duration::from_millis(120),
        shutdown_drain_timeout: Duration::from_secs(2),
        fail_fast_when_overloaded: true,
    };
    let router = Arc::new(WorkerDispatchRouter::with_config(config).unwrap());

    // 1. Oversized request payload rejected before calling worker.
    let mut big_resp_worker = MockWorker::new("big-resp", &["echo"]);
    big_resp_worker.oversized_response = true;
    let big_resp_worker = Arc::new(big_resp_worker);
    router.register(big_resp_worker.clone()).unwrap();

    let huge_payload = json!({ "data": "a".repeat(1_024) });
    assert!(matches!(
        router.dispatch("big-resp", "echo", huge_payload).await,
        Err(WorkerHostError::PayloadTooLarge { .. })
    ));
    assert_eq!(big_resp_worker.calls.load(Ordering::SeqCst), 0);

    // 2. Oversized response payload rejected fail-closed.
    assert!(matches!(
        router.dispatch("big-resp", "echo", json!({})).await,
        Err(WorkerHostError::ResponseTooLarge { .. })
    ));

    // 3. Concurrency semaphore caps in-flight requests at 2 and rejects 3rd under fail_fast.
    let gate = Arc::new(Notify::new());
    let entered = Arc::new(Notify::new());
    let mut gated_worker = MockWorker::new("gated", &["hold"]);
    gated_worker.gate = Some(Arc::clone(&gate));
    gated_worker.entered = Some(Arc::clone(&entered));
    let gated_worker = Arc::new(gated_worker);
    router.register(gated_worker.clone()).unwrap();

    let r1 = {
        let router = Arc::clone(&router);
        tokio::spawn(async move { router.dispatch("gated", "hold", json!({})).await })
    };
    let r2 = {
        let router = Arc::clone(&router);
        tokio::spawn(async move { router.dispatch("gated", "hold", json!({})).await })
    };

    // Wait until both permits are actively held.
    while router.in_flight_count() < 2 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(matches!(
        router.dispatch("gated", "hold", json!({})).await,
        Err(WorkerHostError::Overloaded { max_concurrent: 2 })
    ));
    assert_eq!(gated_worker.peak_active.load(Ordering::SeqCst), 2);
    gate.notify_waiters();
    r1.await.unwrap().unwrap();
    r2.await.unwrap().unwrap();

    // 4. Slow worker hits per-request timeout deadline (`CS-37`).
    let mut slow_worker = MockWorker::new("slow", &["sleep"]);
    slow_worker.sleep_for = Some(Duration::from_secs(5));
    router.register(Arc::new(slow_worker)).unwrap();
    assert!(matches!(
        router
            .dispatch_with_timeout("slow", "sleep", json!({}), Some(Duration::from_millis(40)))
            .await,
        Err(WorkerHostError::RequestTimedOut { .. })
    ));
}

#[tokio::test]
async fn worker_router_drains_in_flight_requests_and_shuts_down_all_workers_cleanly() {
    let router = Arc::new(WorkerDispatchRouter::new());
    let gate = Arc::new(Notify::new());
    let mut inflight_worker = MockWorker::new("draining", &["work"]);
    inflight_worker.gate = Some(Arc::clone(&gate));
    let inflight_worker = Arc::new(inflight_worker);
    let secondary_worker = Arc::new(MockWorker::new("secondary", &["ping"]));
    router.register(inflight_worker.clone()).unwrap();
    router.register(secondary_worker.clone()).unwrap();

    let inflight_task = {
        let router = Arc::clone(&router);
        tokio::spawn(async move { router.dispatch("draining", "work", json!({})).await })
    };

    while router.in_flight_count() == 0 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let shutdown_task = {
        let router = Arc::clone(&router);
        tokio::spawn(async move { router.shutdown().await })
    };

    while !router.is_shutting_down() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    // New requests are rejected immediately while shutting down.
    assert!(matches!(
        router.dispatch("secondary", "ping", json!({})).await,
        Err(WorkerHostError::ShuttingDown)
    ));
    // Worker shutdown must NOT have fired before the in-flight request drained!
    assert!(!inflight_worker.shutdown_called.load(Ordering::SeqCst));

    gate.notify_waiters();
    inflight_task.await.unwrap().unwrap();
    shutdown_task.await.unwrap().unwrap();

    assert_eq!(router.in_flight_count(), 0);
    assert!(inflight_worker.shutdown_called.load(Ordering::SeqCst));
    assert!(secondary_worker.shutdown_called.load(Ordering::SeqCst));
}

#[tokio::test]
async fn daemon_ipc_serves_pluggable_workers_and_non_mutating_session_lease_probe() {
    let dir = TestTempDir::new("oms-daemon-worker-probe");
    let sock_path = dir.path().join("daemon.sock");
    let data_dir = dir.path().join("profile-a");
    fs::create_dir_all(&data_dir).unwrap();

    let router = Arc::new(WorkerDispatchRouter::new());
    let echo_worker = Arc::new(MockWorker::new("transcripts", &["index", "query"]));
    router.register(echo_worker.clone()).unwrap();

    let services = DaemonServices::new().with_workers(router);
    let handle = DaemonServer::bind(&sock_path, services).unwrap().spawn();

    let mut client = DaemonClient::connect(handle.socket_path()).await.unwrap();

    // 1. Worker IPC: list, health, dispatch, fail-closed unknown op.
    let listed = client.list_workers().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed.first().unwrap().name, "transcripts");
    let health = client.worker_health("transcripts").await.unwrap();
    assert_eq!(health.status, WorkerHealthStatus::Healthy);
    let dispatched = client
        .dispatch_worker("transcripts", "query", json!({ "q": "xdev" }))
        .await
        .unwrap();
    assert_eq!(
        dispatched
            .payload
            .pointer("/echo/q")
            .and_then(Value::as_str),
        Some("xdev")
    );
    assert!(
        client
            .dispatch_worker("transcripts", "nonexistent", json!({}))
            .await
            .is_err()
    );

    // 2. Non-mutating session lease probe classifies held, free, and frozen (unknown) without
    //    bumping epochs or taking leases.
    let sid_held = SessionId::new(1);
    let sid_frozen = SessionId::new(2);
    let sid_free = SessionId::new(3);

    let claimed = client
        .acquire_session_lease_for_dir(
            &data_dir,
            sid_held,
            LeaseHolder {
                engine_id: EngineId::new(10),
                pid: 1234,
                started_at_unix_ms: 1_735_000_000_000,
            },
            60_000,
        )
        .await
        .unwrap();

    let frozen_key = oms_daemon::SessionLeaseKey::for_dir(&data_dir, sid_frozen).unwrap();
    let frozen_lease = client
        .claim_lease_for_key(
            &frozen_key,
            LeaseHolder {
                engine_id: EngineId::new(11),
                pid: 1235,
                started_at_unix_ms: 1_735_000_000_000,
            },
            1, // expires immediately so once frozen it reports unknown rather than held
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    client
        .freeze_session_for_key(&frozen_key, "tx-probe")
        .await
        .unwrap();

    let probe = client
        .probe_session_leases(Some(&data_dir), &[sid_held, sid_frozen, sid_free])
        .await
        .unwrap();
    assert_eq!(probe.held, vec![sid_held]);
    assert_eq!(probe.unknown, vec![sid_frozen]);
    assert_eq!(probe.free, vec![sid_free]);

    // Confirm probe did NOT mutate lease epochs or acquire sid_free!
    let after_held = client
        .inspect_lease_for_key(&oms_daemon::SessionLeaseKey::for_dir(&data_dir, sid_held).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_held.lease_epoch, claimed.lease_epoch);
    let after_frozen = client
        .inspect_lease_for_key(&frozen_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_frozen.lease_epoch, frozen_lease.lease_epoch);
    assert!(
        client
            .inspect_lease_for_key(
                &oms_daemon::SessionLeaseKey::for_dir(&data_dir, sid_free).unwrap()
            )
            .await
            .unwrap()
            .is_none()
    );

    handle.shutdown().await;
    assert!(echo_worker.shutdown_called.load(Ordering::SeqCst));
}

#[tokio::test]
async fn worker_router_rejects_spoofed_response_identity_and_aborts_oversized_payload_early() {
    let config = WorkerRouterConfig {
        max_payload_bytes: 64,
        max_concurrent_requests: 4,
        request_timeout: Duration::from_secs(2),
        shutdown_drain_timeout: Duration::from_secs(1),
        fail_fast_when_overloaded: true,
    };
    let router = WorkerDispatchRouter::with_config(config).unwrap();

    let mut spoof_worker = MockWorker::new("spoof-worker", &["echo"]);
    spoof_worker.spoof_response_worker = Some("other-worker");
    router.register(Arc::new(spoof_worker)).unwrap();

    let mut spoof_op = MockWorker::new("spoof-op", &["echo"]);
    spoof_op.spoof_response_op = Some("other-op");
    router.register(Arc::new(spoof_op)).unwrap();

    assert!(matches!(
        router.dispatch("spoof-worker", "echo", json!({})).await,
        Err(WorkerHostError::WorkerFailure { .. })
    ));
    assert!(matches!(
        router.dispatch("spoof-op", "echo", json!({})).await,
        Err(WorkerHostError::WorkerFailure { .. })
    ));

    // A large JSON array (10,000 integers, ~50 KiB serialized) must abort immediately upon
    // crossing `max_payload_bytes` (64), proving zero full-buffer serialization allocation.
    let huge_array = Value::Array((0..10_000).map(|idx| json!(idx)).collect());
    let err = router
        .dispatch("spoof-worker", "echo", huge_array)
        .await
        .unwrap_err();
    match err {
        WorkerHostError::PayloadTooLarge { bytes, max_bytes } => {
            assert_eq!(max_bytes, 64);
            assert!(bytes > 64);
            assert!(
                bytes < 128,
                "streaming byte counter must abort immediately after crossing limit, got {bytes}"
            );
        }
        other => panic!("expected PayloadTooLarge, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn worker_router_concurrent_dispatch_and_shutdown_has_no_lost_wakeup_or_toctou() {
    for _round in 0..40 {
        let config = WorkerRouterConfig {
            max_payload_bytes: 1_024,
            max_concurrent_requests: 8,
            request_timeout: Duration::from_secs(2),
            shutdown_drain_timeout: Duration::from_secs(2),
            fail_fast_when_overloaded: false,
        };
        let router = Arc::new(WorkerDispatchRouter::with_config(config).unwrap());
        let mut worker = MockWorker::new("racer", &["ping"]);
        worker.sleep_for = Some(Duration::from_millis(1));
        let worker = Arc::new(worker);
        router.register(worker.clone()).unwrap();

        let mut dispatch_handles = Vec::new();
        for _task in 0..8 {
            let router_clone = Arc::clone(&router);
            dispatch_handles.push(tokio::spawn(async move {
                let _outcome = router_clone.dispatch("racer", "ping", json!({})).await;
            }));
        }

        let started = std::time::Instant::now();
        let shutdown_result = router.shutdown().await;
        let elapsed = started.elapsed();

        for handle in dispatch_handles {
            handle.await.unwrap();
        }

        assert!(
            shutdown_result.is_ok(),
            "shutdown must drain cleanly without timeout: {shutdown_result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "shutdown took {elapsed:?}, indicating a lost wakeup"
        );
        assert_eq!(
            worker.post_shutdown_entries.load(Ordering::SeqCst),
            0,
            "zero requests may enter handle_request after worker.shutdown() starts"
        );
    }
}

#[tokio::test]
async fn worker_router_shutdown_shares_single_drain_deadline_across_slow_workers() {
    let config = WorkerRouterConfig {
        max_payload_bytes: 1_024,
        max_concurrent_requests: 4,
        request_timeout: Duration::from_secs(2),
        shutdown_drain_timeout: Duration::from_millis(80),
        fail_fast_when_overloaded: true,
    };
    let router = WorkerDispatchRouter::with_config(config).unwrap();

    for name in ["slow-1", "slow-2", "slow-3", "slow-4", "slow-5", "slow-6"] {
        let mut worker = MockWorker::new(name, &["noop"]);
        worker.shutdown_sleep_for = Some(Duration::from_secs(5));
        router.register(Arc::new(worker)).unwrap();
    }

    let started = std::time::Instant::now();
    let result = router.shutdown().await;
    let elapsed = started.elapsed();

    assert!(matches!(
        result,
        Err(WorkerHostError::ShutdownFailure { .. })
    ));
    assert!(
        elapsed < Duration::from_millis(350),
        "6 slow workers must share one 80ms drain deadline (elapsed: {elapsed:?})"
    );
}

#[tokio::test]
async fn worker_router_shutdown_invokes_all_modules_after_drain_deadline_exhausted() {
    let config = WorkerRouterConfig {
        max_payload_bytes: 1_024,
        max_concurrent_requests: 4,
        request_timeout: Duration::from_secs(5),
        shutdown_drain_timeout: Duration::from_millis(50),
        fail_fast_when_overloaded: true,
    };
    let router = Arc::new(WorkerDispatchRouter::with_config(config).unwrap());

    let gate = Arc::new(Notify::new());
    let entered = Arc::new(Notify::new());

    let mut stuck_worker = MockWorker::new("stuck", &["hold"]);
    stuck_worker.gate = Some(Arc::clone(&gate));
    stuck_worker.entered = Some(Arc::clone(&entered));
    stuck_worker.shutdown_sleep_for = Some(Duration::from_millis(10));
    let stuck_worker = Arc::new(stuck_worker);

    let mut cleanup_a = MockWorker::new("cleanup-a", &["ping"]);
    cleanup_a.shutdown_sleep_for = Some(Duration::from_millis(10));
    let cleanup_a = Arc::new(cleanup_a);

    let mut cleanup_b = MockWorker::new("cleanup-b", &["ping"]);
    cleanup_b.shutdown_sleep_for = Some(Duration::from_millis(10));
    cleanup_b.shutdown_error = Some("secondary module shutdown error");
    let cleanup_b = Arc::new(cleanup_b);

    router.register(stuck_worker.clone()).unwrap();
    router.register(cleanup_a.clone()).unwrap();
    router.register(cleanup_b.clone()).unwrap();

    // Register the `entered` waiter before spawning so the in-flight entry notification cannot race.
    let entered_wait = entered.notified();
    tokio::pin!(entered_wait);
    entered_wait.as_mut().enable();

    let inflight_task = {
        let router = Arc::clone(&router);
        tokio::spawn(async move { router.dispatch("stuck", "hold", json!({})).await })
    };
    entered_wait.await;
    assert_eq!(router.in_flight_count(), 1);

    // In-flight request blocks beyond `shutdown_drain_timeout` (50ms), exhausting the drain phase;
    // every registered module must STILL get its own bounded shutdown phase and complete cleanup,
    // while the first error (drain timeout) is preserved.
    let shutdown_err = router.shutdown().await.unwrap_err();
    match shutdown_err {
        WorkerHostError::ShutdownFailure { worker, message } => {
            assert_eq!(
                worker, "*",
                "drain timeout must be preserved as first error"
            );
            assert!(
                message.contains("draining"),
                "expected drain timeout message, got `{message}`"
            );
        }
        other => panic!("expected drain ShutdownFailure, got {other:?}"),
    }

    for (label, worker) in [
        ("stuck", &stuck_worker),
        ("cleanup-a", &cleanup_a),
        ("cleanup-b", &cleanup_b),
    ] {
        assert!(
            worker.shutdown_called.load(Ordering::SeqCst),
            "module `{label}` must record a shutdown call even after drain timeout"
        );
        assert!(
            worker.shutdown_completed.load(Ordering::SeqCst),
            "module `{label}` must complete async shutdown inside its dedicated phase budget"
        );
    }

    gate.notify_waiters();
    inflight_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn worker_router_shutdown_runs_modules_concurrently_and_preserves_first_module_error() {
    let config = WorkerRouterConfig {
        max_payload_bytes: 1_024,
        max_concurrent_requests: 4,
        request_timeout: Duration::from_secs(2),
        shutdown_drain_timeout: Duration::from_millis(80),
        fail_fast_when_overloaded: true,
    };
    let router = WorkerDispatchRouter::with_config(config).unwrap();

    let mut worker_a = MockWorker::new("a-ok", &["noop"]);
    worker_a.shutdown_sleep_for = Some(Duration::from_millis(15));
    let worker_a = Arc::new(worker_a);

    let mut worker_b = MockWorker::new("b-err", &["noop"]);
    worker_b.shutdown_sleep_for = Some(Duration::from_millis(15));
    worker_b.shutdown_error = Some("b-err cleanup failed");
    let worker_b = Arc::new(worker_b);

    let mut worker_c = MockWorker::new("c-hung", &["noop"]);
    worker_c.shutdown_sleep_for = Some(Duration::from_secs(5));
    let worker_c = Arc::new(worker_c);

    let mut worker_d = MockWorker::new("d-fast-err", &["noop"]);
    worker_d.shutdown_error = Some("d-fast-err cleanup failed");
    let worker_d = Arc::new(worker_d);

    router.register(worker_a.clone()).unwrap();
    router.register(worker_b.clone()).unwrap();
    router.register(worker_c.clone()).unwrap();
    router.register(worker_d.clone()).unwrap();

    let started = std::time::Instant::now();
    let result = router.shutdown().await;
    let elapsed = started.elapsed();

    assert_eq!(
        result,
        Err(WorkerHostError::ShutdownFailure {
            worker: "b-err".to_owned(),
            message: "b-err cleanup failed".to_owned(),
        }),
        "first failing worker in deterministic registration order must be preserved"
    );
    assert!(
        elapsed < Duration::from_millis(350),
        "concurrent module shutdown phase must complete under one 80ms deadline (elapsed: {elapsed:?})"
    );
    assert!(worker_a.shutdown_called.load(Ordering::SeqCst));
    assert!(worker_a.shutdown_completed.load(Ordering::SeqCst));
    assert!(worker_b.shutdown_called.load(Ordering::SeqCst));
    assert!(worker_b.shutdown_completed.load(Ordering::SeqCst));
    assert!(worker_c.shutdown_called.load(Ordering::SeqCst));
    assert!(!worker_c.shutdown_completed.load(Ordering::SeqCst));
    assert!(worker_d.shutdown_called.load(Ordering::SeqCst));
    assert!(worker_d.shutdown_completed.load(Ordering::SeqCst));
}
