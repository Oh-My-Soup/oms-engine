//! Tests of the daemon through its socket and its public services.

#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::time::Duration;

use oms_contracts::{EngineId, LeaseEpoch, SessionId};
use oms_daemon::{
    AuthSnapshotResponse, DaemonClient, DaemonError, DaemonServer, DaemonServices, LeaseHolder,
    MAX_IPC_FRAME, MoveState, RedactedCredentialEntry, RefreshedTokenResult, SessionLeaseService,
    StoredCredentialInput, format_lane_key, read_ipc_frame, redact_for_wire, write_ipc_frame,
};
use oms_platform_ipc::LocalStream;
use serde_json::json;
use tokio::io::AsyncWriteExt;

fn holder(engine_id: u64, pid: u32) -> LeaseHolder {
    LeaseHolder {
        engine_id: EngineId::new(engine_id),
        pid,
        started_at_unix_ms: 1_700_000_000_000,
    }
}

#[tokio::test]
async fn an_oversized_frame_is_rejected_before_allocation() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("oms-daemon.sock");

    let server = DaemonServer::bind(&sock_path, DaemonServices::new()).unwrap();
    let handle = server.spawn();

    // Normal ping succeeds
    let mut client = DaemonClient::connect(&sock_path).await.unwrap();
    let pid = client.ping().await.unwrap();
    assert_eq!(pid, std::process::id());

    // Hostile peer advertises a 500 MiB uint32_be length header without sending payload;
    // daemon MUST reject BEFORE allocation and reply with FrameTooLarge error!
    let mut raw_stream = LocalStream::connect(&sock_path).await.unwrap();
    let oversized_len = u32::try_from(MAX_IPC_FRAME).unwrap() + 1;
    raw_stream
        .write_all(&oversized_len.to_be_bytes())
        .await
        .unwrap();
    raw_stream.flush().await.unwrap();

    let resp_bytes = read_ipc_frame(&mut raw_stream)
        .await
        .unwrap()
        .expect("daemon replies with error frame before closing");
    let resp_str = String::from_utf8(resp_bytes).unwrap();
    assert!(
        resp_str.contains("frame_too_large"),
        "expected frame_too_large error response, got: {resp_str}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn uds_exclusive_leases_takeover_and_2pc_freeze_gate_mutations_and_upgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("leases.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let mut client1 = DaemonClient::connect(&sock_path).await.unwrap();
    let mut client2 = DaemonClient::connect(&sock_path).await.unwrap();
    let sid = SessionId::new(77);

    // 1. Client 1 claims exclusive lease (epoch = 1)
    let lease1 = client1
        .claim_lease(sid, holder(10, 1001), 60_000)
        .await
        .unwrap();
    assert_eq!(lease1.lease_key, "session:77");
    assert_eq!(lease1.lease_epoch, LeaseEpoch::new(1));
    assert_eq!(lease1.move_state, MoveState::Active);

    // 2. Client 2 is blocked by exclusive lease conflict
    let conflict = client2
        .claim_lease(sid, holder(20, 2002), 60_000)
        .await
        .expect_err("second client must be blocked while lease is active");
    assert!(
        matches!(conflict, DaemonError::LeaseConflict(_)),
        "{conflict:?}"
    );

    // Client 1 heartbeat succeeds and mutation validates via oms-kernel::check_fenced_cas
    let renewed = client1
        .heartbeat_lease(sid, EngineId::new(10), LeaseEpoch::new(1), 60_000)
        .await
        .unwrap();
    assert_eq!(renewed.lease_epoch, LeaseEpoch::new(1));
    assert_eq!(
        client1
            .validate_mutation(sid, EngineId::new(10), LeaseEpoch::new(1))
            .await
            .unwrap(),
        LeaseEpoch::new(1)
    );

    // 3. Explicit takeover by Client 2 strictly increments LeaseEpoch -> 2, fencing out Client 1!
    let lease2 = client2
        .takeover_lease(sid, holder(20, 2002), 60_000, "operator takeover")
        .await
        .unwrap();
    assert_eq!(lease2.lease_epoch, LeaseEpoch::new(2));
    assert_eq!(lease2.holder.as_ref().unwrap().engine_id, EngineId::new(20));

    let stale_err = client1
        .validate_mutation(sid, EngineId::new(10), LeaseEpoch::new(1))
        .await
        .expect_err("displaced writer with stale epoch 1 must be fenced out");
    assert!(
        matches!(stale_err, DaemonError::StaleLeaseEpoch(_)),
        "{stale_err:?}"
    );

    // Daemon self-upgrade is allowed while all sessions are Active
    client2.begin_self_upgrade().await.unwrap();

    // 4. 2PC move `freeze` blocks mutations, lease transitions, AND daemon self-upgrade!
    let state = client2.freeze_session(sid, "move-tx-01").await.unwrap();
    assert_eq!(state, MoveState::Frozen);

    let mut_blocked = client2
        .validate_mutation(sid, EngineId::new(20), LeaseEpoch::new(2))
        .await
        .expect_err("frozen session must block mutations");
    assert!(
        matches!(mut_blocked, DaemonError::SessionFrozen(_)),
        "{mut_blocked:?}"
    );

    let takeover_blocked = client1
        .takeover_lease(sid, holder(10, 1001), 60_000, "attempt while frozen")
        .await
        .expect_err("frozen session must block takeover");
    assert!(
        matches!(takeover_blocked, DaemonError::SessionFrozen(_)),
        "{takeover_blocked:?}"
    );

    let upgrade_blocked = client2
        .begin_self_upgrade()
        .await
        .expect_err("frozen session must block daemon self-upgrade");
    assert!(
        matches!(upgrade_blocked, DaemonError::UpgradeBlocked(_)),
        "{upgrade_blocked:?}"
    );

    // Wrong tx_id cannot thaw
    let wrong_thaw = client2
        .thaw_session(sid, "wrong-tx")
        .await
        .expect_err("wrong tx_id cannot thaw");
    assert!(
        matches!(wrong_thaw, DaemonError::SessionFrozen(_)),
        "{wrong_thaw:?}"
    );

    // 5. Matching `thaw` restores MoveState::Active -> mutations and self-upgrade succeed again!
    let thawed = client2.thaw_session(sid, "move-tx-01").await.unwrap();
    assert_eq!(thawed, MoveState::Active);

    assert_eq!(
        client2
            .validate_mutation(sid, EngineId::new(20), LeaseEpoch::new(2))
            .await
            .unwrap(),
        LeaseEpoch::new(2)
    );
    client2.begin_self_upgrade().await.unwrap();

    handle.shutdown().await;
}

#[test]
fn lease_ttl_expiry_strictly_increments_epoch_via_checked_next() {
    let svc = SessionLeaseService::new();
    let sid = SessionId::new(5);

    let first = svc.claim(sid, holder(1, 100), 1_000, 10_000).unwrap();
    assert_eq!(first.lease_epoch, LeaseEpoch::new(1));

    // Before expiry, second engine is blocked
    assert!(matches!(
        svc.claim(sid, holder(2, 200), 1_000, 10_500),
        Err(DaemonError::LeaseConflict(_))
    ));

    // After expiry (now == 11_000), second engine claims and LeaseEpoch strictly advances to 2
    let second = svc.claim(sid, holder(2, 200), 1_000, 11_000).unwrap();
    assert_eq!(second.lease_epoch, LeaseEpoch::new(2));

    // Release and reclaim strictly advances to 3 (never resets or reuses!)
    svc.release(sid, EngineId::new(2), LeaseEpoch::new(2), 11_100)
        .unwrap();
    let third = svc.claim(sid, holder(1, 100), 1_000, 11_200).unwrap();
    assert_eq!(third.lease_epoch, LeaseEpoch::new(3));
}

#[tokio::test]
async fn uds_provider_slot_saturation_higher_limit_passthrough_and_disconnect_release() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("slots.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let lane = format_lane_key("openai", b"acct-secret-material").unwrap();
    assert!(lane.starts_with("shared:openai:"));

    // Client 1 grabs 1 slot on lane (active = 1)
    let mut client1 = DaemonClient::connect(&sock_path).await.unwrap();
    let grant1 = client1.acquire_slot(&lane, 1).await.unwrap();
    assert_eq!(grant1.active_count, 1);

    // Client 2 (lower limit = 1) blocks waiting on lane because active == 1
    let sock2 = sock_path.clone();
    let lane2 = lane.clone();
    let waiter_low = tokio::spawn(async move {
        let mut c2 = DaemonClient::connect(&sock2).await.unwrap();
        let grant = c2.acquire_slot(&lane2, 1).await.unwrap();
        (c2, grant)
    });

    // Wait briefly until Client 2 is queued in the broker
    let mut observer = DaemonClient::connect(&sock_path).await.unwrap();
    for _ in 0..50 {
        let status = observer.slot_status(&lane).await.unwrap();
        if status.queued_waiters == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(observer.slot_status(&lane).await.unwrap().queued_waiters, 1);

    // Client 3 (higher limit = 2) PASSES lower-limit Client 2 immediately because active (1) < 2!
    let mut client3 = DaemonClient::connect(&sock_path).await.unwrap();
    let grant3 = tokio::time::timeout(Duration::from_secs(2), client3.acquire_slot(&lane, 2))
        .await
        .expect("higher-limit waiter must pass lower-limit waiter without blocking")
        .unwrap();
    assert_eq!(grant3.active_count, 2);

    // Client 2 is STILL waiting because active == 2 (>= 1)
    assert!(!waiter_low.is_finished());

    // Release Client 3 explicitly (active drops 2 -> 1), Client 2 still waits (1 >= 1)
    client3.release_slot(grant3.lease_id).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter_low.is_finished());

    // Now DROP Client 1's UDS connection abruptly WITHOUT calling release_slot!
    // Server MUST automatically release Client 1's slot on UDS disconnect, unblocking Client 2!
    drop(client1);

    let (_client2, grant2) = tokio::time::timeout(Duration::from_secs(2), waiter_low)
        .await
        .expect("disconnect of Client 1 must automatically unblock queued Client 2")
        .unwrap();
    assert_eq!(grant2.lane_key, lane);
    assert_eq!(grant2.active_count, 1);

    handle.shutdown().await;
}

#[tokio::test]
async fn uds_auth_broker_etag_snapshots_refresh_cooldown_and_zero_secret_leak_on_wire() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("auth.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let mut client = DaemonClient::connect(&sock_path).await.unwrap();

    let secret_refresh = "rt_SUPER_SECRET_REFRESH_TOKEN_987654321";
    let secret_client = "cs_ULTRA_SECRET_CLIENT_SECRET_555444333";
    let secret_dpop = "-----BEGIN PRIVATE KEY-----DPOP_SECRET_KEY_XYZ-----END PRIVATE KEY-----";

    // Register credential containing all three secret refresh fields (even duplicated inside metadata!)
    let etag1 = client
        .upsert_credential(StoredCredentialInput {
            credential_id: "openai-acct-1".to_owned(),
            provider: "openai".to_owned(),
            account_label: Some("work@example.com".to_owned()),
            access_token: Some("acc_initial_token".to_owned()),
            expires_at_unix_ms: Some(9_999_999_999_000),
            refresh_token: Some(secret_refresh.to_owned()),
            client_secret: Some(secret_client.to_owned()),
            dpop_private_key: Some(secret_dpop.to_owned()),
            metadata: json!({
                "tier": "pro",
                "refresh_token": secret_refresh,
                "clientSecret": secret_client,
                "nested": {
                    "dpop_private_key": secret_dpop,
                    "region": "us-east"
                }
            }),
        })
        .await
        .unwrap();
    assert!(etag1 >= 2);

    // Fetch snapshot and inspect RAW wire bytes for ZERO secret leakage!
    let (raw_wire, snap_resp) = client.auth_snapshot_with_wire_bytes(None).await.unwrap();
    let wire_str = String::from_utf8(raw_wire).expect("valid UTF-8 JSON wire payload");

    // STRICT ASSERTION (R1, RFC §3.2): ZERO bytes of refresh_token / client_secret / dpop_private_key!
    for forbidden in [
        secret_refresh,
        secret_client,
        secret_dpop,
        "refresh_token",
        "client_secret",
        "dpop_private_key",
        "clientSecret",
    ] {
        assert!(
            !wire_str.contains(forbidden),
            "FORBIDDEN secret material `{forbidden}` leaked into wire payload: {wire_str}"
        );
    }

    let snap = match snap_resp {
        AuthSnapshotResponse::Snapshot(snapshot) => snapshot,
        other @ AuthSnapshotResponse::NotModified { .. } => {
            panic!("expected full snapshot, got {other:?}")
        }
    };
    assert_eq!(snap.etag, etag1);
    assert_eq!(snap.credentials.len(), 1);
    assert_eq!(
        snap.credentials[0].access_token.as_deref(),
        Some("acc_initial_token")
    );
    assert!(snap.credentials[0].has_refresh_credential);
    assert_eq!(snap.credentials[0].metadata["tier"], json!("pro"));
    assert_eq!(
        snap.credentials[0].metadata["nested"]["region"],
        json!("us-east")
    );

    // ETag conditional request matches -> NotModified!
    let not_mod = client.auth_snapshot(Some(etag1)).await.unwrap();
    assert_eq!(not_mod, AuthSnapshotResponse::NotModified { etag: etag1 });

    // Server-side refresh runs strictly inside daemon, rotates access_token, bumps ETag!
    let refreshed = client.request_refresh("openai-acct-1").await.unwrap();
    assert_eq!(refreshed.refresh_count, 1);
    assert_eq!(
        refreshed.access_token.as_deref(),
        Some("acc_openai-acct-1_rev1")
    );
    assert!(!refreshed.is_blocked);

    // Account cooldown block bumps ETag, surfaces `is_blocked = true`, and blocks refresh during
    // the active cooldown window.
    let etag2 = client
        .block_account("openai-acct-1", 60_000, "429 rate limited")
        .await
        .unwrap();
    assert!(etag2 > etag1);
    let after_block = client.auth_snapshot(Some(etag1)).await.unwrap();
    match after_block {
        AuthSnapshotResponse::Snapshot(snapshot) => {
            assert_eq!(snapshot.etag, etag2);
            assert!(snapshot.credentials[0].is_blocked);
            assert_eq!(
                snapshot.credentials[0].block_reason.as_deref(),
                Some("429 rate limited")
            );
        }
        other @ AuthSnapshotResponse::NotModified { .. } => {
            panic!("expected updated snapshot after block, got {other:?}")
        }
    }
    let blocked_refresh = client.request_refresh("openai-acct-1").await.unwrap_err();
    assert!(
        matches!(blocked_refresh, DaemonError::RefreshFailed(_)),
        "active cooldown must block server-side refresh, got {blocked_refresh:?}"
    );

    // Once the cooldown expires (`cooldown_ms = 0`), refresh succeeds again and clears block state.
    let _etag3 = client
        .block_account("openai-acct-1", 0, "cooldown cleared")
        .await
        .unwrap();
    let refreshed_again = client.request_refresh("openai-acct-1").await.unwrap();
    assert_eq!(refreshed_again.refresh_count, 2);
    assert_eq!(
        refreshed_again.access_token.as_deref(),
        Some("acc_openai-acct-1_rev2")
    );
    assert!(!refreshed_again.is_blocked);

    // Direct redact_for_wire unit check
    let scrubbed = redact_for_wire(&json!({
        "ok": 1,
        "refresh_token": "x",
        "client_secret": "y",
        "dpop_private_key": "z",
        "arr": [{ "dpopPrivateKey": "w", "keep": true }]
    }));
    assert_eq!(scrubbed, json!({ "ok": 1, "arr": [{ "keep": true }] }));

    handle.shutdown().await;
}

#[tokio::test]
async fn provider_slot_broker_preserves_fifo_fairness_among_equal_limit_waiters() {
    use oms_daemon::ProviderSlotBroker;

    let broker = ProviderSlotBroker::new();
    let lane = format_lane_key("anthropic", b"cred-fifo-test").unwrap();

    // Connection 1 holds the sole slot at limit=1
    let g1 = broker.acquire(&lane, 1, 1).await.unwrap();
    assert_eq!(g1.active_count, 1);

    // Enqueue 3 equal-limit waiters (conns 2, 3, 4) in strict FIFO order
    let mut rx2 = broker.enqueue_acquire(&lane, 2, 1).unwrap();
    let mut rx3 = broker.enqueue_acquire(&lane, 3, 1).unwrap();
    let mut rx4 = broker.enqueue_acquire(&lane, 4, 1).unwrap();
    assert!(rx2.try_recv().is_err());
    assert!(rx3.try_recv().is_err());
    assert!(rx4.try_recv().is_err());

    // Release conn 1 -> conn 2 MUST wake first while 3 and 4 remain blocked
    broker.release(g1.lease_id, 1).unwrap();
    let g2 = rx2.await.unwrap().unwrap();
    assert!(rx3.try_recv().is_err());
    assert!(rx4.try_recv().is_err());

    // Release conn 2 -> conn 3 MUST wake next while 4 remains blocked
    broker.release(g2.lease_id, 2).unwrap();
    let g3 = rx3.await.unwrap().unwrap();
    assert!(rx4.try_recv().is_err());

    // Release conn 3 -> conn 4 wakes last
    broker.release(g3.lease_id, 3).unwrap();
    let g4 = rx4.await.unwrap().unwrap();
    assert_eq!(g4.active_count, 1);
    broker.release(g4.lease_id, 4).unwrap();
    assert_eq!(broker.lane_status(&lane).unwrap().active_count, 0);
}

/// The connection crate tests which paths it refuses, and that the socket and its directory are
/// private.
#[tokio::test]
async fn bind_errors_name_the_path_and_shutdown_frees_it() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("important.txt");
    std::fs::write(&file, b"do-not-delete").unwrap();
    let error = DaemonServer::bind(&file, DaemonServices::new())
        .err()
        .expect("binding over regular file must fail closed");
    assert!(
        matches!(&error, DaemonError::Io(message) if message.contains("important.txt")),
        "{error}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"do-not-delete");

    let sock_path = tmp.path().join("run").join("oms.sock");
    for _ in 0..2 {
        let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
            .unwrap()
            .spawn();
        assert_eq!(handle.socket_path(), sock_path);
        let mut client = DaemonClient::connect(&sock_path).await.unwrap();
        assert_eq!(client.ping().await.unwrap(), std::process::id());
        drop(client);
        handle.shutdown().await;
        assert!(DaemonClient::connect(&sock_path).await.is_err());
    }
}

#[test]
fn stored_credential_debug_redacts_all_secret_fields() {
    use oms_daemon::StoredCredential;

    let input = StoredCredentialInput {
        credential_id: "cred-1".to_owned(),
        provider: "openai".to_owned(),
        account_label: Some("alice@example.com".to_owned()),
        access_token: Some("SECRET_ACCESS_TOKEN_111".to_owned()),
        expires_at_unix_ms: Some(12345),
        refresh_token: Some("SECRET_REFRESH_TOKEN_222".to_owned()),
        client_secret: Some("SECRET_CLIENT_SECRET_333".to_owned()),
        dpop_private_key: Some("SECRET_DPOP_KEY_444".to_owned()),
        metadata: json!({
            "tier": "pro",
            "refresh_token": "SECRET_META_RT_555"
        }),
    };
    let input_dbg = format!("{input:?}");
    for secret in [
        "SECRET_ACCESS_TOKEN_111",
        "SECRET_REFRESH_TOKEN_222",
        "SECRET_CLIENT_SECRET_333",
        "SECRET_DPOP_KEY_444",
        "SECRET_META_RT_555",
    ] {
        assert!(
            !input_dbg.contains(secret),
            "StoredCredentialInput Debug leaked `{secret}`: {input_dbg}"
        );
    }
    assert!(input_dbg.contains("<REDACTED>"));

    let stored = StoredCredential {
        credential_id: "cred-1".to_owned(),
        provider: "openai".to_owned(),
        account_label: Some("alice@example.com".to_owned()),
        access_token: Some("SECRET_ACCESS_TOKEN_111".to_owned()),
        expires_at_unix_ms: Some(12345),
        refresh_token: Some("SECRET_REFRESH_TOKEN_222".to_owned()),
        client_secret: Some("SECRET_CLIENT_SECRET_333".to_owned()),
        dpop_private_key: Some("SECRET_DPOP_KEY_444".to_owned()),
        metadata: json!({ "client_secret": "SECRET_META_CS_666", "ok": true }),
        blocked_until_unix_ms: None,
        block_reason: None,
        refresh_count: 1,
    };
    let stored_dbg = format!("{stored:?}");
    for secret in [
        "SECRET_ACCESS_TOKEN_111",
        "SECRET_REFRESH_TOKEN_222",
        "SECRET_CLIENT_SECRET_333",
        "SECRET_DPOP_KEY_444",
        "SECRET_META_CS_666",
    ] {
        assert!(
            !stored_dbg.contains(secret),
            "StoredCredential Debug leaked `{secret}`: {stored_dbg}"
        );
    }
    assert!(stored_dbg.contains("<REDACTED>"));

    let entry: RedactedCredentialEntry = serde_json::from_value(json!({
        "credential_id": "cred-1",
        "provider": "openai",
        "access_token": "SECRET_ACCESS_TOKEN_111",
        "has_refresh_credential": true,
        "is_blocked": false,
        "refresh_count": 1
    }))
    .unwrap();
    let refreshed = RefreshedTokenResult {
        new_access_token: "SECRET_ACCESS_TOKEN_111".to_owned(),
        new_expires_at_unix_ms: None,
        rotated_refresh_token: Some("SECRET_REFRESH_TOKEN_222".to_owned()),
    };
    let debug = format!("{entry:?} {refreshed:?}");
    assert!(!debug.contains("SECRET"), "{debug}");
}

/// The credential `cred-1` with the access token `real-token`.
fn real_credential() -> StoredCredentialInput {
    StoredCredentialInput {
        credential_id: "cred-1".to_owned(),
        provider: "openai".to_owned(),
        account_label: None,
        access_token: Some("real-token".to_owned()),
        expires_at_unix_ms: None,
        refresh_token: Some("refresh".to_owned()),
        client_secret: None,
        dpop_private_key: None,
        metadata: json!({}),
    }
}

#[tokio::test]
async fn a_clock_that_is_set_back_does_not_extend_a_cooldown() {
    const LENGTH_MS: u64 = 24 * 60 * 60 * 1000;
    const FAST_CLOCK_MS: u64 = 100 * LENGTH_MS;
    const RIGHT_CLOCK_MS: u64 = LENGTH_MS;

    let broker = DaemonServices::for_user().auth_broker;
    broker.upsert_credential(real_credential()).await.unwrap();
    let etag = broker
        .block_account("cred-1", LENGTH_MS, "rate limit", FAST_CLOCK_MS)
        .await
        .unwrap();
    let later = FAST_CLOCK_MS + LENGTH_MS / 2;
    assert_eq!(
        broker.snapshot(Some(etag), later).await,
        AuthSnapshotResponse::NotModified { etag }
    );

    let AuthSnapshotResponse::Snapshot(snapshot) =
        broker.snapshot(Some(etag), RIGHT_CLOCK_MS).await
    else {
        panic!("clients have to learn the new end of the cooldown");
    };
    assert!(snapshot.etag > etag);
    let credential = &snapshot.credentials[0];
    assert!(credential.is_blocked);
    assert!(
        credential
            .blocked_until_unix_ms
            .is_some_and(|until| until <= RIGHT_CLOCK_MS + LENGTH_MS),
        "{credential:?}"
    );

    // This cooldown is over before anybody asks with the right time.
    broker
        .block_account("cred-1", 1, "rate limit", FAST_CLOCK_MS)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let AuthSnapshotResponse::Snapshot(snapshot) = broker.snapshot(None, RIGHT_CLOCK_MS).await
    else {
        panic!("a snapshot without an ETag is complete");
    };
    assert!(!snapshot.credentials[0].is_blocked);
}

/// A made-up token would replace the real one, and no provider accepts it.
#[tokio::test]
async fn a_user_daemon_does_not_invent_access_tokens() {
    let broker = DaemonServices::for_user().auth_broker;
    broker.upsert_credential(real_credential()).await.unwrap();
    let refused = broker.request_refresh("cred-1", 1).await;
    assert!(
        matches!(refused, Err(DaemonError::RefreshFailed(_))),
        "{refused:?}"
    );
    let AuthSnapshotResponse::Snapshot(snapshot) = broker.snapshot(None, 1).await else {
        panic!("a snapshot without an ETag is complete");
    };
    assert_eq!(
        snapshot.credentials[0].access_token.as_deref(),
        Some("real-token")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_handle_stops_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("dropped.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();
    let mut client = DaemonClient::connect(&sock_path).await.unwrap();
    client.ping().await.unwrap();
    drop(handle);

    // Without a server that accepts, clients can still connect until its queue is full.
    let is_gone = async || {
        LocalStream::connect(&sock_path)
            .await
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        while !is_gone().await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the server must remove its socket");
}

#[tokio::test]
async fn a_request_with_a_huge_unknown_operation_is_answered() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("huge.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();
    let mut stream = LocalStream::connect(&sock_path).await.unwrap();
    let prefix = r#"{"op":""#;
    let suffix = r#""}"#;
    let name = "x".repeat(MAX_IPC_FRAME - prefix.len() - suffix.len());
    write_ipc_frame(&mut stream, format!("{prefix}{name}{suffix}").as_bytes())
        .await
        .unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(20), read_ipc_frame(&mut stream))
        .await
        .expect("the daemon must answer")
        .unwrap()
        .unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(answer["code"], "malformed_frame");
    handle.shutdown().await;
}

/// The answer to an abandoned request must not be taken for the answer to the next one.
#[tokio::test]
async fn a_client_refuses_requests_after_an_abandoned_one() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("abandoned.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();
    let lane = format_lane_key("openai", b"abandoned").unwrap();
    let mut client = DaemonClient::connect(&sock_path).await.unwrap();
    client.acquire_slot(&lane, 1).await.unwrap();
    // The lane is full, so this request waits until the time is over.
    let waiting = tokio::time::timeout(Duration::from_millis(20), client.acquire_slot(&lane, 1));
    assert!(waiting.await.is_err());
    let error = client.ping().await.unwrap_err();
    assert!(error.to_string().contains("connect again"), "{error}");
    handle.shutdown().await;
}

#[tokio::test]
async fn disconnecting_client_cancels_queued_slot_wait_and_releases_held_slot() {
    use oms_daemon::ProviderSlotBroker;
    use tokio::sync::watch;

    // 1. Direct ProviderSlotBroker::acquire_slot_cancellable unit verification:
    //    when disconnect_tx fires while queued, waiter is immediately removed and
    //    Err(DaemonError::Disconnected) is returned.
    {
        let broker = ProviderSlotBroker::new();
        let lane = format_lane_key("anthropic", b"direct-unit").unwrap();
        let g1 = broker.acquire(&lane, 1, 1).await.unwrap();
        assert_eq!(g1.active_count, 1);

        let (disconnect_tx, disconnect_rx) = watch::channel(false);
        let broker_ref = &broker;
        let lane_ref = lane.as_str();
        let acquire_fut = broker_ref.acquire_slot_cancellable(lane_ref, 1, 1, disconnect_rx);
        tokio::pin!(acquire_fut);

        // Poll once so the waiter is queued, then signal disconnect.
        tokio::select! {
            _ = &mut acquire_fut => panic!("second slot on capacity-1 lane must queue"),
            () = tokio::time::sleep(Duration::from_millis(15)) => {}
        }
        assert_eq!(broker.lane_status(&lane).unwrap().queued_waiters, 1);

        disconnect_tx.send(true).unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), acquire_fut)
            .await
            .expect("acquire_slot_cancellable must cancel promptly on disconnect")
            .expect_err("must return Disconnected");
        assert!(matches!(err, DaemonError::Disconnected), "{err:?}");
        assert_eq!(
            broker.lane_status(&lane).unwrap().queued_waiters,
            0,
            "cancelled waiter must be removed from wait queue immediately"
        );
        broker.release(g1.lease_id, 1).unwrap();
    }

    // 2. Live UDS daemon test (same-lane capacity 1):
    //    Client 1 holds slot 1 of capacity 1 on `lane`, requests a second slot on `lane`
    //    (blocking in the server's wait queue), and abruptly closes its socket.
    //    Daemon MUST detect EOF immediately, cancel the queued waiter, release slot 1 via
    //    its RAII connection guard, and immediately unblock Client 2!
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("slots.sock");
    let handle = DaemonServer::bind(&sock_path, DaemonServices::new())
        .unwrap()
        .spawn();

    let lane = format_lane_key("openai", b"same-lane-cap1").unwrap();
    let mut observer = DaemonClient::connect(&sock_path).await.unwrap();

    let mut client1 = DaemonClient::connect(&sock_path).await.unwrap();
    let grant1 = client1.acquire_slot(&lane, 1).await.unwrap();
    assert_eq!(grant1.active_count, 1);

    // Spawn Client 1 requesting a second slot on the same capacity-1 lane (blocks queued).
    let lane_c1 = lane.clone();
    let blocked_c1 = tokio::spawn(async move {
        let _ = client1.acquire_slot(&lane_c1, 1).await;
    });

    // Wait until Client 1's second request is actively queued on the server.
    for _ in 0..100 {
        let status = observer.slot_status(&lane).await.unwrap();
        if status.active_count == 1 && status.queued_waiters == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let before_drop = observer.slot_status(&lane).await.unwrap();
    assert_eq!(before_drop.active_count, 1);
    assert_eq!(before_drop.queued_waiters, 1);

    // Abruptly close Client 1's UDS socket while it is blocked waiting for slot 2!
    blocked_c1.abort();
    let _ = blocked_c1.await;

    // Client 2 MUST immediately acquire slot 1 on `lane` (and zero queued waiters remain)!
    let mut client2 = DaemonClient::connect(&sock_path).await.unwrap();
    let grant2 = tokio::time::timeout(Duration::from_secs(2), client2.acquire_slot(&lane, 1))
        .await
        .expect("disconnecting Client 1 must cancel queued slot wait and release held slot 1")
        .unwrap();
    assert_eq!(grant2.lane_key, lane);
    assert_eq!(grant2.active_count, 1);
    assert_eq!(observer.slot_status(&lane).await.unwrap().queued_waiters, 0);
    client2.release_slot(grant2.lease_id).await.unwrap();

    // 3. Cross-lane live UDS test:
    //    Client A holds lane_a (cap 1), Blocker holds lane_b (cap 1), Client A queues on
    //    lane_b (cap 1) and disconnects -> lane_b queued_waiters drops to 0 AND lane_a slot 1
    //    is immediately freed for Client C!
    let lane_a = format_lane_key("openai", b"lane-a").unwrap();
    let lane_b = format_lane_key("anthropic", b"lane-b").unwrap();

    let mut blocker_b = DaemonClient::connect(&sock_path).await.unwrap();
    let _grant_b = blocker_b.acquire_slot(&lane_b, 1).await.unwrap();

    let mut client_a = DaemonClient::connect(&sock_path).await.unwrap();
    let _grant_a = client_a.acquire_slot(&lane_a, 1).await.unwrap();

    let lane_b_wait = lane_b.clone();
    let blocked_a = tokio::spawn(async move {
        let _ = client_a.acquire_slot(&lane_b_wait, 1).await;
    });

    for _ in 0..100 {
        if observer.slot_status(&lane_b).await.unwrap().queued_waiters == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        observer.slot_status(&lane_b).await.unwrap().queued_waiters,
        1
    );

    // Drop Client A while blocked on lane_b.
    blocked_a.abort();
    let _ = blocked_a.await;

    // Client C must immediately acquire lane_a, and lane_b must have 0 queued waiters!
    let mut client_c = DaemonClient::connect(&sock_path).await.unwrap();
    let grant_c = tokio::time::timeout(Duration::from_secs(2), client_c.acquire_slot(&lane_a, 1))
        .await
        .expect("disconnecting Client A while blocked on lane_b must release lane_a")
        .unwrap();
    assert_eq!(grant_c.active_count, 1);

    for _ in 0..100 {
        if observer.slot_status(&lane_b).await.unwrap().queued_waiters == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        observer.slot_status(&lane_b).await.unwrap().queued_waiters,
        0,
        "Client A's queued waiter on lane_b must be removed on disconnect"
    );

    handle.shutdown().await;
}
