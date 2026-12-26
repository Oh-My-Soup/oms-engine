//! Integration tests for storage garbage collection (`gc`), project-scope relocation (`mv`),
//! portable verified session archives (`pack`/`unpack`), lease status inspection, and fenced
//! durable compaction-surviving `session_notes`.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{
    collections::BTreeSet,
    fs,
    io::{Cursor, Read, Write},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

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

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use oms_contracts::{
    ArtifactDigest, BranchId, CanonicalMessage, ContentBlock, ContentDigest, DeliveryState,
    EffectLifecycleState, EngineId, ExecutionContextScope, IdempotencyKey, InjectionReceipt,
    JournalEntry, LeaseEpoch, MAX_SESSION_NOTES, MessageRole, ModuleId, PromptRegion,
    ProviderAccountAffinity, ReplayAttachment, ReplayCompatibilityKey, ReplayMode, RetentionRecord,
    RetentionStatus, SESSION_SCHEMA_VERSION, SessionHeader, SessionId, SessionNote, SessionNoteId,
    StorageFence, TurnId,
};
use oms_move_kernel::{MoveTxId, NodeId};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    DEFAULT_BLOB_GRACE_PERIOD_MS, GarbageCollectOptions, MoveState, SessionArchiveManifest,
    SessionMoveError, SqliteSessionStore, TwoPhaseMoveCoordinator, blob_ref_for_digest,
    context_blob_scope, execute_two_phase_session_move, prepare_dest_move_in,
    prepare_source_move_out, session_blob_scope,
};
use semver::Version;
use tar::{Archive, Builder, EntryType, Header};

fn make_header(
    session_id: u64,
    scope: ExecutionContextScope,
    updated_at_unix_ms: u64,
) -> SessionHeader {
    SessionHeader {
        session_id: SessionId::new(session_id),
        active_branch_id: BranchId::initial(),
        revision: 0,
        lease_holder: EngineId::new(1),
        lease_epoch: LeaseEpoch::initial(),
        context_scope: scope,
        schema_version: Version::parse(SESSION_SCHEMA_VERSION).unwrap(),
        created_at_unix_ms: updated_at_unix_ms,
        updated_at_unix_ms,
    }
}

#[tokio::test]
async fn gc_dry_run_and_apply_honor_grace_period_leases_epoch_bump_and_cleanup() {
    let dir = TestTempDir::new("oms-storage-test");
    let db_path = dir.path().join("sessions.sqlite");

    {
        let store = SqliteSessionStore::open(&db_path).unwrap();
        let now_ms: u64 = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let cold_ms = now_ms - (45 * 24 * 60 * 60 * 1_000);

        let sid_active = SessionId::new(1);
        let sid_cold_unpinned = SessionId::new(2);
        let sid_cold_pinned = SessionId::new(3);
        let sid_cold_leased = SessionId::new(4);

        store
            .create_session(
                make_header(1, ExecutionContextScope::UserGlobal, now_ms),
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
        store
            .create_session(
                make_header(2, ExecutionContextScope::UserGlobal, cold_ms),
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
        store
            .create_session(
                make_header(3, ExecutionContextScope::UserGlobal, cold_ms),
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
        store
            .create_session(
                make_header(4, ExecutionContextScope::UserGlobal, cold_ms),
                EngineId::new(1),
                LeaseEpoch::initial(),
            )
            .unwrap();
        store.set_session_pin(&sid_cold_pinned, true).unwrap();

        // Store a branch-scoped blob on sid_cold_unpinned to verify GC cleans it up when pruning.
        let branch_blob = b"cold-session-branch-scoped-blob";
        let branch_digest = ContentDigest::sha256_of(branch_blob);
        let branch_scope = format!("scope:session:{}:branch:1", sid_cold_unpinned.as_u64());
        let branch_ref = store
            .store_blob_scoped(&branch_scope, &branch_digest, branch_blob)
            .unwrap();

        // Store one unreferenced orphan blob and one replay attachment blob on sid_active.
        let orphan_bytes = b"orphan-unreferenced-payload-bytes";
        let orphan_digest = ContentDigest::sha256_of(orphan_bytes);
        let orphan_ref = store
            .store_blob_scoped(
                &session_blob_scope(sid_active),
                &orphan_digest,
                orphan_bytes,
            )
            .unwrap();

        let replay_bytes = b"encrypted-provider-replay-blob-payload";
        let replay_digest = ContentDigest::sha256_of(replay_bytes);
        let replay_ref = store
            .store_blob_scoped(
                &session_blob_scope(sid_active),
                &replay_digest,
                replay_bytes,
            )
            .unwrap();

        let fence = StorageFence {
            session_id: sid_active,
            branch_id: BranchId::initial(),
            writer_id: EngineId::new(1),
            expected_rev: 0,
            expected_lease_epoch: LeaseEpoch::initial(),
        };
        let msg = CanonicalMessage {
            entry_id: 1,
            parent_entry_id: None,
            turn_id: TurnId::initial(),
            role: MessageRole::Assistant,
            content: vec![ContentBlock::Text {
                text: "done".to_owned(),
            }],
            created_at_unix_ms: now_ms,
            injection_receipts: Vec::new(),
        };
        store
            .commit_grouped_exchange_atomic(oms_storage_sqlite::GroupedExchangeCommit {
                fence,
                terminal_journal_entries: Vec::new(),
                canonical_messages: vec![msg],
                adopted_injection_ids: Vec::new(),
                retention_records: Vec::new(),
                replay_attachments: vec![ReplayAttachment {
                    owner: ModuleId::new("oms-provider-openai").unwrap(),
                    format_version: Version::new(0, 1, 0),
                    scope: "reasoning".to_owned(),
                    covered_entries: vec![1],
                    base_projection_digest: ContentDigest::sha256_of(b"base"),
                    compatibility_key: ReplayCompatibilityKey {
                        provider_impl: "oms-provider-openai".to_owned(),
                        api_family: "responses".to_owned(),
                        endpoint: "https://api.openai.com/v1/responses".to_owned(),
                        account_scope: ProviderAccountAffinity::new("acct-1").unwrap(),
                        model_compat_class: "gpt-5".to_owned(),
                        encoding_rev: "v1".to_owned(),
                    },
                    payload_ref: replay_ref.clone(),
                    replay_mode: ReplayMode::SignedBlock,
                }],
                continuation_update: None,
                id_counters: None,
            })
            .unwrap();

        // Within the 24h default grace period, neither the freshly staged orphan blob nor the
        // replay payload of sid_active may go: a turn can run there without any daemon lease.
        let within_grace_opts = GarbageCollectOptions {
            dry_run: false,
            strip_replay_payloads: true,
            delete_older_than_days: None,
            checkpoint_wal: false,
            blob_grace_period_ms: DEFAULT_BLOB_GRACE_PERIOD_MS,
            active_leased_sessions: BTreeSet::new(),
        };
        let within_grace_report = store
            .garbage_collect_at(&within_grace_opts, now_ms)
            .unwrap();
        assert_eq!(within_grace_report.unreferenced_blobs_removed, 0);
        assert_eq!(within_grace_report.stripped_replay_attachments, 0);
        let untouched_active = store.inspect_session_lease(sid_active).unwrap().unwrap();
        assert_eq!(untouched_active.lease_epoch, LeaseEpoch::initial());
        assert!(
            store
                .load_blob_scoped(&orphan_ref, &session_blob_scope(sid_active))
                .is_ok(),
            "freshly staged blob must survive GC within grace period"
        );

        // Now advance past the 24h grace period and mark sid_cold_leased as daemon-leased.
        let after_grace_ms = now_ms + DEFAULT_BLOB_GRACE_PERIOD_MS + 60_000;
        let mut leased_set = BTreeSet::new();
        leased_set.insert(sid_cold_leased);

        let dry_opts = GarbageCollectOptions {
            dry_run: true,
            strip_replay_payloads: true,
            delete_older_than_days: Some(30),
            checkpoint_wal: true,
            blob_grace_period_ms: DEFAULT_BLOB_GRACE_PERIOD_MS,
            active_leased_sessions: leased_set,
        };
        let dry_report = store.garbage_collect_at(&dry_opts, after_grace_ms).unwrap();
        assert!(dry_report.dry_run);
        assert_eq!(dry_report.deleted_sessions, 1);
        assert_eq!(dry_report.stripped_replay_attachments, 1);
        assert!(!dry_report.wal_checkpointed);

        // Dry-run left every row and blob untouched.
        assert!(
            store
                .load_header(sid_cold_unpinned)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .load_blob_scoped(&orphan_ref, &session_blob_scope(sid_active))
                .is_ok()
        );

        let apply_opts = GarbageCollectOptions {
            dry_run: false,
            ..dry_opts
        };
        let apply_report = store
            .garbage_collect_at(&apply_opts, after_grace_ms)
            .unwrap();
        assert!(!apply_report.dry_run);
        assert_eq!(apply_report.deleted_sessions, 1);
        assert_eq!(apply_report.stripped_replay_attachments, 1);
        assert!(apply_report.wal_checkpointed);

        // Stripping replay attachments bumped lease_epoch on sid_active (fencing stale writers!).
        let updated_active = store.inspect_session_lease(sid_active).unwrap().unwrap();
        assert!(
            updated_active.lease_epoch.as_u64() > LeaseEpoch::initial().as_u64(),
            "stripping replay attachments must bump lease_epoch"
        );
        assert_eq!(
            updated_active.updated_at_unix_ms, untouched_active.updated_at_unix_ms,
            "maintenance must not make a session look recently used"
        );

        // Cold unpinned session and its branch-scoped blob were cleaned up; pinned AND leased
        // sessions survived!
        assert!(
            store
                .load_header(sid_cold_unpinned)
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.load_blob_scoped(&branch_ref, &branch_scope).is_err());
        assert!(store.load_header(sid_cold_pinned).await.unwrap().is_some());
        assert!(store.load_header(sid_cold_leased).await.unwrap().is_some());
        assert!(
            store
                .load_blob_scoped(&orphan_ref, &session_blob_scope(sid_active))
                .is_err()
        );
        assert!(
            store
                .load_blob_scoped(&replay_ref, &session_blob_scope(sid_active))
                .is_err()
        );
    }

    // In-memory store is not in WAL mode so wal_checkpointed must be false (not unconditionally true).
    let mem = SqliteSessionStore::open_in_memory().unwrap();
    let mem_report = mem
        .garbage_collect(&GarbageCollectOptions {
            dry_run: false,
            checkpoint_wal: true,
            ..GarbageCollectOptions::default()
        })
        .unwrap();
    assert!(!mem_report.wal_checkpointed);
}

#[tokio::test]
async fn move_project_scope_bumps_lease_epoch_handles_nested_moves_and_blocks_frozen_sessions() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let old_root = "/repos/old-workspace";
    let nested_old = "/repos/old-workspace/packages/core";
    let new_root = "/repos/old-workspace/packages/core";

    let old_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(old_root.as_bytes()),
        label: Some(old_root.to_owned()),
    };
    let nested_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(nested_old.as_bytes()),
        label: Some(nested_old.to_owned()),
    };
    let unrelated_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/repos/other"),
        label: Some("/repos/other".to_owned()),
    };

    store
        .create_session(
            make_header(1, old_scope.clone(), 10_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();
    store
        .create_session(
            make_header(2, nested_scope.clone(), 10_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();
    store
        .create_session(
            make_header(3, unrelated_scope.clone(), 10_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let b1 = b"root-blob";
    let b1_ref = store
        .store_blob_scoped(
            &context_blob_scope(&old_scope),
            &ContentDigest::sha256_of(b1),
            b1,
        )
        .unwrap();
    let b2 = b"nested-blob";
    let b2_ref = store
        .store_blob_scoped(
            &context_blob_scope(&nested_scope),
            &ContentDigest::sha256_of(b2),
            b2,
        )
        .unwrap();

    // Freeze session 1 -> move fails closed.
    let freeze_fence = StorageFence {
        session_id: SessionId::new(1),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::initial(),
    };
    let frozen_rev = store
        .set_move_state(SessionId::new(1), &freeze_fence, true)
        .unwrap();
    assert!(matches!(
        store.move_project_scope(old_root, new_root, true),
        Err(SdkError::FenceConflict(_))
    ));

    // Unfreeze -> overlapping nested move `/repos/old-workspace` -> `/repos/old-workspace/packages/core`
    // must NOT double-move root blobs into `/repos/old-workspace/packages/core/packages/core`!
    let thaw_fence = StorageFence {
        expected_rev: frozen_rev,
        ..freeze_fence
    };
    store
        .set_move_state(SessionId::new(1), &thaw_fence, false)
        .unwrap();
    let report = store.move_project_scope(old_root, new_root, true).unwrap();
    assert_eq!(report.sessions_relocated, 2);

    let expected_s1 = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(new_root.as_bytes()),
        label: Some(new_root.to_owned()),
    };
    let double_nested = "/repos/old-workspace/packages/core/packages/core";
    let expected_s2 = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(double_nested.as_bytes()),
        label: Some(double_nested.to_owned()),
    };

    let h1 = store.load_header(SessionId::new(1)).await.unwrap().unwrap();
    let h2 = store.load_header(SessionId::new(2)).await.unwrap().unwrap();
    let h3 = store.load_header(SessionId::new(3)).await.unwrap().unwrap();
    assert_eq!(h1.context_scope, expected_s1);
    assert_eq!(h2.context_scope, expected_s2);
    assert_eq!(h3.context_scope, unrelated_scope);

    // Both relocated sessions must have bumped lease_epoch (R13).
    assert!(h1.lease_epoch.as_u64() > LeaseEpoch::initial().as_u64());
    assert!(h2.lease_epoch.as_u64() > LeaseEpoch::initial().as_u64());
    assert_eq!(
        h2.updated_at_unix_ms, 10_000,
        "a move is no use of a session"
    );

    // b1 lives under expected_s1 ONLY (not double-moved into expected_s2), b2 lives under expected_s2.
    assert_eq!(
        store
            .load_blob_scoped(&b1_ref, &context_blob_scope(&expected_s1))
            .unwrap(),
        b1
    );
    assert!(
        store
            .load_blob_scoped(&b1_ref, &context_blob_scope(&expected_s2))
            .is_err()
    );
    assert_eq!(
        store
            .load_blob_scoped(&b2_ref, &context_blob_scope(&expected_s2))
            .unwrap(),
        b2
    );
}

#[tokio::test]
async fn session_pack_unpack_prevents_cross_tenant_hijack_and_empty_lease_recursion() {
    let dir = TestTempDir::new("oms-storage-test");
    let archive_path = dir.path().join("session-7.tar.gz");

    // Empty store: inspect_session_leases(&[]) must return Ok(vec![]) without recursing infinitely!
    let empty_store = SqliteSessionStore::open_in_memory().unwrap();
    assert_eq!(empty_store.inspect_session_leases(&[]).unwrap(), Vec::new());

    let victim_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/tenants/victim"),
        label: Some("/tenants/victim".to_owned()),
    };
    let attacker_target = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/tenants/attacker"),
        label: Some("/tenants/attacker".to_owned()),
    };

    let source = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(7);
    source
        .create_session(
            make_header(7, victim_scope.clone(), 1_735_000_000_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();
    let blob_payload = b"verified-attachment-payload-bytes";
    let blob_digest = ContentDigest::sha256_of(blob_payload);
    let blob_ref = source
        .store_blob_scoped(&session_blob_scope(sid), &blob_digest, blob_payload)
        .unwrap();
    let msg = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::initial(),
        role: MessageRole::User,
        content: vec![ContentBlock::Text {
            text: format!("Inspect attachment {}", blob_ref.as_str()),
        }],
        created_at_unix_ms: 1_735_000_000_001,
        injection_receipts: Vec::new(),
    };
    source
        .commit_grouped_exchange_atomic(oms_storage_sqlite::GroupedExchangeCommit {
            fence: StorageFence {
                session_id: sid,
                branch_id: BranchId::initial(),
                writer_id: EngineId::new(1),
                expected_rev: 0,
                expected_lease_epoch: LeaseEpoch::initial(),
            },
            terminal_journal_entries: Vec::new(),
            canonical_messages: vec![msg],
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            replay_attachments: Vec::new(),
            continuation_update: None,
            id_counters: None,
        })
        .unwrap();

    let pack_report = source.pack_session_to_file(sid, &archive_path).unwrap();
    assert_eq!(pack_report.session_id, sid);
    assert_eq!(pack_report.blob_count, 2);

    // Destination already has a victim blob under `victim_scope`!
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let victim_secret = b"pre-existing-victim-tenant-blob";
    let victim_ref = dest
        .store_blob_scoped(
            &context_blob_scope(&victim_scope),
            &ContentDigest::sha256_of(victim_secret),
            victim_secret,
        )
        .unwrap();

    let unpack_report = dest
        .unpack_session_from_file(
            &archive_path,
            EngineId::new(9),
            LeaseEpoch::new(3),
            Some(attacker_target.clone()),
        )
        .unwrap();
    assert_eq!(unpack_report.session_id, sid);
    assert_eq!(unpack_report.verified_blob_count, 2);
    assert_eq!(unpack_report.context_scope, attacker_target);

    // Victim's existing blob MUST stay in victim_scope and NEVER be hijacked into attacker_target!
    assert_eq!(
        dest.load_blob_scoped(&victim_ref, &context_blob_scope(&victim_scope))
            .unwrap(),
        victim_secret
    );
    assert!(
        dest.load_blob_scoped(&victim_ref, &context_blob_scope(&attacker_target))
            .is_err(),
        "unpack target_scope_override must NEVER steal pre-existing tenant blobs"
    );

    let lease_status = dest.inspect_session_lease(sid).unwrap().unwrap();
    assert_eq!(lease_status.lease_holder, EngineId::new(9));
    assert_eq!(lease_status.lease_epoch, LeaseEpoch::new(3));
    assert!(lease_status.lease_valid);
    assert_eq!(lease_status.move_state, MoveState::Active);

    // Tamper manifest.session_uuid to invalid UUID -> must be rejected fail-closed!
    let raw_archive = fs::read(&archive_path).unwrap();
    let tampered = rewrite_archive_manifest(&raw_archive, |manifest| {
        manifest.session_uuid = "not-a-valid-uuid".to_owned();
    });
    let dest2 = SqliteSessionStore::open_in_memory().unwrap();
    assert!(
        dest2
            .unpack_session_archive(&tampered, EngineId::new(1), LeaseEpoch::initial(), None)
            .is_err()
    );

    // Bounded decompression rejects oversized gzip payloads fail-closed.
    let mut bomb_encoder = GzEncoder::new(Vec::new(), Compression::best());
    let zeros = vec![0u8; 64 * 1024];
    bomb_encoder.write_all(&zeros).unwrap();
    let bomb_bytes = bomb_encoder.finish().unwrap();
    let bomb_result = dest.unpack_session_archive_with_limit(
        &bomb_bytes,
        EngineId::new(10),
        LeaseEpoch::initial(),
        None,
        1_024,
    );
    assert!(matches!(bomb_result, Err(SdkError::InvalidArgument(_))));
}

fn rewrite_archive_manifest(
    archive_bytes: &[u8],
    mut mutate: impl FnMut(&mut SessionArchiveManifest),
) -> Vec<u8> {
    let mut decoder = GzDecoder::new(Cursor::new(archive_bytes));
    let mut tar_bytes = Vec::new();
    decoder.read_to_end(&mut tar_bytes).unwrap();

    let mut archive = Archive::new(Cursor::new(&tar_bytes));
    let mut members: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_str().unwrap().to_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if path == "manifest.json" {
            let mut manifest: SessionArchiveManifest = serde_json::from_slice(&data).unwrap();
            mutate(&mut manifest);
            data = serde_json::to_vec_pretty(&manifest).unwrap();
        }
        members.push((path, data));
    }

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        for (path, data) in members {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            builder
                .append_data(&mut header, path, data.as_slice())
                .unwrap();
        }
        builder.finish().unwrap();
    }
    gz.finish().unwrap()
}

#[test]
fn session_notes_crud_enforces_storage_fence_move_state_ordering_and_max_limit() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(1);
    store
        .create_session(
            make_header(1, ExecutionContextScope::UserGlobal, 1_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let mut rev = 0u64;
    let fence = |expected_rev: u64, epoch: u64| StorageFence {
        session_id: sid,
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev,
        expected_lease_epoch: LeaseEpoch::new(epoch),
    };

    let n1 = SessionNote::new(
        SessionNoteId::new("unpinned").unwrap(),
        "check logs",
        10,
        false,
    )
    .unwrap();
    let n2 = SessionNote::new(
        SessionNoteId::new("pinned-goal").unwrap(),
        "keep kernel untouched",
        20,
        true,
    )
    .unwrap();

    // Stale epoch must be rejected fail-closed!
    assert!(matches!(
        store.add_session_note(&fence(rev, 99), &n1),
        Err(SdkError::StaleEpoch(_))
    ));

    let (_, next_rev) = store.add_session_note(&fence(rev, 1), &n1).unwrap();
    rev = next_rev;
    let (_, next_rev) = store.add_session_note(&fence(rev, 1), &n2).unwrap();
    rev = next_rev;

    // Frozen move_state must block note mutations fail-closed!
    rev = store.set_move_state(sid, &fence(rev, 1), true).unwrap();
    assert!(matches!(
        store.remove_session_note(&fence(rev, 1), &n1.id),
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        store.clear_session_notes(&fence(rev, 1)),
        Err(SdkError::FenceConflict(_))
    ));
    rev = store.set_move_state(sid, &fence(rev, 1), false).unwrap();

    let listed = store.list_session_notes(sid).unwrap();
    assert_eq!(listed, vec![n2.clone(), n1.clone()]);

    let (removed, next_rev) = store.remove_session_note(&fence(rev, 1), &n1.id).unwrap();
    assert!(removed);
    rev = next_rev;
    let (removed_again, next_rev) = store.remove_session_note(&fence(rev, 1), &n1.id).unwrap();
    assert!(!removed_again);
    rev = next_rev;

    // Fill up to MAX_SESSION_NOTES and verify the next distinct note fails closed.
    for idx in 1..MAX_SESSION_NOTES {
        let note = SessionNote::new(
            SessionNoteId::new(format!("note-{idx}")).unwrap(),
            format!("body {idx}"),
            100 + idx as u64,
            false,
        )
        .unwrap();
        let (_, next_rev) = store.add_session_note(&fence(rev, 1), &note).unwrap();
        rev = next_rev;
    }
    let overflow = SessionNote::new(
        SessionNoteId::new("overflow-note").unwrap(),
        "too many",
        9_999,
        false,
    )
    .unwrap();
    assert!(store.add_session_note(&fence(rev, 1), &overflow).is_err());

    let (cleared, _next_rev) = store.clear_session_notes(&fence(rev, 1)).unwrap();
    assert_eq!(cleared, MAX_SESSION_NOTES);
    assert_eq!(store.list_session_notes(sid).unwrap().len(), 0);
}

#[tokio::test]
async fn strip_replay_payloads_reclaims_blobs_referenced_by_journal_turn_result_while_preserving_shared_blobs()
 {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(901);
    store
        .create_session(
            make_header(901, ExecutionContextScope::UserGlobal, 1_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let scope = session_blob_scope(sid);
    let replay_only_bytes = b"large encrypted provider replay attachment payload 1234567890";
    let shared_bytes = b"payload referenced by both transcript and replay attachment";
    let replay_only_digest = ContentDigest::sha256_of(replay_only_bytes);
    let shared_digest = ContentDigest::sha256_of(shared_bytes);
    let replay_only_ref = store
        .store_blob_scoped(&scope, &replay_only_digest, replay_only_bytes)
        .unwrap();
    let shared_ref = store
        .store_blob_scoped(&scope, &shared_digest, shared_bytes)
        .unwrap();

    let make_att = |payload_ref: oms_contracts::BlobRef| ReplayAttachment {
        owner: ModuleId::new("oms-provider-openai").unwrap(),
        format_version: Version::new(0, 1, 0),
        scope: "reasoning".to_owned(),
        covered_entries: vec![1],
        base_projection_digest: ContentDigest::sha256_of(b"base"),
        compatibility_key: ReplayCompatibilityKey {
            provider_impl: "oms-provider-openai".to_owned(),
            api_family: "responses".to_owned(),
            endpoint: "https://api.openai.com/v1/responses".to_owned(),
            account_scope: ProviderAccountAffinity::new("acct-1").unwrap(),
            model_compat_class: "gpt-5".to_owned(),
            encoding_rev: "v1".to_owned(),
        },
        payload_ref,
        replay_mode: ReplayMode::SignedBlock,
    };
    let replay_only_att = make_att(replay_only_ref.clone());
    let shared_att = make_att(shared_ref.clone());

    // Embed `turn_result.replay_attachments` inside `execution_journal.entry_json` exactly like
    // real runtime turns (`provider_call.rs`), and reference `shared_ref` in canonical_transcript.
    let provider_response_entry = JournalEntry {
        journal_seq: 1,
        session_id: sid,
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Completed,
        payload_digest: ContentDigest::sha256_of(b"provider_response_received"),
        payload_json: serde_json::json!({
            "kind": "provider_response_received",
            "turn_result": {
                "response_id": "resp-1",
                "assistant_content": [{ "type": "text", "text": "done" }],
                "tool_calls": [],
                "finish_reason": "stop",
                "usage": {
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "cached_input_tokens": 0,
                    "reasoning_tokens": 0
                },
                "replay_attachments": [replay_only_att, shared_att],
                "continuation": null
            }
        }),
        recorded_at_unix_ms: 1_050,
    };
    let assistant_msg = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::initial(),
        role: MessageRole::Assistant,
        content: vec![ContentBlock::Text {
            text: format!("retains reference to {}", shared_ref.as_str()),
        }],
        created_at_unix_ms: 1_050,
        injection_receipts: Vec::new(),
    };

    let commit = oms_storage_sqlite::GroupedExchangeCommit {
        fence: StorageFence {
            session_id: sid,
            branch_id: BranchId::initial(),
            writer_id: EngineId::new(1),
            expected_rev: 0,
            expected_lease_epoch: LeaseEpoch::initial(),
        },
        terminal_journal_entries: vec![provider_response_entry],
        canonical_messages: vec![assistant_msg],
        adopted_injection_ids: Vec::new(),
        retention_records: Vec::new(),
        replay_attachments: vec![replay_only_att, shared_att],
        continuation_update: None,
        id_counters: None,
    };
    store.commit_grouped_exchange_atomic(commit).unwrap();

    let report = store
        .garbage_collect_at(
            &GarbageCollectOptions {
                dry_run: false,
                strip_replay_payloads: true,
                delete_older_than_days: None,
                checkpoint_wal: false,
                blob_grace_period_ms: 0,
                active_leased_sessions: BTreeSet::new(),
            },
            2_000,
        )
        .unwrap();

    assert_eq!(report.stripped_replay_attachments, 2);
    assert_eq!(
        report.stripped_replay_bytes,
        replay_only_bytes.len() as u64,
        "replay-only blob must be reclaimed even when named in execution_journal.entry_json"
    );
    assert!(
        store.load_blob_scoped(&replay_only_ref, &scope).is_err(),
        "replay-only blob bytes must be deleted from storage"
    );
    assert_eq!(
        store.load_blob_scoped(&shared_ref, &scope).unwrap(),
        shared_bytes,
        "blob still referenced by canonical_transcript must be preserved"
    );
}

#[test]
fn canonicalize_project_root_resolves_nonexistent_bare_relative_and_parent_traversal_paths() {
    let cwd = oms_platform_user::canonicalize(&std::env::current_dir().unwrap()).unwrap();
    let expected_bare = cwd.join("nonexistent-bare-rel-proj");
    let resolved_bare =
        oms_storage_sqlite::canonicalize_project_root("nonexistent-bare-rel-proj").unwrap();
    assert_eq!(
        resolved_bare,
        expected_bare.to_str().unwrap(),
        "bare relative nonexistent path must resolve against canonical current_dir"
    );

    let tmp = TestTempDir::new("oms-storage-canon-dotdot");
    let canon_tmp = oms_platform_user::canonicalize(tmp.path()).unwrap();
    let dotdot_input = format!(
        "{}/missing-a/missing-b/../final-proj",
        tmp.path().to_str().unwrap()
    );
    let resolved_dotdot = oms_storage_sqlite::canonicalize_project_root(&dotdot_input).unwrap();
    let expected_dotdot = canon_tmp.join("missing-a").join("final-proj");
    assert_eq!(
        resolved_dotdot,
        expected_dotdot.to_str().unwrap(),
        "nonexistent path containing `..` must collapse cleanly onto canonical ancestor"
    );
}

#[tokio::test]
async fn move_project_scope_ignores_spoofed_archive_label_and_relocates_root_children_cleanly() {
    let victim_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/tenants/victim"),
        label: Some("/tenants/victim".to_owned()),
    };
    let spoofed_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/tenants/victim"),
        label: Some("/tmp/decoy".to_owned()),
    };
    let dst_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/tmp/dst"),
        label: Some("/tmp/dst".to_owned()),
    };

    // Pack an archive whose header claims victim's `project_fingerprint` with a decoy `label`.
    let attacker_src = SqliteSessionStore::open_in_memory().unwrap();
    attacker_src
        .create_session(
            make_header(71, spoofed_scope.clone(), 10_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();
    let (archive_bytes, _) = attacker_src
        .pack_session_archive(SessionId::new(71))
        .unwrap();

    // Destination already owns a victim blob under `context_blob_scope(victim_scope)`.
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let victim_blob = b"victim-tenant-confidential-blob";
    let victim_blob_ref = dest
        .store_blob_scoped(
            &context_blob_scope(&victim_scope),
            &ContentDigest::sha256_of(victim_blob),
            victim_blob,
        )
        .unwrap();

    // Unpack without `target_scope_override` then attempt to hijack via moving `/tmp/decoy`.
    dest.unpack_session_archive(
        &archive_bytes,
        EngineId::new(2),
        LeaseEpoch::initial(),
        None,
    )
    .unwrap();
    let spoof_report = dest
        .move_project_scope("/tmp/decoy", "/tmp/dst", true)
        .unwrap();
    assert_eq!(spoof_report.sessions_relocated, 0);
    assert_eq!(spoof_report.blob_scopes_relocated, 0);
    assert_eq!(
        dest.load_blob_scoped(&victim_blob_ref, &context_blob_scope(&victim_scope))
            .unwrap(),
        victim_blob,
        "victim blob must remain under victim scope after spoofed label move"
    );
    assert!(
        dest.load_blob_scoped(&victim_blob_ref, &context_blob_scope(&dst_scope))
            .is_err(),
        "spoofed archive label must never relocate another tenant's blob scope"
    );

    // Root moves `/` -> `/archive` and `/archive` -> `/` must relocate children without double slashes.
    let root_store = SqliteSessionStore::open_in_memory().unwrap();
    let child_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/sub/service"),
        label: Some("/sub/service".to_owned()),
    };
    let archived_child_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/archive/sub/service"),
        label: Some("/archive/sub/service".to_owned()),
    };
    root_store
        .create_session(
            make_header(81, child_scope.clone(), 10_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();
    let child_blob = b"root-child-blob";
    let child_blob_ref = root_store
        .store_blob_scoped(
            &context_blob_scope(&child_scope),
            &ContentDigest::sha256_of(child_blob),
            child_blob,
        )
        .unwrap();

    let from_root = root_store
        .move_project_scope("/", "/archive", true)
        .unwrap();
    assert_eq!(from_root.sessions_relocated, 1);
    assert_eq!(
        root_store
            .load_header(SessionId::new(81))
            .await
            .unwrap()
            .unwrap()
            .context_scope,
        archived_child_scope
    );
    assert_eq!(
        root_store
            .load_blob_scoped(&child_blob_ref, &context_blob_scope(&archived_child_scope))
            .unwrap(),
        child_blob
    );

    let to_root = root_store
        .move_project_scope("/archive", "/", true)
        .unwrap();
    assert_eq!(to_root.sessions_relocated, 1);
    assert_eq!(
        root_store
            .load_header(SessionId::new(81))
            .await
            .unwrap()
            .unwrap()
            .context_scope,
        child_scope
    );
    assert_eq!(
        root_store
            .load_blob_scoped(&child_blob_ref, &context_blob_scope(&child_scope))
            .unwrap(),
        child_blob
    );
}

#[tokio::test]
async fn gc_rejects_delete_older_than_days_zero_without_modifying_sessions() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(1);
    store
        .create_session(
            make_header(1, ExecutionContextScope::UserGlobal, 1_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let err = store
        .garbage_collect_at(
            &GarbageCollectOptions {
                dry_run: false,
                strip_replay_payloads: false,
                delete_older_than_days: Some(0),
                checkpoint_wal: false,
                blob_grace_period_ms: 0,
                active_leased_sessions: BTreeSet::new(),
            },
            10_000,
        )
        .expect_err("delete_older_than_days == Some(0) must fail closed");
    assert!(matches!(err, SdkError::InvalidArgument(_)), "{err:?}");
    assert!(
        store.load_header(sid).await.unwrap().is_some(),
        "rejected GC must leave all sessions intact"
    );
}

#[tokio::test]
async fn session_notes_survive_fork_jsonl_v4_archive_and_2pc_move_and_tamper_invalidates_digest() {
    use oms_storage_sqlite::{
        MoveTxId, NodeId, SessionMoveError, TwoPhaseMoveCoordinator,
        execute_two_phase_session_move, prepare_dest_move_in, prepare_source_move_out,
    };

    let source = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(42);
    let bid = BranchId::initial();
    let writer = EngineId::new(1);
    source
        .create_session(
            make_header(42, ExecutionContextScope::UserGlobal, 1_000),
            writer,
            LeaseEpoch::initial(),
        )
        .unwrap();

    let msg = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::initial(),
        role: MessageRole::User,
        content: vec![ContentBlock::Text {
            text: "remember our constraints".to_owned(),
        }],
        created_at_unix_ms: 1_001,
        injection_receipts: Vec::new(),
    };
    let mut rev = source
        .commit_grouped_exchange_atomic(oms_storage_sqlite::GroupedExchangeCommit {
            fence: StorageFence {
                session_id: sid,
                branch_id: bid,
                writer_id: writer,
                expected_rev: 0,
                expected_lease_epoch: LeaseEpoch::initial(),
            },
            terminal_journal_entries: Vec::new(),
            canonical_messages: vec![msg],
            adopted_injection_ids: Vec::new(),
            retention_records: Vec::new(),
            replay_attachments: Vec::new(),
            continuation_update: None,
            id_counters: None,
        })
        .unwrap();

    let pinned_note = SessionNote::new(
        SessionNoteId::new("pinned-invariant").unwrap(),
        "never touch verified kernels",
        2_000,
        true,
    )
    .unwrap();
    let working_note = SessionNote::new(
        SessionNoteId::new("working-checklist").unwrap(),
        "run clippy and doc checks",
        2_100,
        false,
    )
    .unwrap();
    let expected_notes = vec![pinned_note.clone(), working_note.clone()];

    for note in &expected_notes {
        let (_, next_rev) = source
            .add_session_note(
                &StorageFence {
                    session_id: sid,
                    branch_id: bid,
                    writer_id: writer,
                    expected_rev: rev,
                    expected_lease_epoch: LeaseEpoch::initial(),
                },
                note,
            )
            .unwrap();
        rev = next_rev;
    }

    // 1. fork_session and fork_from_entry both copy all session_notes independently.
    let forked_tip = SessionId::new(142);
    source
        .fork_session(sid, bid, forked_tip, Some("tip fork"))
        .unwrap();
    assert_eq!(
        source.list_session_notes(forked_tip).unwrap(),
        expected_notes
    );

    let forked_entry = SessionId::new(143);
    source
        .fork_from_entry(
            sid,
            bid,
            1,
            forked_entry,
            Some("entry fork"),
            Some("manual"),
        )
        .unwrap();
    assert_eq!(
        source.list_session_notes(forked_entry).unwrap(),
        expected_notes
    );

    // Mutating notes on a fork must not affect the parent session.
    source
        .remove_session_note(
            &StorageFence {
                session_id: forked_tip,
                branch_id: bid,
                writer_id: writer,
                expected_rev: 0,
                expected_lease_epoch: LeaseEpoch::initial(),
            },
            &working_note.id,
        )
        .unwrap();
    assert_eq!(source.list_session_notes(forked_tip).unwrap().len(), 1);
    assert_eq!(source.list_session_notes(sid).unwrap(), expected_notes);

    // 2. JSONL v4 export/import preserves session_notes and rejects duplicate note IDs.
    let v4_text = source.export_jsonl_v4(sid).unwrap();
    assert!(v4_text.contains("oms_session_note_v4"), "{v4_text}");
    let v4_dest = SqliteSessionStore::open_in_memory().unwrap();
    v4_dest
        .import_jsonl_v4(&v4_text, EngineId::new(2), LeaseEpoch::initial())
        .unwrap();
    assert_eq!(v4_dest.list_session_notes(sid).unwrap(), expected_notes);

    // Duplicate note ID in JSONL v4 must be rejected fail-closed.
    let note_line = v4_text
        .lines()
        .find(|line| line.contains("oms_session_note_v4"))
        .unwrap();
    let mut lines: Vec<String> = v4_text.lines().map(str::to_owned).collect();
    let mut hdr: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    let old_count = hdr["record_count"].as_u64().unwrap();
    hdr["record_count"] = serde_json::json!(old_count + 1);
    lines[0] = serde_json::to_string(&hdr).unwrap();
    lines.push(note_line.to_owned());
    let dup_v4 = format!("{}\n", lines.join("\n"));
    let dup_dest = SqliteSessionStore::open_in_memory().unwrap();
    assert!(
        dup_dest
            .import_jsonl_v4(&dup_v4, EngineId::new(2), LeaseEpoch::initial())
            .is_err()
    );

    // 3. Archive pack/unpack preserves session_notes losslessly.
    let (archive_bytes, _) = source.pack_session_archive(sid).unwrap();
    let archive_dest = SqliteSessionStore::open_in_memory().unwrap();
    archive_dest
        .unpack_session_archive(
            &archive_bytes,
            EngineId::new(3),
            LeaseEpoch::initial(),
            None,
        )
        .unwrap();
    assert_eq!(
        archive_dest.list_session_notes(sid).unwrap(),
        expected_notes
    );

    // 4. 2PC session move preserves session_notes AND note tampering invalidates digest.
    let move_dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();
    let tx_id = MoveTxId::new(901);

    let prepared =
        prepare_source_move_out(&source, tx_id, sid, NodeId::new(1), NodeId::new(2)).unwrap();
    assert_eq!(prepared.bundle.session_notes, expected_notes);

    let mut tampered = prepared.bundle.clone();
    tampered.session_notes[0].body = "tampered note body".to_owned();
    let tamper_dest = SqliteSessionStore::open_in_memory().unwrap();
    let tamper_err = prepare_dest_move_in(&tamper_dest, tx_id, &tampered)
        .expect_err("tampering a session note must invalidate 2PC snapshot digest");
    assert!(
        matches!(tamper_err, SessionMoveError::DigestMismatch { .. }),
        "{tamper_err:?}"
    );
    assert_eq!(tamper_dest.list_session_notes(sid).unwrap(), Vec::new());

    // Complete the legitimate move and verify destination holds identical notes.
    execute_two_phase_session_move(
        &coordinator,
        &source,
        &move_dest,
        tx_id,
        sid,
        NodeId::new(1),
        NodeId::new(2),
        EngineId::new(4),
    )
    .unwrap();
    assert_eq!(move_dest.list_session_notes(sid).unwrap(), expected_notes);
}

#[test]
fn pack_session_archive_deduplicates_blobs_supports_legacy_inline_hex_and_enforces_pack_limits() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(55);
    source
        .create_session(
            make_header(55, ExecutionContextScope::UserGlobal, 5_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let scope = session_blob_scope(sid);
    let blob_a = vec![0xABu8; 4_096];
    let blob_b = b"second-distinct-blob-payload".to_vec();
    let ref_a = source
        .store_blob_scoped(&scope, &ContentDigest::sha256_of(&blob_a), &blob_a)
        .unwrap();
    let ref_b = source
        .store_blob_scoped(&scope, &ContentDigest::sha256_of(&blob_b), &blob_b)
        .unwrap();

    // Standalone JSONL v4 stays self-contained with inline `bytes_hex`.
    let standalone_v4 = source.export_jsonl_v4(sid).unwrap();
    assert!(
        standalone_v4.contains("\"bytes_hex\""),
        "standalone JSONL v4 export must include inline bytes_hex"
    );
    let standalone_dest = SqliteSessionStore::open_in_memory().unwrap();
    standalone_dest
        .import_jsonl_v4(&standalone_v4, EngineId::new(2), LeaseEpoch::initial())
        .unwrap();
    assert_eq!(
        standalone_dest.load_blob_scoped(&ref_a, &scope).unwrap(),
        blob_a
    );

    // Compact archive omits `bytes_hex` inside `session.jsonl` so blobs are stored once.
    let (archive_bytes, pack_report) = source.pack_session_archive(sid).unwrap();
    assert_eq!(pack_report.blob_count, 2);

    let mut decoder = GzDecoder::new(Cursor::new(&archive_bytes));
    let mut tar_bytes = Vec::new();
    decoder.read_to_end(&mut tar_bytes).unwrap();
    let mut archive = Archive::new(Cursor::new(&tar_bytes));
    let mut archive_jsonl = String::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.path().unwrap().to_str().unwrap() == "session.jsonl" {
            entry.read_to_string(&mut archive_jsonl).unwrap();
        }
    }
    assert!(
        !archive_jsonl.contains("\"bytes_hex\""),
        "archive session.jsonl must not duplicate blob bytes as hex:\n{archive_jsonl}"
    );
    // Archive session.jsonl without external blobs must fail closed in standalone import_jsonl_v4.
    let missing_ext_dest = SqliteSessionStore::open_in_memory().unwrap();
    assert!(
        missing_ext_dest
            .import_jsonl_v4(&archive_jsonl, EngineId::new(2), LeaseEpoch::initial())
            .is_err()
    );

    // Unpacking the compact archive restores every blob losslessly.
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let unpack_report = dest
        .unpack_session_archive(
            &archive_bytes,
            EngineId::new(3),
            LeaseEpoch::initial(),
            None,
        )
        .unwrap();
    assert_eq!(unpack_report.verified_blob_count, 2);
    assert_eq!(dest.load_blob_scoped(&ref_a, &scope).unwrap(), blob_a);
    assert_eq!(dest.load_blob_scoped(&ref_b, &scope).unwrap(), blob_b);

    // Legacy archive with inline `bytes_hex` in `session.jsonl` still unpacks cleanly.
    let legacy_archive = rewrite_archive_with_inline_jsonl(&archive_bytes, &standalone_v4);
    let legacy_dest = SqliteSessionStore::open_in_memory().unwrap();
    legacy_dest
        .unpack_session_archive(
            &legacy_archive,
            EngineId::new(4),
            LeaseEpoch::initial(),
            None,
        )
        .unwrap();
    assert_eq!(
        legacy_dest.load_blob_scoped(&ref_a, &scope).unwrap(),
        blob_a
    );

    // Pack limits fail closed BEFORE/WHILE packing:
    // (a) Entry count limit (manifest + session.jsonl + 2 blobs = 4 entries).
    let entry_err = source
        .pack_session_archive_with_limits(
            sid,
            3,
            oms_storage_sqlite::MAX_ARCHIVE_MEMBER_BYTES,
            oms_storage_sqlite::MAX_ARCHIVE_UNCOMPRESSED_BYTES,
            oms_storage_sqlite::MAX_ARCHIVE_COMPRESSED_BYTES,
        )
        .expect_err("exceeding max_entries must fail closed during pack");
    assert!(matches!(entry_err, SdkError::InvalidArgument(_)));

    // (b) Member size limit (blob_a is 4_096 bytes).
    let member_err = source
        .pack_session_archive_with_limits(
            sid,
            oms_storage_sqlite::MAX_ARCHIVE_ENTRIES,
            2_048,
            oms_storage_sqlite::MAX_ARCHIVE_UNCOMPRESSED_BYTES,
            oms_storage_sqlite::MAX_ARCHIVE_COMPRESSED_BYTES,
        )
        .expect_err("exceeding max_member_bytes must fail closed during pack");
    assert!(matches!(member_err, SdkError::InvalidArgument(_)));

    // (c) Uncompressed tar stream limit (just below actual serialized tar size).
    let tar_size = u64::try_from(tar_bytes.len()).unwrap();
    let uncompressed_err = source
        .pack_session_archive_with_limits(
            sid,
            oms_storage_sqlite::MAX_ARCHIVE_ENTRIES,
            oms_storage_sqlite::MAX_ARCHIVE_MEMBER_BYTES,
            tar_size.saturating_sub(1),
            oms_storage_sqlite::MAX_ARCHIVE_COMPRESSED_BYTES,
        )
        .expect_err("exceeding max_uncompressed_bytes tar stream must fail closed during pack");
    assert!(matches!(uncompressed_err, SdkError::InvalidArgument(_)));

    // (d) Compressed archive limit (use a clear margin below gzip timestamp variance).
    let compressed_err = source
        .pack_session_archive_with_limits(
            sid,
            oms_storage_sqlite::MAX_ARCHIVE_ENTRIES,
            oms_storage_sqlite::MAX_ARCHIVE_MEMBER_BYTES,
            oms_storage_sqlite::MAX_ARCHIVE_UNCOMPRESSED_BYTES,
            (archive_bytes.len() / 2).max(1),
        )
        .expect_err("exceeding max_compressed_bytes must fail closed during pack");
    assert!(matches!(compressed_err, SdkError::InvalidArgument(_)));
}

fn rewrite_archive_with_inline_jsonl(archive_bytes: &[u8], inline_jsonl: &str) -> Vec<u8> {
    let mut decoder = GzDecoder::new(Cursor::new(archive_bytes));
    let mut tar_bytes = Vec::new();
    decoder.read_to_end(&mut tar_bytes).unwrap();

    let mut archive = Archive::new(Cursor::new(&tar_bytes));
    let mut members: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_str().unwrap().to_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if path == "session.jsonl" {
            data = inline_jsonl.as_bytes().to_vec();
        } else if path == "manifest.json" {
            let mut manifest: SessionArchiveManifest = serde_json::from_slice(&data).unwrap();
            let inline_bytes = inline_jsonl.as_bytes();
            ContentDigest::sha256_of(inline_bytes)
                .as_hex()
                .clone_into(&mut manifest.jsonl_v4_sha256);
            manifest.jsonl_v4_bytes = inline_bytes.len() as u64;
            manifest.total_uncompressed_bytes =
                manifest.jsonl_v4_bytes + manifest.blob_digests.values().copied().sum::<u64>();
            data = serde_json::to_vec_pretty(&manifest).unwrap();
        }
        members.push((path, data));
    }

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        for (path, data) in members {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            builder
                .append_data(&mut header, path, data.as_slice())
                .unwrap();
        }
        builder.finish().unwrap();
    }
    gz.finish().unwrap()
}

#[tokio::test]
async fn garbage_collect_delete_records_tombstone_preserves_move_history_and_blocks_resurrection() {
    let source = SqliteSessionStore::open_in_memory().unwrap();
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let coordinator = TwoPhaseMoveCoordinator::open_in_memory().unwrap();

    let now_ms: u64 = 1_800_000_000_000;
    let cold_ms: u64 = now_ms - (45 * 24 * 60 * 60 * 1_000);
    let moved_sid = SessionId::new(1_250);

    source
        .create_session(
            make_header(
                moved_sid.as_u64(),
                ExecutionContextScope::UserGlobal,
                cold_ms,
            ),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

    let tx_1 = coordinator
        .reserve_next_move_tx(moved_sid, NodeId::new(1), NodeId::new(2))
        .unwrap();
    let prepared =
        prepare_source_move_out(&source, tx_1, moved_sid, NodeId::new(1), NodeId::new(2)).unwrap();
    let saved_bundle = prepared.bundle.clone();

    execute_two_phase_session_move(
        &coordinator,
        &source,
        &dest,
        tx_1,
        moved_sid,
        NodeId::new(1),
        NodeId::new(2),
        EngineId::new(22),
    )
    .unwrap();

    let exported_v4 = dest.export_jsonl_v4(moved_sid).unwrap();
    let moved_updated_at = dest
        .load_header(moved_sid)
        .await
        .unwrap()
        .expect("moved session present on dest")
        .updated_at_unix_ms;
    let gc_now_ms = moved_updated_at.saturating_add(45 * 24 * 60 * 60 * 1_000);

    // 1. `dry_run = true` must report the deletion without mutating storage or writing a tombstone.
    let dry_report = dest
        .garbage_collect_at(
            &GarbageCollectOptions {
                dry_run: true,
                delete_older_than_days: Some(30),
                ..GarbageCollectOptions::default()
            },
            gc_now_ms,
        )
        .unwrap();
    assert_eq!(dry_report.deleted_sessions, 1);
    assert!(
        dest.load_header(moved_sid).await.unwrap().is_some(),
        "dry_run must leave cold session intact"
    );

    // Also create a second local-only cold session to verify fresh inbound moves targeting a
    // GC-deleted session ID fail closed on the `deleted_sessions` (`was_moved_out = 0`) tombstone.
    let local_cold_sid = SessionId::new(1_260);
    dest.create_session(
        make_header(
            local_cold_sid.as_u64(),
            ExecutionContextScope::UserGlobal,
            cold_ms,
        ),
        EngineId::new(1),
        LeaseEpoch::initial(),
    )
    .unwrap();

    // Verify `dry_run` rolled back cleanly without writing tombstones (calling `create_session`
    // fails only because the active session still exists, NOT with a deleted-session tombstone).
    let dry_create_err = dest
        .create_session(
            make_header(
                moved_sid.as_u64(),
                ExecutionContextScope::UserGlobal,
                gc_now_ms,
            ),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .expect_err("active session must still exist after dry_run");
    assert!(
        !dry_create_err.to_string().contains("deleted"),
        "dry_run must not leave a deleted_sessions tombstone, got: {dry_create_err}"
    );
    assert!(dest.load_header(local_cold_sid).await.unwrap().is_some());

    // 2. Live GC deletion permanently removes both aged sessions while recording tombstones,
    //    advancing the monotonic ID counter, and preserving `session_move_tx_history`.
    let live_report = dest
        .garbage_collect_at(
            &GarbageCollectOptions {
                dry_run: false,
                delete_older_than_days: Some(30),
                ..GarbageCollectOptions::default()
            },
            gc_now_ms,
        )
        .unwrap();
    assert_eq!(live_report.deleted_sessions, 2);
    assert!(dest.load_header(moved_sid).await.unwrap().is_none());
    assert!(dest.load_header(local_cold_sid).await.unwrap().is_none());

    // Monotonic session ID allocation must stay strictly above every GC-deleted ID.
    let next_allocated = dest.allocate_session_id().unwrap();
    assert!(
        next_allocated.as_u64() > local_cold_sid.as_u64(),
        "allocate_session_id must advance past GC-deleted session IDs, got {}",
        next_allocated.as_u64()
    );

    // Direct `create_session` reuse fails closed on the `deleted_sessions` tombstone.
    let live_create_err = dest
        .create_session(
            make_header(
                moved_sid.as_u64(),
                ExecutionContextScope::UserGlobal,
                gc_now_ms,
            ),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .expect_err("recreating GC-deleted session ID must fail closed");
    assert!(
        matches!(live_create_err, SdkError::FenceConflict(_))
            && live_create_err.to_string().contains("deleted"),
        "expected deleted tombstone FenceConflict, got: {live_create_err}"
    );

    // JSONL v4 re-import fails closed on tombstone.
    assert!(matches!(
        dest.import_jsonl_v4(&exported_v4, EngineId::new(1), LeaseEpoch::initial()),
        Err(SdkError::FenceConflict(_))
    ));

    // Delayed 2PC prepare replay fails closed because `session_move_tx_history` is preserved.
    assert!(matches!(
        prepare_dest_move_in(&dest, tx_1, &saved_bundle),
        Err(SessionMoveError::CommitAlreadyDecided { tx_id: 1 })
    ));
    assert!(dest.load_header(moved_sid).await.unwrap().is_none());

    // A brand-new 2PC move targeting a GC-deleted `Active` session ID fails closed on the
    // `deleted_sessions` (`was_moved_out = 0`) tombstone.
    source
        .create_session(
            make_header(
                local_cold_sid.as_u64(),
                ExecutionContextScope::UserGlobal,
                now_ms,
            ),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();
    let prepared_new = prepare_source_move_out(
        &source,
        MoveTxId::new(2),
        local_cold_sid,
        NodeId::new(1),
        NodeId::new(2),
    )
    .unwrap();
    assert!(matches!(
        prepare_dest_move_in(&dest, MoveTxId::new(2), &prepared_new.bundle),
        Err(SessionMoveError::Storage(SdkError::FenceConflict(_)))
    ));
    assert!(dest.load_header(local_cold_sid).await.unwrap().is_none());
}

/// A store whose session 5 has a message with `text`, and one of each record that is numbered by
/// the session ID or by an ID made from it.
async fn store_with_session_5(text: &str, created_at_unix_ms: u64) -> SqliteSessionStore {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let (session_id, branch_id) = (SessionId::new(5), BranchId::initial());
    let scope = ExecutionContextScope::Session {
        session_id,
        branch_id,
    };
    store
        .create_session(
            make_header(5, scope.clone(), created_at_unix_ms),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();
    let mut fence = StorageFence {
        session_id,
        branch_id,
        writer_id: EngineId::new(1),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::initial(),
    };

    let instruction = b"stay in plan mode";
    let digest = ContentDigest::sha256_of(instruction);
    let receipt = InjectionReceipt {
        injection_id: "inj:s5:b1:0123".to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"mode-gate"),
        config_digest: ContentDigest::sha256_of(b"config"),
        renderer_version: Version::new(0, 1, 0),
        placement: PromptRegion::SessionStartMemory,
        ordering_key: "01:mode-gate".to_owned(),
        rendered_content_ref: blob_ref_for_digest(&digest).unwrap(),
        rendered_content_digest: digest,
        visibility_scope: scope,
        delivery_state: DeliveryState::Frozen,
        delivered_at_unix_ms: None,
    };
    fence.expected_rev = store
        .store_frozen_receipt(&fence, &receipt, instruction)
        .unwrap();
    let (submitted_rev, _) = store
        .transition_injection_receipt(
            &fence,
            &receipt.injection_id,
            DeliveryState::Submitted,
            None,
        )
        .unwrap();
    fence.expected_rev = submitted_rev;
    let (acknowledged_rev, acknowledged) = store
        .transition_injection_receipt(
            &fence,
            &receipt.injection_id,
            DeliveryState::Acknowledged,
            Some(created_at_unix_ms),
        )
        .unwrap();
    fence.expected_rev = acknowledged_rev;

    let payload_ref = store
        .store_blob_scoped(
            &session_blob_scope(session_id),
            &ContentDigest::sha256_of(text.as_bytes()),
            text.as_bytes(),
        )
        .unwrap();
    let message = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::initial(),
        role: MessageRole::User,
        content: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        created_at_unix_ms,
        injection_receipts: vec![acknowledged],
    };
    let journal_payload = serde_json::json!({
        "kind": "user_message",
        "middleware_injection_ids": [receipt.injection_id],
    });
    let journal_entry = JournalEntry {
        journal_seq: 1,
        session_id,
        branch_id,
        turn_id: TurnId::initial(),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(journal_payload.to_string().as_bytes()),
        payload_json: journal_payload,
        recorded_at_unix_ms: created_at_unix_ms,
    };
    let retention = RetentionRecord {
        idempotency_key: IdempotencyKey::new("ret:5:1:1:oms-memory-local").unwrap(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id,
        branch_id,
        status: RetentionStatus::RetentionRequested,
        payload_ref,
        created_at_unix_ms,
        acknowledged_at_unix_ms: None,
    };
    fence.expected_rev = store
        .commit_exchange_atomic(&fence, message, journal_entry, vec![retention])
        .await
        .unwrap();
    store.create_checkpoint(&fence, "start", 1).unwrap();
    store
}

#[tokio::test]
async fn an_archive_whose_session_id_is_used_here_unpacks_under_a_new_one() {
    let branch_id = BranchId::initial();
    let local = store_with_session_5("local work", 1_000).await;
    let remote = store_with_session_5("remote work", 2_000).await;
    let taken_id = SessionId::new(5);
    let local_before = local.export_jsonl_v4(taken_id).unwrap();
    let unpack = |archive: &[u8]| {
        local.unpack_session_archive(archive, EngineId::new(9), LeaseEpoch::initial(), None)
    };

    let (remote_archive, _) = remote.pack_session_archive(taken_id).unwrap();
    let report = unpack(&remote_archive).unwrap();
    let new_id = report.session_id;
    assert_eq!(report.archived_session_id, taken_id);
    assert_ne!(new_id, taken_id);
    assert_eq!(local.export_jsonl_v4(taken_id).unwrap(), local_before);

    let new_scope = ExecutionContextScope::Session {
        session_id: new_id,
        branch_id,
    };
    let new_header = local.load_header(new_id).await.unwrap().unwrap();
    assert_eq!(new_header.context_scope, new_scope);
    assert_ne!(
        local.session_uuid(&taken_id).unwrap(),
        local.session_uuid(&new_id).unwrap()
    );

    let transcript = local.load_transcript(new_id, branch_id).await.unwrap();
    assert_eq!(
        transcript[0].content,
        vec![ContentBlock::Text {
            text: "remote work".to_owned()
        }]
    );
    let receipts = local.load_adopted_receipts(new_id, branch_id).unwrap();
    assert_eq!(receipts.len(), 1);
    let injection_id = &receipts[0].injection_id;
    assert_eq!(receipts[0].visibility_scope, new_scope);
    assert_eq!(transcript[0].injection_receipts[0], receipts[0]);
    assert_eq!(
        local.load_receipt_content(injection_id, new_id).unwrap(),
        b"stay in plan mode"
    );
    let journal = local.load_journal(new_id).await.unwrap();
    assert_eq!(
        journal[0].payload_json["middleware_injection_ids"],
        serde_json::json!([injection_id])
    );
    let retention = local.load_all_retention(new_id).unwrap();
    assert_eq!(
        retention[0].idempotency_key.as_str(),
        format!("ret:{}:1:1:oms-memory-local", new_id.as_u64())
    );
    assert_eq!(
        local
            .load_blob_scoped(&retention[0].payload_ref, &session_blob_scope(new_id))
            .unwrap(),
        b"remote work"
    );
    assert_eq!(
        local.list_checkpoints(&new_id, &branch_id).unwrap().len(),
        1
    );

    // The very same session is not duplicated, but it comes back after it was deleted.
    let (own_archive, _) = local.pack_session_archive(taken_id).unwrap();
    let refusal = unpack(&own_archive).unwrap_err();
    assert!(refusal.to_string().contains("already exists"), "{refusal}");
    local.delete_session(&taken_id).unwrap();
    let restored = unpack(&own_archive).unwrap();
    assert!(restored.session_id > new_id);
}
