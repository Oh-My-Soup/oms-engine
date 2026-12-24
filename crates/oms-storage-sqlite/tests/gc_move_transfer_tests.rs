//! Integration tests for storage garbage collection (`gc`), project-scope relocation (`mv`),
//! portable verified session archives (`pack`/`unpack`), lease status inspection, and durable
//! compaction-surviving `session_notes`.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{fs, io::Write};

use flate2::{Compression, write::GzEncoder};
use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, ContentDigest, EngineId, ExecutionContextScope,
    LeaseEpoch, MAX_SESSION_NOTES, MessageRole, ModuleId, ProviderAccountAffinity,
    ReplayAttachment, ReplayCompatibilityKey, ReplayMode, SESSION_SCHEMA_VERSION, SessionHeader,
    SessionId, SessionNote, SessionNoteId, StorageFence, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    GarbageCollectOptions, MoveState, SqliteSessionStore, context_blob_scope, session_blob_scope,
};
use semver::Version;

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
async fn gc_dry_run_and_apply_sweep_unreferenced_blobs_replay_payloads_and_cold_sessions() {
    let dir = std::env::temp_dir().join(format!("oms-storage-gc-{}", std::process::id()));
    let _clean = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("sessions.sqlite");

    {
        let store = SqliteSessionStore::open(&db_path).unwrap();
        let now_ms: u64 = 1_750_000_000_000;
        let cold_ms = now_ms - (45 * 24 * 60 * 60 * 1_000);

        let sid_active = SessionId::new(1);
        let sid_cold_unpinned = SessionId::new(2);
        let sid_cold_pinned = SessionId::new(3);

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
        store.set_session_pin(&sid_cold_pinned, true).unwrap();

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

        let dry_opts = GarbageCollectOptions {
            dry_run: true,
            strip_replay_payloads: true,
            archive_older_than_days: Some(30),
            checkpoint_wal: true,
        };
        let dry_report = store.garbage_collect_at(&dry_opts, now_ms).unwrap();
        assert!(dry_report.dry_run);
        assert_eq!(dry_report.archived_sessions_pruned, 1);
        assert_eq!(dry_report.stripped_replay_attachments, 1);
        // Sweeps orphan blob + stripped replay blob + unretained canonical-message blob.
        assert_eq!(dry_report.unreferenced_blobs_removed, 3);
        assert!(!dry_report.wal_checkpointed);

        // Verify dry-run left every row and blob untouched!
        assert!(
            store
                .load_header(sid_cold_unpinned)
                .await
                .unwrap()
                .is_some()
        );
        assert!(store.load_header(sid_cold_pinned).await.unwrap().is_some());
        assert!(
            store
                .load_blob_scoped(&orphan_ref, &session_blob_scope(sid_active))
                .is_ok()
        );

        // Now apply cleanly.
        let apply_opts = GarbageCollectOptions {
            dry_run: false,
            ..dry_opts
        };
        let apply_report = store.garbage_collect_at(&apply_opts, now_ms).unwrap();
        assert!(!apply_report.dry_run);
        assert_eq!(apply_report.archived_sessions_pruned, 1);
        assert_eq!(apply_report.stripped_replay_attachments, 1);
        assert_eq!(apply_report.unreferenced_blobs_removed, 3);
        assert!(apply_report.freed_blob_bytes >= (orphan_bytes.len() + replay_bytes.len()) as u64);
        assert!(apply_report.wal_checkpointed);

        // Active canonical transcript remains completely intact after GC!
        let remaining_transcript = store
            .load_transcript(sid_active, BranchId::initial())
            .await
            .unwrap();
        assert_eq!(remaining_transcript.len(), 1);

        // Unpinned cold session removed; pinned cold session preserved!
        assert!(
            store
                .load_header(sid_cold_unpinned)
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.load_header(sid_cold_pinned).await.unwrap().is_some());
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

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn move_project_scope_relocates_sessions_and_blobs_and_blocks_frozen_sessions() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let old_root = "/repos/old-workspace";
    let nested_old = "/repos/old-workspace/packages/core";
    let new_root = "/repos/new-workspace";
    let nested_new = "/repos/new-workspace/packages/core";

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
            make_header(2, nested_scope, 10_000),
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

    let scoped_bytes = b"project-scoped-context-blob";
    let scoped_digest = ContentDigest::sha256_of(scoped_bytes);
    let scoped_ref = store
        .store_blob_scoped(
            &context_blob_scope(&old_scope),
            &scoped_digest,
            scoped_bytes,
        )
        .unwrap();

    // Freeze session 1 -> project move must fail closed without relocating session 2!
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
    let blocked = store.move_project_scope(old_root, new_root, true);
    assert!(matches!(blocked, Err(SdkError::FenceConflict(_))));

    // Unfreeze session 1 -> project move succeeds atomically for both root and nested subdir.
    let thaw_fence = StorageFence {
        expected_rev: frozen_rev,
        ..freeze_fence
    };
    store
        .set_move_state(SessionId::new(1), &thaw_fence, false)
        .unwrap();
    let report = store.move_project_scope(old_root, new_root, true).unwrap();
    assert_eq!(report.sessions_relocated, 2);
    assert_eq!(
        report.relocated_session_ids,
        vec![SessionId::new(1), SessionId::new(2)]
    );
    assert!(report.blob_scopes_relocated >= 1);

    let expected_new_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(new_root.as_bytes()),
        label: Some(new_root.to_owned()),
    };
    let expected_nested_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(nested_new.as_bytes()),
        label: Some(nested_new.to_owned()),
    };

    let h1 = store.load_header(SessionId::new(1)).await.unwrap().unwrap();
    let h2 = store.load_header(SessionId::new(2)).await.unwrap().unwrap();
    let h3 = store.load_header(SessionId::new(3)).await.unwrap().unwrap();
    assert_eq!(h1.context_scope, expected_new_scope);
    assert_eq!(h2.context_scope, expected_nested_scope);
    assert_eq!(h3.context_scope, unrelated_scope);

    // Scoped blob is now readable under the relocated project scope, NOT the old one.
    assert!(
        store
            .load_blob_scoped(&scoped_ref, &context_blob_scope(&old_scope))
            .is_err()
    );
    assert_eq!(
        store
            .load_blob_scoped(&scoped_ref, &context_blob_scope(&expected_new_scope))
            .unwrap(),
        scoped_bytes
    );
}

#[tokio::test]
async fn session_pack_unpack_roundtrips_with_integrity_and_bounded_decompression() {
    let dir = std::env::temp_dir().join(format!("oms-storage-pack-{}", std::process::id()));
    let _clean = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let archive_path = dir.join("session-7.tar.gz");

    let source = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(7);
    source
        .create_session(
            make_header(7, ExecutionContextScope::UserGlobal, 1_735_000_000_000),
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

    // Includes both the explicit attachment blob and the auto-persisted canonical message blob.
    let pack_report = source.pack_session_to_file(sid, &archive_path).unwrap();
    assert_eq!(pack_report.session_id, sid);
    assert_eq!(pack_report.blob_count, 2);

    let dest = SqliteSessionStore::open_in_memory().unwrap();
    let relocated_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/remote/checkout"),
        label: Some("/remote/checkout".to_owned()),
    };
    let unpack_report = dest
        .unpack_session_from_file(
            &archive_path,
            EngineId::new(9),
            LeaseEpoch::new(3),
            Some(relocated_scope.clone()),
        )
        .unwrap();
    assert_eq!(unpack_report.session_id, sid);
    assert_eq!(unpack_report.verified_blob_count, 2);
    assert_eq!(unpack_report.context_scope, relocated_scope);
    assert_eq!(
        dest.load_blob_scoped(&blob_ref, &session_blob_scope(sid))
            .unwrap(),
        blob_payload
    );

    let lease_status = dest.inspect_session_lease(sid).unwrap().unwrap();
    assert_eq!(lease_status.lease_holder, EngineId::new(9));
    assert_eq!(lease_status.lease_epoch, LeaseEpoch::new(3));
    assert!(lease_status.lease_valid);
    assert_eq!(lease_status.move_state, MoveState::Active);

    // Bounded decompression rejects oversized gzip payloads fail-closed!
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
    assert!(
        matches!(bomb_result, Err(SdkError::InvalidArgument(_))),
        "oversized decompressed archive must be rejected fail-closed, got {bomb_result:?}"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn session_notes_crud_orders_pinned_first_and_enforces_max_limit() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(1);
    store
        .create_session(
            make_header(1, ExecutionContextScope::UserGlobal, 1_000),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();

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
    store.add_session_note(sid, &n1).unwrap();
    store.add_session_note(sid, &n2).unwrap();

    let listed = store.list_session_notes(sid).unwrap();
    assert_eq!(listed, vec![n2.clone(), n1.clone()]);

    assert!(store.remove_session_note(sid, &n1.id).unwrap());
    assert!(!store.remove_session_note(sid, &n1.id).unwrap());

    // Fill up to MAX_SESSION_NOTES and verify the next distinct note fails closed.
    for idx in 1..MAX_SESSION_NOTES {
        let note = SessionNote::new(
            SessionNoteId::new(format!("note-{idx}")).unwrap(),
            format!("body {idx}"),
            100 + idx as u64,
            false,
        )
        .unwrap();
        store.add_session_note(sid, &note).unwrap();
    }
    let overflow = SessionNote::new(
        SessionNoteId::new("overflow-note").unwrap(),
        "too many",
        9_999,
        false,
    )
    .unwrap();
    assert!(store.add_session_note(sid, &overflow).is_err());

    let cleared = store.clear_session_notes(sid).unwrap();
    assert_eq!(cleared, MAX_SESSION_NOTES);
    assert_eq!(store.list_session_notes(sid).unwrap().len(), 0);
}
