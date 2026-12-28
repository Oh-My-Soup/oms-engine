//! Integration tests for durable `StaleMoveMarker` forced-fork semantics, portable plain `.tar`
//! and gzip `.tar.gz` session archives, hostile archive rejection (`CS-37`, `CS-48`, `CS-49`),
//! and `SQLITE_OPEN_NOFOLLOW` symlink defense.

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
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use flate2::{Compression, write::GzEncoder};
use oms_contracts::{
    BranchId, CanonicalMessage, ContentBlock, ContentDigest, EffectLifecycleState, EngineId,
    ExecutionContextScope, JournalEntry, LeaseEpoch, MessageRole, SESSION_SCHEMA_VERSION,
    SessionHeader, SessionId, StorageFence, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_sqlite::{
    GroupedExchangeCommit, STALE_MOVE_FORK_TRIGGER, SessionArchiveFormat, SqliteSessionStore,
    StaleMoveResumeOutcome, session_blob_scope,
};
use semver::Version;
use tar::{Builder, EntryType, Header};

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

fn make_header(session_id: u64, scope: ExecutionContextScope) -> SessionHeader {
    SessionHeader {
        session_id: SessionId::new(session_id),
        active_branch_id: BranchId::initial(),
        revision: 0,
        lease_holder: EngineId::new(1),
        lease_epoch: LeaseEpoch::initial(),
        context_scope: scope,
        schema_version: Version::parse(SESSION_SCHEMA_VERSION).unwrap(),
        created_at_unix_ms: 1_735_000_000_000,
        updated_at_unix_ms: 1_735_000_000_000,
    }
}

fn seed_session_with_message_and_blob(store: &SqliteSessionStore, sid: SessionId) -> Vec<u8> {
    let scope = ExecutionContextScope::Session {
        session_id: sid,
        branch_id: BranchId::initial(),
    };
    store
        .create_session(
            make_header(sid.as_u64(), scope),
            EngineId::new(1),
            LeaseEpoch::initial(),
        )
        .unwrap();
    let payload = b"portable-session-blob-bytes".to_vec();
    let digest = ContentDigest::sha256_of(&payload);
    let blob_ref = store
        .store_blob_scoped(&session_blob_scope(sid), &digest, &payload)
        .unwrap();

    let msg = CanonicalMessage {
        entry_id: 1,
        parent_entry_id: None,
        turn_id: TurnId::initial(),
        role: MessageRole::User,
        content: vec![ContentBlock::Text {
            text: format!("See {}", blob_ref.as_str()),
        }],
        created_at_unix_ms: 1_735_000_000_100,
        injection_receipts: Vec::new(),
    };
    store
        .commit_grouped_exchange_atomic(GroupedExchangeCommit {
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
    payload
}

fn build_hostile_tar(mut build: impl FnMut(&mut Builder<Vec<u8>>)) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    build(&mut builder);
    builder.into_inner().unwrap()
}

#[tokio::test]
async fn stale_move_marker_fences_in_place_writes_and_forces_fork_on_resume() {
    let store = SqliteSessionStore::open_in_memory().unwrap();
    let sid = SessionId::new(7);
    let _blob = seed_session_with_message_and_blob(&store, sid);

    // Invalid destination labels fail closed.
    for bad_label in ["", "   ", "dest\nnewline", "dest\0nul", &"x".repeat(257)] {
        assert!(matches!(
            store.mark_session_moved(sid, bad_label),
            Err(SdkError::InvalidArgument(_))
        ));
    }

    // Unmarked session resumes in place cleanly.
    let active = store
        .resume_or_fork_moved_session(sid, None, EngineId::new(2), LeaseEpoch::new(2))
        .unwrap();
    assert!(matches!(active, StaleMoveResumeOutcome::Active(header) if header.session_id == sid));

    // Mark moved -> persists durable marker and invalidates/advances lease.
    let marker = store.mark_session_moved(sid, "laptop-pro").unwrap();
    assert_eq!(marker.session_id, sid);
    assert_eq!(marker.destination_label, "laptop-pro");
    assert_eq!(marker.marked_revision, 1);
    assert_eq!(
        store.load_stale_move_marker(sid).unwrap(),
        Some(marker.clone())
    );

    // Direct in-place mutations and lease takeovers on moved session fail closed!
    assert!(matches!(
        store.replace_lease(sid, EngineId::new(9), LeaseEpoch::new(99)),
        Err(SdkError::FenceConflict(_))
    ));
    let journal_entry = JournalEntry {
        journal_seq: 1,
        session_id: sid,
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        effect_id: None,
        logical_call_id: None,
        state: EffectLifecycleState::Recorded,
        payload_digest: ContentDigest::sha256_of(b"{}"),
        payload_json: serde_json::json!({}),
        recorded_at_unix_ms: 1_735_000_000_200,
    };
    let fence = StorageFence {
        session_id: sid,
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev: 1,
        expected_lease_epoch: LeaseEpoch::new(2),
    };
    assert!(matches!(
        store.append_journal_entry(&fence, journal_entry).await,
        Err(SdkError::FenceConflict(_))
    ));

    // Resuming the moved session forces an automatic fork without mutating original lineage.
    let outcome = store
        .resume_or_fork_moved_session(sid, None, EngineId::new(5), LeaseEpoch::new(1))
        .unwrap();
    let StaleMoveResumeOutcome::Forked {
        original_session_id,
        marker: seen_marker,
        forked_header,
    } = outcome
    else {
        panic!("expected forced fork for moved session");
    };
    assert_eq!(original_session_id, sid);
    assert_eq!(seen_marker, marker);
    assert_ne!(forked_header.session_id, sid);
    assert_eq!(forked_header.lease_holder, EngineId::new(5));
    assert!(
        store
            .load_stale_move_marker(forked_header.session_id)
            .unwrap()
            .is_none()
    );
    let fork_details = store
        .load_session_fork_details(forked_header.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(fork_details.parent_session_id, sid);
    assert_eq!(
        fork_details.fork_trigger.as_deref(),
        Some(STALE_MOVE_FORK_TRIGGER)
    );

    let forked_transcript = store
        .load_transcript(forked_header.session_id, BranchId::initial())
        .await
        .unwrap();
    assert_eq!(forked_transcript.len(), 1);
    assert_eq!(store.load_stale_move_marker(sid).unwrap(), Some(marker));
}

#[tokio::test]
async fn portable_plain_tar_and_tar_gz_round_trip_with_blobs_via_confined_io() {
    let dir = TestTempDir::new("oms-tar-formats");
    let source = SqliteSessionStore::open(dir.path().join("source.sqlite")).unwrap();
    let sid = SessionId::new(11);
    let expected_blob = seed_session_with_message_and_blob(&source, sid);

    let tar_path = dir.path().join("session.tar");
    let tgz_path = dir.path().join("session.tar.gz");

    let tar_report = source.pack_session_to_file(sid, &tar_path).unwrap();
    let tgz_report = source.pack_session_to_file(sid, &tgz_path).unwrap();
    // 1 explicit scoped blob + 1 canonical message blob persisted by `commit_grouped_exchange_atomic`.
    assert_eq!(tar_report.blob_count, 2);
    assert_eq!(tgz_report.blob_count, 2);

    let tar_raw = fs::read(&tar_path).unwrap();
    let tgz_raw = fs::read(&tgz_path).unwrap();
    assert_ne!(
        tar_raw.get(..2),
        Some(&[0x1f, 0x8b][..]),
        "`.tar` output must be plain uncompressed tar"
    );
    assert_eq!(
        tgz_raw.get(..2),
        Some(&[0x1f, 0x8b][..]),
        "`.tar.gz` output must be gzip-compressed"
    );

    let (explicit_tar_bytes, _) = source
        .pack_session_archive_with_format(sid, SessionArchiveFormat::Tar)
        .unwrap();
    assert_ne!(explicit_tar_bytes.get(..2), Some(&[0x1f, 0x8b][..]));

    // Both `.tar` and `.tar.gz` unpack cleanly into fresh databases.
    for (label, archive_path) in [("tar", &tar_path), ("tgz", &tgz_path)] {
        let dest =
            SqliteSessionStore::open(dir.path().join(format!("dest-{label}.sqlite"))).unwrap();
        let unpacked = dest
            .unpack_session_from_file(archive_path, EngineId::new(3), LeaseEpoch::initial(), None)
            .unwrap();
        assert_eq!(unpacked.session_id, sid);
        assert_eq!(unpacked.verified_blob_count, 2);
        let blob_ref =
            oms_storage_sqlite::blob_ref_for_digest(&ContentDigest::sha256_of(&expected_blob))
                .unwrap();
        assert_eq!(
            dest.load_blob_scoped(&blob_ref, &session_blob_scope(sid))
                .unwrap(),
            expected_blob
        );
    }
}

#[test]
fn portable_tar_unpack_rejects_traversal_absolute_paths_symlinks_hardlinks_devices_and_bombs() {
    let dest = SqliteSessionStore::open_in_memory().unwrap();

    // 1. Path traversal `..`
    let traversal_tar = build_hostile_tar(|builder| {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(4);
        header.set_mode(0o600);
        // Write raw path bytes into GNU header name field directly so `tar::Builder` doesn't reject it first.
        header
            .as_gnu_mut()
            .unwrap()
            .name
            .get_mut(..14)
            .unwrap()
            .copy_from_slice(b"../escape.json");
        header.set_cksum();
        builder.append(&header, &b"evil"[..]).unwrap();
    });
    assert!(matches!(
        dest.unpack_session_archive(
            &traversal_tar,
            EngineId::new(1),
            LeaseEpoch::initial(),
            None
        ),
        Err(SdkError::InvalidArgument(_))
    ));

    // 2. Absolute path `/etc/passwd`
    let absolute_tar = build_hostile_tar(|builder| {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(4);
        header.set_mode(0o600);
        header
            .as_gnu_mut()
            .unwrap()
            .name
            .get_mut(..11)
            .unwrap()
            .copy_from_slice(b"/etc/passwd");
        header.set_cksum();
        builder.append(&header, &b"root"[..]).unwrap();
    });
    assert!(matches!(
        dest.unpack_session_archive(&absolute_tar, EngineId::new(1), LeaseEpoch::initial(), None),
        Err(SdkError::InvalidArgument(_))
    ));

    // 3. Symlink entry
    let symlink_tar = build_hostile_tar(|builder| {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder
            .append_link(&mut header, "manifest.json", "/etc/passwd")
            .unwrap();
    });
    assert!(matches!(
        dest.unpack_session_archive(&symlink_tar, EngineId::new(1), LeaseEpoch::initial(), None),
        Err(SdkError::InvalidArgument(_))
    ));

    // 4. Hardlink entry
    let hardlink_tar = build_hostile_tar(|builder| {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Link);
        header.set_size(0);
        header.set_mode(0o600);
        builder
            .append_link(&mut header, "manifest.json", "session.jsonl")
            .unwrap();
    });
    assert!(matches!(
        dest.unpack_session_archive(&hardlink_tar, EngineId::new(1), LeaseEpoch::initial(), None),
        Err(SdkError::InvalidArgument(_))
    ));

    // 5. Device & FIFO entries
    for entry_type in [EntryType::Char, EntryType::Block, EntryType::Fifo] {
        let device_tar = build_hostile_tar(|builder| {
            let mut header = Header::new_gnu();
            header.set_entry_type(entry_type);
            header.set_size(0);
            header.set_mode(0o600);
            builder
                .append_data(&mut header, "manifest.json", &[][..])
                .unwrap();
        });
        assert!(
            matches!(
                dest.unpack_session_archive(
                    &device_tar,
                    EngineId::new(1),
                    LeaseEpoch::initial(),
                    None
                ),
                Err(SdkError::InvalidArgument(_))
            ),
            "disallowed entry type {entry_type:?} must be rejected"
        );
    }

    // 6. Regular file entry carrying a hidden linkname target
    let linkname_on_regular_tar = build_hostile_tar(|builder| {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(2);
        header.set_mode(0o600);
        header.set_link_name("/etc/shadow").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "manifest.json", &b"{}"[..])
            .unwrap();
    });
    assert!(matches!(
        dest.unpack_session_archive(
            &linkname_on_regular_tar,
            EngineId::new(1),
            LeaseEpoch::initial(),
            None
        ),
        Err(SdkError::InvalidArgument(_))
    ));

    // 7. Concatenated multi-member gzip bomb rejected under strict decompression limit
    let mut member1 = GzEncoder::new(Vec::new(), Compression::best());
    member1.write_all(&vec![b'A'; 512]).unwrap();
    let mut multi_bomb = member1.finish().unwrap();
    let mut member2 = GzEncoder::new(Vec::new(), Compression::best());
    member2.write_all(&vec![b'B'; 4096]).unwrap();
    multi_bomb.extend_from_slice(&member2.finish().unwrap());
    assert!(matches!(
        dest.unpack_session_archive_with_limit(
            &multi_bomb,
            EngineId::new(1),
            LeaseEpoch::initial(),
            None,
            1024,
        ),
        Err(SdkError::InvalidArgument(_))
    ));
}

#[cfg(unix)]
#[test]
fn sqlite_open_nofollow_and_confined_archive_io_reject_symlinked_paths() {
    use std::os::unix::fs::symlink;

    let dir = TestTempDir::new("oms-nofollow-symlinks");
    let real_db = dir.path().join("real.sqlite");
    let store = SqliteSessionStore::open(&real_db).unwrap();
    let sid = SessionId::new(1);
    let _blob = seed_session_with_message_and_blob(&store, sid);

    let symlink_db = dir.path().join("symlink.sqlite");
    symlink(&real_db, &symlink_db).unwrap();
    assert!(
        SqliteSessionStore::open(&symlink_db).is_err(),
        "symlinked SQLite database must be rejected"
    );

    let real_archive = dir.path().join("real.tar");
    store.pack_session_to_file(sid, &real_archive).unwrap();

    let symlink_archive = dir.path().join("link.tar");
    symlink(&real_archive, &symlink_archive).unwrap();
    assert!(
        store.pack_session_to_file(sid, &symlink_archive).is_err(),
        "pack_session_to_file must refuse symlinked output"
    );
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    assert!(
        dest.unpack_session_from_file(
            &symlink_archive,
            EngineId::new(2),
            LeaseEpoch::initial(),
            None
        )
        .is_err(),
        "unpack_session_from_file must refuse symlinked input"
    );

    let real_subdir = dir.path().join("real-dir");
    fs::create_dir_all(&real_subdir).unwrap();
    let symlink_dir = dir.path().join("link-dir");
    symlink(&real_subdir, &symlink_dir).unwrap();
    assert!(
        store
            .pack_session_to_file(sid, &symlink_dir.join("out.tar"))
            .is_err(),
        "pack_session_to_file must refuse symlinked parent directory"
    );
}

#[cfg(unix)]
#[test]
fn sqlite_open_rejects_symlinked_wal_shm_and_journal_sidecars() {
    use std::os::unix::fs::symlink;

    use oms_storage_sqlite::{SessionMoveError, TwoPhaseMoveCoordinator};

    let dir = TestTempDir::new("oms-sqlite-sidecar-symlinks");
    let decoy = dir.path().join("decoy.txt");
    fs::write(&decoy, b"decoy").unwrap();

    for suffix in ["-wal", "-shm", "-journal"] {
        let db_path = dir.path().join(format!("session{suffix}.sqlite"));
        let mut sidecar_os = db_path.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        symlink(&decoy, PathBuf::from(&sidecar_os)).unwrap();

        assert!(
            matches!(
                SqliteSessionStore::open(&db_path),
                Err(SdkError::CapabilityDenied(_))
            ),
            "SqliteSessionStore::open must reject symlinked `{suffix}` sidecar"
        );

        let coord_path = dir.path().join(format!("coord{suffix}.sqlite"));
        let mut coord_sidecar_os = coord_path.as_os_str().to_os_string();
        coord_sidecar_os.push(suffix);
        symlink(
            dir.path().join("dangling-target"),
            PathBuf::from(&coord_sidecar_os),
        )
        .unwrap();

        assert!(
            matches!(
                TwoPhaseMoveCoordinator::open(&coord_path),
                Err(SessionMoveError::Storage(SdkError::CapabilityDenied(_)))
            ),
            "TwoPhaseMoveCoordinator::open must reject dangling symlinked `{suffix}` sidecar"
        );
    }
}

#[cfg(unix)]
#[test]
fn confined_archive_io_rejects_intermediate_ancestor_and_dangling_parent_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TestTempDir::new("oms-ancestor-symlink-escape");
    let source = SqliteSessionStore::open(dir.path().join("source.sqlite")).unwrap();
    let sid = SessionId::new(1);
    let _blob = seed_session_with_message_and_blob(&source, sid);

    let outside = dir.path().join("outside");
    let existing_sub = outside.join("sub");
    fs::create_dir_all(&existing_sub).unwrap();
    let real_archive = existing_sub.join("in.tar");
    source.pack_session_to_file(sid, &real_archive).unwrap();

    let symlink_dir = dir.path().join("link-dir");
    symlink(&outside, &symlink_dir).unwrap();

    // Intermediate symlink ancestor with existing leaf directory (`link-dir/sub/out.tar`).
    assert!(matches!(
        source.pack_session_to_file(sid, &symlink_dir.join("sub").join("out.tar")),
        Err(SdkError::CapabilityDenied(_))
    ));

    // Intermediate symlink ancestor with non-existent child (`link-dir/new-sub/out.tar.gz`) must
    // fail BEFORE `create_dir_all` can create `outside/new-sub`!
    assert!(matches!(
        source.pack_session_to_file(sid, &symlink_dir.join("new-sub").join("out.tar.gz")),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(
        !outside.join("new-sub").exists(),
        "rejected symlink ancestor must not be traversed to create directories"
    );

    // Unpack via intermediate symlink ancestor (`link-dir/sub/in.tar`) must fail closed.
    let dest = SqliteSessionStore::open_in_memory().unwrap();
    assert!(matches!(
        dest.unpack_session_from_file(
            &symlink_dir.join("sub").join("in.tar"),
            EngineId::new(2),
            LeaseEpoch::initial(),
            None,
        ),
        Err(SdkError::CapabilityDenied(_))
    ));

    // Dangling parent symlink (`dangling/out.tar` and `dangling/nested/out.tar`) must fail closed.
    let dangling = dir.path().join("dangling");
    symlink(dir.path().join("missing-target"), &dangling).unwrap();
    assert!(matches!(
        source.pack_session_to_file(sid, &dangling.join("out.tar")),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(matches!(
        source.pack_session_to_file(sid, &dangling.join("nested").join("out.tar")),
        Err(SdkError::CapabilityDenied(_))
    ));

    // SQLite open via intermediate ancestor symlink must also fail closed.
    assert!(matches!(
        SqliteSessionStore::open(symlink_dir.join("sub").join("escaped.sqlite")),
        Err(SdkError::CapabilityDenied(_))
    ));
}

#[test]
fn pack_session_to_file_creates_missing_parents_with_private_mode_and_rejects_dir_leaf() {
    let dir = TestTempDir::new("oms-pack-nested-private");
    let source = SqliteSessionStore::open(dir.path().join("source.sqlite")).unwrap();
    let sid = SessionId::new(21);
    let _blob = seed_session_with_message_and_blob(&source, sid);

    let nested_archive = dir
        .path()
        .join("exports")
        .join("nested")
        .join("session.tar.gz");
    let report = source.pack_session_to_file(sid, &nested_archive).unwrap();
    assert_eq!(report.session_id, sid);
    assert!(nested_archive.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::symlink_metadata(&nested_archive)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "packed archive must have 0o600 permissions");

        // Widening the existing file and repacking must tighten permissions back to 0o600.
        fs::set_permissions(&nested_archive, fs::Permissions::from_mode(0o644)).unwrap();
        source.pack_session_to_file(sid, &nested_archive).unwrap();
        let overwritten_mode = fs::symlink_metadata(&nested_archive)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            overwritten_mode, 0o600,
            "overwritten packed archive must preserve 0o600 permissions"
        );
    }

    // Round-trip unpack from the newly created nested directory succeeds.
    let dest = SqliteSessionStore::open(dir.path().join("dest.sqlite")).unwrap();
    let unpacked = dest
        .unpack_session_from_file(
            &nested_archive,
            EngineId::new(4),
            LeaseEpoch::initial(),
            None,
        )
        .unwrap();
    assert_eq!(unpacked.session_id, sid);

    // Packing directly onto an existing directory fails closed with InvalidArgument.
    assert!(matches!(
        source.pack_session_to_file(sid, &dir.path().join("exports")),
        Err(SdkError::InvalidArgument(_))
    ));
}
