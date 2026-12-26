//! Integration tests for 2-phase local memory rollout consolidation, secret redaction,
//! confined markdown writing, maintenance diagnostics, index rebuilding, and project-scope moves.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

struct LocalTempDir(PathBuf);

impl LocalTempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _clean = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for LocalTempDir {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

use async_trait::async_trait;
use oms_contracts::{
    BlobRef, BranchId, ContentDigest, ExecutionContextScope, IdempotencyKey, RetentionRecord,
    RetentionStatus, SessionId,
};
use oms_memory_local::{
    ConsolidationInput, ConsolidationOutput, LocalMemoryConsolidator, LocalMemorySystem,
    MEMORY_REDACTION_SENTINEL, MemorySecretRedactor, MemorySummarizer, RolloutExtractionInput,
    RolloutSummaryOutput,
};
use oms_sdk::{MemorySystem, SdkError};

fn retention_record_for(
    memory: &LocalMemorySystem,
    key: &str,
    entry_id: u64,
    payload: &[u8],
) -> RetentionRecord {
    let digest = ContentDigest::sha256_of(payload);
    RetentionRecord {
        idempotency_key: IdempotencyKey::new(key).unwrap(),
        exchange_entry_id: entry_id,
        module_id: memory.module_identity().module_id.clone(),
        session_id: SessionId::new(1),
        branch_id: BranchId::new(1),
        status: RetentionStatus::RetentionRequested,
        payload_ref: BlobRef::new(format!("blob:sha256:{}", digest.as_hex())).unwrap(),
        created_at_unix_ms: 1_735_000_000_000 + entry_id,
        acknowledged_at_unix_ms: None,
    }
}

struct CountingSummarizer {
    phase1_calls: AtomicUsize,
    phase2_calls: AtomicUsize,
}

#[async_trait]
impl MemorySummarizer for CountingSummarizer {
    async fn extract_rollout(
        &self,
        input: RolloutExtractionInput,
    ) -> Result<RolloutSummaryOutput, SdkError> {
        self.phase1_calls.fetch_add(1, Ordering::AcqRel);
        Ok(RolloutSummaryOutput {
            summary_text: format!("Extracted {}: {}", input.rollout_key, input.payload_text),
        })
    }

    async fn consolidate(
        &self,
        input: ConsolidationInput,
    ) -> Result<ConsolidationOutput, SdkError> {
        self.phase2_calls.fetch_add(1, Ordering::AcqRel);
        Ok(ConsolidationOutput {
            memory_md: format!(
                "# Custom Memory\nRollouts: {}\nNotes: {}\nLeaked token sk-live-9876543210abcdef\n",
                input.rollout_summaries.len(),
                input.active_notes.len()
            ),
            learned_md: format!("# Custom Learned\n{}\n", input.rollout_summaries.join("\n")),
        })
    }
}

#[tokio::test]
async fn offline_consolidator_redacts_secrets_and_writes_confined_markdown_atomically() {
    let dir = std::env::temp_dir().join(format!(
        "oms-memory-consolidate-{}-{}",
        std::process::id(),
        1001
    ));
    let _clean = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("memory.sqlite");
    let out_dir = dir.join("consolidated");

    {
        let memory = LocalMemorySystem::open(&db_path).unwrap();
        let scope = ExecutionContextScope::UserGlobal;

        memory
            .add_note(
                &scope,
                "release-rule",
                "Always verify migrations; never use api_key=supersecretvalue999 in logs.",
            )
            .unwrap();

        let payload = b"Deployed with Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload and sk-proj-0123456789abcdef1234";
        let record = retention_record_for(&memory, "ret-secret-1", 1, payload);
        memory
            .retain_exchange(record, payload, &scope)
            .await
            .unwrap();

        let consolidator = LocalMemoryConsolidator::offline(memory.clone(), &out_dir)
            .with_extra_redacted_literals(vec!["custom-vault-token-xyz".to_owned()]);
        assert_eq!(consolidator.queue_len().unwrap(), 1);

        let report = consolidator.consolidate_scope(&scope).await.unwrap();
        assert_eq!(report.phase1_processed, 1);
        assert!(report.phase2_updated);
        assert!(report.redactions_applied >= 2);
        assert_eq!(consolidator.queue_len().unwrap(), 0);
        assert_eq!(report.memory_md_path, consolidator.memory_md_path(&scope));
        assert_eq!(report.learned_md_path, consolidator.learned_md_path(&scope));

        let memory_md = fs::read_to_string(&report.memory_md_path).unwrap();
        let learned_md = fs::read_to_string(&report.learned_md_path).unwrap();
        for text in [&memory_md, &learned_md] {
            assert!(
                text.contains(MEMORY_REDACTION_SENTINEL),
                "expected redaction marker in consolidated markdown: {text}"
            );
            assert!(!text.contains("supersecretvalue999"), "{text}");
            assert!(!text.contains("sk-proj-0123456789abcdef1234"), "{text}");
            assert!(!text.contains("eyJhbGciOiJIUzI1NiJ9"), "{text}");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&report.memory_md_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "MEMORY.md must have private 0600 permissions");
        }
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn pluggable_summarizer_extracts_consolidates_and_redacts_outputs() {
    let dir = std::env::temp_dir().join(format!(
        "oms-memory-pluggable-{}-{}",
        std::process::id(),
        1002
    ));
    let _clean = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let out_dir = dir.join("out");

    {
        let memory = LocalMemorySystem::open_in_memory().unwrap();
        let scope = ExecutionContextScope::UserGlobal;
        let payload = b"Prefer deterministic sorting over hash iteration order.";
        let record = retention_record_for(&memory, "ret-custom-1", 1, payload);
        memory
            .retain_exchange(record, payload, &scope)
            .await
            .unwrap();

        let summarizer = Arc::new(CountingSummarizer {
            phase1_calls: AtomicUsize::new(0),
            phase2_calls: AtomicUsize::new(0),
        });
        let consolidator = LocalMemoryConsolidator::new(
            memory,
            &out_dir,
            Arc::clone(&summarizer) as Arc<dyn MemorySummarizer>,
        );

        let first = consolidator.consolidate_scope(&scope).await.unwrap();
        assert_eq!(first.phase1_processed, 1);
        assert_eq!(summarizer.phase1_calls.load(Ordering::Acquire), 1);
        assert_eq!(summarizer.phase2_calls.load(Ordering::Acquire), 1);

        let memory_md = fs::read_to_string(&first.memory_md_path).unwrap();
        assert!(
            !memory_md.contains("sk-live-9876543210abcdef"),
            "{memory_md}"
        );
        assert!(memory_md.contains(MEMORY_REDACTION_SENTINEL), "{memory_md}");

        // Second pass has zero new Phase 1 rollouts to extract.
        let second = consolidator.consolidate_scope(&scope).await.unwrap();
        assert_eq!(second.phase1_processed, 0);
        assert_eq!(summarizer.phase1_calls.load(Ordering::Acquire), 1);
        assert_eq!(summarizer.phase2_calls.load(Ordering::Acquire), 2);
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn consolidator_rejects_symlinked_output_directory_fail_closed() {
    use std::os::unix::fs::symlink;

    let dir = std::env::temp_dir().join(format!(
        "oms-memory-symlink-{}-{}",
        std::process::id(),
        1003
    ));
    let _clean = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let real_target = dir.join("real");
    fs::create_dir_all(&real_target).unwrap();
    let link_dir = dir.join("symlink-out");
    symlink(&real_target, &link_dir).unwrap();

    {
        let memory = LocalMemorySystem::open_in_memory().unwrap();
        let consolidator = LocalMemoryConsolidator::offline(memory, &link_dir);
        let result = consolidator
            .consolidate_scope(&ExecutionContextScope::UserGlobal)
            .await;
        assert!(
            matches!(result, Err(SdkError::CapabilityDenied(_))),
            "expected symlink output_dir to be denied fail-closed, got {result:?}"
        );
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn maintenance_stats_diagnose_rebuild_index_and_project_scope_move_work_end_to_end() {
    let memory = LocalMemorySystem::open_in_memory().unwrap();
    let old_root = "/workspaces/alpha-project";
    let new_root = "/workspaces/beta-project";
    let old_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(old_root.as_bytes()),
        label: Some(old_root.to_owned()),
    };
    let new_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(new_root.as_bytes()),
        label: Some(new_root.to_owned()),
    };

    memory
        .add_note(
            &old_scope,
            "build-command",
            "Run cargo clippy and cargo test before merging",
        )
        .unwrap();

    let stats = memory.stats().unwrap();
    assert_eq!(stats.note_count, 1);
    assert_eq!(stats.blob_count, 1);
    assert!(stats.index_token_count > 0);
    assert_eq!(memory.queue_len().unwrap(), 0);

    let diag = memory.diagnose().unwrap();
    assert!(
        diag.healthy,
        "fresh memory database must diagnose healthy: {diag:?}"
    );
    assert!(diag.integrity_ok);
    assert_eq!(diag.corrupt_blobs.len(), 0);
    assert_eq!(diag.orphaned_blobs, 0);
    assert!(!diag.index_out_of_sync);

    let rebuilt = memory.rebuild_index().unwrap();
    assert_eq!(rebuilt.notes_indexed, 1);
    assert!(rebuilt.tokens_indexed > 0);
    assert_eq!(rebuilt.orphaned_blobs_pruned, 0);

    // Relocate project scope transactionally.
    let relocated = memory.move_project_scope(old_root, new_root).unwrap();
    assert_eq!(relocated, 1);
    assert_eq!(memory.list_notes(&old_scope).unwrap().len(), 0);
    let moved_notes = memory.list_notes(&new_scope).unwrap();
    assert_eq!(moved_notes.len(), 1);
    assert_eq!(moved_notes.first().unwrap().key, "build-command");
    assert!(memory.diagnose().unwrap().healthy);
}

#[test]
fn secret_redactor_scrubs_pem_blocks_aws_keys_and_registered_literals() {
    let redactor = MemorySecretRedactor::new(vec![
        "internal-secret-phrase".to_owned(),
        "short".to_owned(),
    ]);
    // Debug must NEVER print registered raw secrets (CS-54).
    let dbg = format!("{redactor:?}");
    assert!(!dbg.contains("internal-secret-phrase"), "{dbg}");

    // Short (<8 bytes) literal must be ignored (CS-55).
    let (short_check, short_hits) = redactor.redact("keep short word intact");
    assert_eq!(short_check, "keep short word intact");
    assert_eq!(short_hits, 0);

    let raw = concat!(
        "AKIAIOSFODNN7EXAMPLE and ASIAIOSFODNN7EXAMPLE and internal-secret-phrase\n",
        "{\"api_key\": \"json_secret_value_999\"}\n",
        "Authorization: Bearer   \"quoted_multi_space_tok_12345\"\n",
        "Standalone Bearer   \"standalone_quoted_bearer_999\" here\n",
        "X-Api-Key: header_secret_987654\n",
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
        "-----BEGIN RSA PRIVATE KEY-----\n",
        "MIIEvQIBADANBgkq\n",
        "-----END FAKE-----\n",
        "SPOOFED_TAIL_KEY_BYTES_STILL_SECRET\n",
        "-----END RSA PRIVATE KEY-----\n",
        "keep-safe-text"
    );
    let (clean, count) = redactor.redact(raw);
    assert!(count >= 7, "expected at least 7 redactions, got {count}");
    for leaked in [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "internal-secret-phrase",
        "json_secret_value_999",
        "quoted_multi_space_tok_12345",
        "standalone_quoted_bearer_999",
        "header_secret_987654",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "MIIEvQIBADANBgkq",
        "SPOOFED_TAIL_KEY_BYTES_STILL_SECRET",
    ] {
        assert!(!clean.contains(leaked), "leaked `{leaked}` in:\n{clean}");
    }
    assert!(clean.contains("keep-safe-text"), "{clean}");
}

#[tokio::test]
async fn consolidator_isolates_scopes_redacts_before_truncation_and_purges_deleted_session_rollouts()
 {
    struct InspectSummarizer;
    #[async_trait]
    impl MemorySummarizer for InspectSummarizer {
        async fn extract_rollout(
            &self,
            input: RolloutExtractionInput,
        ) -> Result<RolloutSummaryOutput, SdkError> {
            assert!(
                !input.payload_text.contains("sk-live-boundarysecret"),
                "boundary secret leaked into Phase 1 summarizer: {}",
                input.payload_text
            );
            Ok(RolloutSummaryOutput {
                summary_text: format!("session1 rollout {}", input.rollout_key),
            })
        }

        async fn consolidate(
            &self,
            input: ConsolidationInput,
        ) -> Result<ConsolidationOutput, SdkError> {
            for note in &input.active_notes {
                assert!(
                    !note.key.contains("sk-live-innotekey12345678"),
                    "unredacted note.key leaked into Phase 2 summarizer: {}",
                    note.key
                );
            }
            let md = format!(
                "notes={} rollouts={}",
                input.active_notes.len(),
                input.rollout_summaries.join(",")
            );
            Ok(ConsolidationOutput {
                memory_md: md.clone(),
                learned_md: md,
            })
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "oms-memory-remediation-{}-{}",
        std::process::id(),
        2001
    ));
    let _clean = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let out_dir = dir.join("out");

    {
        let memory = LocalMemorySystem::open_in_memory().unwrap();
        let proj_a = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"/repo/a"),
            label: Some("/repo/a".to_owned()),
        };
        let proj_b = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"/repo/b"),
            label: Some("/repo/b".to_owned()),
        };
        let session_1 = ExecutionContextScope::Session {
            session_id: SessionId::new(1),
            branch_id: BranchId::new(1),
        };

        // Secret straddling the 4 KiB Phase 1 boundary must be redacted BEFORE truncation.
        let mut boundary_payload = "x".repeat(4_085);
        boundary_payload.push_str(" sk-live-boundarysecret99999999");
        let rec = retention_record_for(&memory, "ret-boundary-1", 1, boundary_payload.as_bytes());
        memory
            .retain_exchange(rec, boundary_payload.as_bytes(), &proj_a)
            .await
            .unwrap();

        // Note key containing a secret must be redacted before Phase 2 summarizer sees it.
        memory
            .add_note(
                &proj_a,
                "key-sk-live-innotekey12345678",
                "safe note body for project A",
            )
            .unwrap();
        memory
            .add_note(&proj_b, "proj-b-note", "distinct project B memory")
            .unwrap();

        let consolidator =
            LocalMemoryConsolidator::new(memory.clone(), &out_dir, Arc::new(InspectSummarizer));
        let rep_a = consolidator.consolidate_scope(&proj_a).await.unwrap();
        let rep_b = consolidator.consolidate_scope(&proj_b).await.unwrap();

        // Scopes MUST write to distinct files (no cross-scope overwrite).
        assert_ne!(rep_a.memory_md_path, rep_b.memory_md_path);
        assert_ne!(rep_a.learned_md_path, rep_b.learned_md_path);
        assert!(
            fs::read_to_string(&rep_a.memory_md_path)
                .unwrap()
                .contains("session1 rollout ret-boundary-1")
        );

        // Deleting Session 1 MUST purge its rollouts retained under Project A so they never
        // resurrect on the next Project A consolidation!
        memory.delete_scope(&session_1).await.unwrap();
        let rep_a_after = consolidator.consolidate_scope(&proj_a).await.unwrap();
        let md_after = fs::read_to_string(&rep_a_after.memory_md_path).unwrap();
        assert!(
            !md_after.contains("ret-boundary-1"),
            "deleted session rollout resurrected into Project A MEMORY.md: {md_after}"
        );
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn consolidator_rejects_ancestor_symlink_and_permissive_existing_directory() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = std::env::temp_dir().join(format!(
        "oms-memory-confinement-{}-{}",
        std::process::id(),
        2002
    ));
    let _clean = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Ancestor symlink must fail closed.
    let real_parent = dir.join("real_parent");
    fs::create_dir_all(&real_parent).unwrap();
    let linked_parent = dir.join("linked_parent");
    symlink(&real_parent, &linked_parent).unwrap();
    let nested_under_symlink = linked_parent.join("sub");
    {
        let memory = LocalMemorySystem::open_in_memory().unwrap();
        let consolidator = LocalMemoryConsolidator::offline(memory, &nested_under_symlink);
        assert!(matches!(
            consolidator
                .consolidate_scope(&ExecutionContextScope::UserGlobal)
                .await,
            Err(SdkError::CapabilityDenied(_))
        ));
    }

    // 2. Pre-existing permissive (0o755) directory must fail closed.
    let permissive_dir = dir.join("permissive_out");
    fs::create_dir_all(&permissive_dir).unwrap();
    fs::set_permissions(&permissive_dir, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let memory = LocalMemorySystem::open_in_memory().unwrap();
        let consolidator = LocalMemoryConsolidator::offline(memory, &permissive_dir);
        assert!(matches!(
            consolidator
                .consolidate_scope(&ExecutionContextScope::UserGlobal)
                .await,
            Err(SdkError::CapabilityDenied(_))
        ));
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn move_project_scope_preserves_erasures_handles_collisions_and_drains_past_256_rollouts() {
    let dir = std::env::temp_dir().join(format!(
        "oms-memory-livelock-mv-{}-{}",
        std::process::id(),
        2003
    ));
    let _clean = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let out_dir = dir.join("out");

    {
        let memory = LocalMemorySystem::open_in_memory().unwrap();
        let old_scope = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"/ws/old"),
            label: Some("/ws/old".to_owned()),
        };
        let new_scope = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"/ws/new"),
            label: Some("/ws/new".to_owned()),
        };
        let old_sub = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"/ws/old/sub"),
            label: Some("/ws/old/sub".to_owned()),
        };
        let new_sub = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(b"/ws/new/sub"),
            label: Some("/ws/new/sub".to_owned()),
        };

        // Colliding target note + deleted subdirectory scope!
        memory
            .add_note(&old_scope, "shared-key", "old-side replacement content")
            .unwrap();
        memory
            .add_note(
                &new_scope,
                "shared-key",
                "original target content with unique token zebra",
            )
            .unwrap();
        memory.delete_scope(&old_sub).await.unwrap();

        let relocated = memory.move_project_scope("/ws/old", "/ws/new").unwrap();
        assert_eq!(relocated, 2);
        assert!(
            memory.is_scope_deleted(&new_sub).unwrap(),
            "deleted subdirectory scope must relocate"
        );
        // After collision move, diagnose() MUST report healthy (zero orphaned blobs, exact index parity!).
        let diag = memory.diagnose().unwrap();
        assert!(
            diag.healthy,
            "diagnose after collision move must be healthy: {diag:?}"
        );

        // Drain >256 rollouts without livelock/starvation!
        let user_scope = ExecutionContextScope::UserGlobal;
        for idx in 1..=270u64 {
            let payload = format!("exchange payload number {idx}");
            let rec =
                retention_record_for(&memory, &format!("ret-bulk-{idx}"), idx, payload.as_bytes());
            memory
                .retain_exchange(rec, payload.as_bytes(), &user_scope)
                .await
                .unwrap();
        }
        let consolidator = LocalMemoryConsolidator::offline(memory.clone(), &out_dir);
        for _ in 0..6 {
            if consolidator.queue_len().unwrap() == 0 {
                break;
            }
            let _ = consolidator.consolidate_scope(&user_scope).await.unwrap();
        }
        assert_eq!(
            consolidator.queue_len().unwrap(),
            0,
            "consolidator must drain >256 rollouts without livelock"
        );
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn project_move_canonicalizes_symlink_and_relative_paths_and_clears_deleted_marker_over_active_notes()
 {
    let memory = LocalMemorySystem::open_in_memory().unwrap();

    // 1. Canonicalization parity across symlinks and `..` segments.
    #[cfg(unix)]
    {
        let tmp = LocalTempDir::new("oms-mem-test");
        let real_old = tmp.path().join("real-old");
        fs::create_dir_all(&real_old).unwrap();
        let canonical_old = oms_platform_user::canonicalize(&real_old).unwrap();
        let canonical_old_str = canonical_old.to_str().unwrap().to_owned();
        let canonical_new = canonical_old.parent().unwrap().join("nonexistent-new");
        let canonical_new_str = canonical_new.to_str().unwrap().to_owned();
        let old_scope = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(canonical_old_str.as_bytes()),
            label: Some(canonical_old_str.clone()),
        };
        let new_scope = ExecutionContextScope::Project {
            project_fingerprint: ContentDigest::sha256_of(canonical_new_str.as_bytes()),
            label: Some(canonical_new_str.clone()),
        };
        let symlink_old = tmp.path().join("link-old");
        std::os::unix::fs::symlink(&real_old, &symlink_old).unwrap();
        let target_via_dotdot = format!(
            "{}/real-old/../nonexistent-new",
            tmp.path().to_str().unwrap()
        );
        memory
            .add_note(&old_scope, "arch", "canonical move note")
            .unwrap();
        let moved = memory
            .move_project_scope(symlink_old.to_str().unwrap(), &target_via_dotdot)
            .unwrap();
        assert_eq!(moved, 1);
        let relocated_notes = memory.list_notes(&new_scope).unwrap();
        assert_eq!(relocated_notes.len(), 1);
        assert_eq!(relocated_notes[0].content, "canonical move note");
    }

    // 2. Moving a deleted old_scope (0 notes) onto a new_scope that already has active notes must
    //    NOT leave new_scope simultaneously holding active notes and marked deleted.
    let del_old = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/virtual/deleted-old"),
        label: Some("/virtual/deleted-old".to_owned()),
    };
    let active_new = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/virtual/active-new"),
        label: Some("/virtual/active-new".to_owned()),
    };
    memory.delete_scope(&del_old).await.unwrap();
    memory
        .add_note(&active_new, "keep", "live target note")
        .unwrap();
    let _moved = memory
        .move_project_scope("/virtual/deleted-old", "/virtual/active-new")
        .unwrap();
    assert_eq!(memory.list_notes(&active_new).unwrap().len(), 1);
    assert!(
        !memory.is_scope_deleted(&active_new).unwrap(),
        "target scope holding active notes must not be marked deleted after merging deleted source"
    );
}

#[test]
fn memory_secret_redactor_blocks_auth_backslash_multi_param_pem_space_camel_json_and_special_passwords()
 {
    let redactor = MemorySecretRedactor::default();

    // 1. Trailing backslash inside quoted Authorization header at EOL + multi-param AWS SigV4.
    let auth_backslash = "Authorization: Basic \"dXNlcjpwYXNz\\";
    let (redacted_bs, hits_bs) = redactor.redact(auth_backslash);
    assert!(hits_bs >= 1);
    assert!(
        !redacted_bs.contains("dXNlcjpwYXNz"),
        "trailing backslash leaked Basic credential: {redacted_bs}"
    );

    let aws_sig = "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef0123456789deadbeef";
    let (redacted_aws, hits_aws) = redactor.redact(aws_sig);
    assert!(hits_aws >= 1);
    assert!(
        !redacted_aws.contains("abcdef0123456789deadbeef"),
        "multi-param Authorization Signature leaked: {redacted_aws}"
    );

    // 2. PEM header with trailing space and JSON-escaped PEM block.
    let pem_space = "-----BEGIN RSA PRIVATE KEY----- \nMIIEowIBAAKCAQEAt0pS3cr3t\n-----END RSA PRIVATE KEY-----";
    let (redacted_pem, hits_pem) = redactor.redact(pem_space);
    assert!(hits_pem >= 1);
    assert!(!redacted_pem.contains("MIIEowIBAAKCAQEAt0pS3cr3t"));

    let pem_escaped =
        r#"{"key":"-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG\n-----END PRIVATE KEY-----"}"#;
    let (redacted_pem_esc, hits_pem_esc) = redactor.redact(pem_escaped);
    assert!(hits_pem_esc >= 1);
    assert!(!redacted_pem_esc.contains("MIIEvAIBADANBgkqhkiG"));

    // 3. Generic token/secret, camelCase keys, escaped JSON-in-JSON, and special-char passwords.
    let mixed = concat!(
        "token=my_generic_token_9999 ",
        "secret=my_generic_secret_8888 ",
        "accessToken=camel_access_7777 ",
        "refreshToken=camel_refresh_6666 ",
        "clientSecret=camel_client_5555 ",
        "privateKey=camel_priv_4444 ",
        r#"{\"api_key\": \"escaped_json_secret_3333\"} "#,
        "password=p@ss!word1234",
    );
    let (redacted_mixed, hits_mixed) = redactor.redact(mixed);
    assert!(
        hits_mixed >= 8,
        "expected >=8 redactions, got {hits_mixed}: {redacted_mixed}"
    );
    for leaked in [
        "my_generic_token_9999",
        "my_generic_secret_8888",
        "camel_access_7777",
        "camel_refresh_6666",
        "camel_client_5555",
        "camel_priv_4444",
        "escaped_json_secret_3333",
        "p@ss!word1234",
    ] {
        assert!(
            !redacted_mixed.contains(leaked),
            "secret `{leaked}` leaked in: {redacted_mixed}"
        );
    }
}

#[tokio::test]
async fn migrated_rollouts_backfill_session_erasure_avoids_rollout_livelock_checks_fks_and_sidecar_symlinks()
 {
    use async_trait::async_trait;
    use oms_memory_local::{
        ConsolidationInput, ConsolidationOutput, MemorySummarizer, RolloutExtractionInput,
        RolloutSummaryOutput,
    };

    let tmp = LocalTempDir::new("oms-mem-test");

    // 1. Legacy migrated DB backfills memory_rollouts(session_id, branch_id) from retained_exchanges
    //    so deleting Session(9, 1) purges legacy rollouts.
    let legacy_db = tmp.path().join("legacy.sqlite");
    {
        let conn = rusqlite::Connection::open(&legacy_db).unwrap();
        let rec = RetentionRecord {
            idempotency_key: IdempotencyKey::new("ret:legacy:9:1").unwrap(),
            exchange_entry_id: 1,
            module_id: LocalMemorySystem::default_module_identity().module_id,
            session_id: SessionId::new(9),
            branch_id: BranchId::new(1),
            status: RetentionStatus::RetentionRequested,
            payload_ref: BlobRef::new(format!(
                "blob:sha256:{}",
                ContentDigest::sha256_of(b"legacy secret exchange").as_hex()
            ))
            .unwrap(),
            created_at_unix_ms: 1_700_000_000_000,
            acknowledged_at_unix_ms: None,
        };
        let rec_json = serde_json::to_string(&rec).unwrap();
        conn.execute_batch(
            "CREATE TABLE retained_exchanges (
                 idempotency_key TEXT PRIMARY KEY,
                 session_id INTEGER NOT NULL,
                 branch_id INTEGER NOT NULL,
                 exchange_entry_id INTEGER NOT NULL,
                 module_id TEXT NOT NULL,
                 payload_ref TEXT NOT NULL,
                 record_json TEXT NOT NULL,
                 retained_at INTEGER NOT NULL,
                 scope_key TEXT,
                 payload BLOB
             );
             CREATE TABLE memory_rollouts (
                 rollout_key TEXT PRIMARY KEY,
                 scope_key TEXT NOT NULL,
                 summary_text TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 consolidated INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO retained_exchanges
                 (idempotency_key, session_id, branch_id, exchange_entry_id, module_id, payload_ref, record_json, retained_at, scope_key, payload)
             VALUES (?1, 9, 1, 1, 'oms-memory-local', ?2, ?3, 1700000000000, 'user_global', ?4)",
            rusqlite::params![
                rec.idempotency_key.as_str(),
                rec.payload_ref.as_str(),
                rec_json,
                b"legacy secret exchange".as_slice()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO memory_rollouts (rollout_key, scope_key, summary_text, created_at, consolidated)
             VALUES (?1, 'user_global', 'legacy secret summary', 1700000000001, 0)",
            rusqlite::params![rec.idempotency_key.as_str()],
        )
        .unwrap();
        let legacy_session_key = ExecutionContextScope::Session {
            session_id: SessionId::new(9),
            branch_id: BranchId::new(1),
        }
        .scope_key();
        conn.execute(
            "INSERT INTO memory_rollouts (rollout_key, scope_key, summary_text, created_at, consolidated)
             VALUES ('ret:legacy:scope_only:9:1', ?1, 'legacy session-scoped summary', 1700000000002, 0)",
            rusqlite::params![legacy_session_key],
        )
        .unwrap();
    }
    {
        let migrated = LocalMemorySystem::open(&legacy_db).unwrap();
        assert_eq!(migrated.stats().unwrap().rollout_count, 2);
        migrated
            .delete_scope(&ExecutionContextScope::Session {
                session_id: SessionId::new(9),
                branch_id: BranchId::new(1),
            })
            .await
            .unwrap();
        assert_eq!(
            migrated.stats().unwrap().rollout_count,
            0,
            "deleting Session on a migrated DB must purge backfilled legacy rollouts"
        );
    }

    // 2. Phase 1 must not livelock on stale/erased retained exchanges (including equal erased_at == created_at).
    {
        let mem = LocalMemorySystem::open_in_memory().unwrap();
        let proj = ExecutionContextScope::UserGlobal;
        let sess = ExecutionContextScope::Session {
            session_id: SessionId::new(42),
            branch_id: BranchId::new(1),
        };
        mem.delete_scope(&sess).await.unwrap();

        // Retaining an exchange with created_at <= erased_at must fail with MemoryDeleted.
        let mut stale_rec = retention_record_for(&mem, "ret:stale:42", 1, b"stale");
        stale_rec.session_id = SessionId::new(42);
        stale_rec.created_at_unix_ms = 1;
        assert!(matches!(
            mem.retain_exchange(stale_rec, b"stale", &proj).await,
            Err(SdkError::MemoryDeleted(_))
        ));

        // Retaining a newer exchange AFTER deletion (created_at > deleted_at) must consolidate
        // cleanly without livelocking Phase 1.
        let mut fresh_rec = retention_record_for(&mem, "ret:fresh:42", 2, b"fresh exchange");
        fresh_rec.session_id = SessionId::new(42);
        fresh_rec.created_at_unix_ms = 9_500_000_000_000;
        mem.retain_exchange(fresh_rec, b"fresh exchange", &proj)
            .await
            .unwrap();

        let out_dir = tmp.path().join("rollout_no_livelock");
        let consolidator = LocalMemoryConsolidator::offline(mem.clone(), &out_dir);
        let report = consolidator.consolidate_scope(&proj).await.unwrap();
        assert_eq!(report.phase1_processed, 1);
        assert_eq!(consolidator.queue_len().unwrap(), 0);

        // Also simulate a pre-existing DB row whose created_at == erased_at: consolidation must
        // purge the stale row on the first pass instead of livelocking forever.
        let livelock_db = tmp.path().join("preexisting_erased_row.sqlite");
        {
            let mem_live = LocalMemorySystem::open(&livelock_db).unwrap();
            let rec_equal =
                retention_record_for(&mem_live, "ret:equal:88", 1, b"preexisting erased");
            let mut rec_equal = rec_equal;
            rec_equal.session_id = SessionId::new(88);
            rec_equal.created_at_unix_ms = 5_000;
            mem_live
                .retain_exchange(rec_equal, b"preexisting erased", &proj)
                .await
                .unwrap();
        }
        {
            let raw = rusqlite::Connection::open(&livelock_db).unwrap();
            let sess_88_key = ExecutionContextScope::Session {
                session_id: SessionId::new(88),
                branch_id: BranchId::new(1),
            }
            .scope_key();
            raw.execute(
                "INSERT INTO scope_erasures (scope_key, erased_at) VALUES (?1, 5000)",
                rusqlite::params![sess_88_key],
            )
            .unwrap();
        }
        {
            let mem_live = LocalMemorySystem::open(&livelock_db).unwrap();
            let out_live = tmp.path().join("rollout_equal_purge");
            let cons_live = LocalMemoryConsolidator::offline(mem_live.clone(), &out_live);
            assert_eq!(cons_live.queue_len().unwrap(), 1);
            let rep = cons_live.consolidate_scope(&proj).await.unwrap();
            assert_eq!(rep.phase1_processed, 0);
            assert_eq!(
                cons_live.queue_len().unwrap(),
                0,
                "erased retained exchange must be purged on encounter rather than livelocking"
            );
        }
    }

    // 3. Concurrent deletion of a contributing Session scope during async Phase 2 summarization
    //    must abort Phase 2 with MemoryDeleted before writing MEMORY.md / learned.md.
    {
        struct DeleteSessionMidPhase2 {
            memory: LocalMemorySystem,
            victim_session: ExecutionContextScope,
        }

        #[async_trait]
        impl MemorySummarizer for DeleteSessionMidPhase2 {
            async fn extract_rollout(
                &self,
                input: RolloutExtractionInput,
            ) -> Result<RolloutSummaryOutput, SdkError> {
                Ok(RolloutSummaryOutput {
                    summary_text: input.payload_text,
                })
            }

            async fn consolidate(
                &self,
                input: ConsolidationInput,
            ) -> Result<ConsolidationOutput, SdkError> {
                self.memory.delete_scope(&self.victim_session).await?;
                Ok(ConsolidationOutput {
                    memory_md: format!("# Memory\n{}\n", input.rollout_summaries.join("\n")),
                    learned_md: "# Learned\n".to_owned(),
                })
            }
        }

        let mem = LocalMemorySystem::open_in_memory().unwrap();
        let proj = ExecutionContextScope::UserGlobal;
        let victim = ExecutionContextScope::Session {
            session_id: SessionId::new(77),
            branch_id: BranchId::new(1),
        };
        let mut rec = retention_record_for(&mem, "ret:victim:77", 1, b"victim session data");
        rec.session_id = SessionId::new(77);
        mem.retain_exchange(rec, b"victim session data", &proj)
            .await
            .unwrap();

        let out_dir = tmp.path().join("phase2_concurrent_erasure");
        let consolidator = LocalMemoryConsolidator::new(
            mem.clone(),
            &out_dir,
            Arc::new(DeleteSessionMidPhase2 {
                memory: mem,
                victim_session: victim,
            }),
        );
        let err = consolidator
            .consolidate_scope(&proj)
            .await
            .expect_err("concurrent deletion of contributing Session must abort Phase 2");
        assert!(matches!(err, SdkError::MemoryDeleted(_)), "{err:?}");
        assert!(
            !consolidator.memory_md_path(&proj).exists(),
            "MEMORY.md must not be written when a contributing Session was deleted concurrently"
        );
    }

    // 4. diagnose() must detect foreign key violations via PRAGMA foreign_key_check.
    {
        let fk_db = tmp.path().join("fk_check.sqlite");
        let mem = LocalMemorySystem::open(&fk_db).unwrap();
        mem.add_note(&ExecutionContextScope::UserGlobal, "k1", "value")
            .unwrap();
        drop(mem);

        let raw = rusqlite::Connection::open(&fk_db).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DELETE FROM note_blobs;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
        drop(raw);

        let reopened = LocalMemorySystem::open(&fk_db).unwrap();
        let diag = reopened.diagnose().unwrap();
        assert!(
            !diag.healthy,
            "foreign key violation must mark DB unhealthy"
        );
        assert!(
            diag.issues
                .iter()
                .any(|issue| issue.contains("foreign_key_check")),
            "expected foreign_key_check issue, got: {:?}",
            diag.issues
        );
    }

    // 5. prepare_private_sqlite_file must refuse symlinked SQLite sidecars (-wal / -shm / -journal).
    #[cfg(unix)]
    {
        let sidecar_db = tmp.path().join("sidecar_symlink.sqlite");
        let outside = tmp.path().join("outside_wal");
        fs::write(&outside, b"outside").unwrap();
        let mut wal_path = sidecar_db.as_os_str().to_os_string();
        wal_path.push("-wal");
        std::os::unix::fs::symlink(&outside, PathBuf::from(wal_path)).unwrap();
        let err = LocalMemorySystem::open(&sidecar_db)
            .expect_err("open must refuse symlinked -wal sidecar before SQLite opens it");
        assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err:?}");
    }
}

#[test]
fn memory_secret_redactor_scrubs_quoted_and_escaped_json_prefixed_secret_keys() {
    let redactor = MemorySecretRedactor::default();
    let payload = concat!(
        "{\"openai_api_key\": \"live_secret_9999\"}\n",
        "{\"db_password\": \"MyPassword1234\"}\n",
        "{\"service_token\": \"tok_secret_8888\"}\n",
        "{\"userApiKey\": \"live_secret_9999\"}\n",
        "{\"dbPassword\": \"MyPassword1234\"}\n",
        r#"{\"userApiKey\": \"live_secret_9999\"}"#,
        "\n",
        r#"{\"openai_api_key\": \"live_secret_9999\"}"#,
        "\n",
        "{'my_secret': 'val_secret_7777'}\n",
        "{\"service-api-key\": \"hyphen_secret_6666\"}\n",
        "{\"token_count\": \"12345\", \"password_hint\": \"fluffy_dog\"}",
    );

    let (clean, hits) = redactor.redact(payload);
    assert!(hits >= 9, "expected >= 9 redactions, got {hits}:\n{clean}");
    for secret in [
        "live_secret_9999",
        "MyPassword1234",
        "tok_secret_8888",
        "val_secret_7777",
        "hyphen_secret_6666",
    ] {
        assert!(
            !clean.contains(secret),
            "prefixed quoted/escaped JSON secret `{secret}` leaked:\n{clean}"
        );
    }
    assert!(clean.contains("\"openai_api_key\": \"[REDACTED]\""));
    assert!(clean.contains("\"db_password\": \"[REDACTED]\""));
    assert!(clean.contains("\"service_token\": \"[REDACTED]\""));
    assert!(clean.contains("\"userApiKey\": \"[REDACTED]\""));
    assert!(clean.contains("\"dbPassword\": \"[REDACTED]\""));
    assert!(clean.contains(r#"\"userApiKey\": \"[REDACTED]\""#));
    assert!(clean.contains(r#"\"openai_api_key\": \"[REDACTED]\""#));
    assert!(clean.contains("'my_secret': '[REDACTED]'"));
    assert!(clean.contains("\"service-api-key\": \"[REDACTED]\""));
    assert!(clean.contains("\"token_count\": \"12345\""));
    assert!(clean.contains("\"password_hint\": \"fluffy_dog\""));

    // Second pass must be a clean no-op (idempotent).
    let (clean_again, second_hits) = redactor.redact(&clean);
    assert_eq!(clean_again, clean);
    assert_eq!(second_hits, 0);
}

#[test]
fn memory_secret_redactor_closes_prefix_sentinel_triple_quote_escape_double_json_and_yaml_bypasses()
{
    let redactor = MemorySecretRedactor::new(vec!["org-prefix-1".to_owned()]);
    let payload = concat!(
        "api_key=\"org-prefix-1_REAL_SECRET_9999\"\n",
        "api_key=org-prefix-1_UNQUOTED_SECRET_8888\n",
        "Bearer org-prefix-1_REAL_JWT_PAYLOAD\n",
        "api_key = \"\"\"super_secret_value_1234\"\"\"\n",
        "password = '''single_triple_secret_5678'''\n",
        "api_key = \"\"\"\nmultiline_toml_secret_1111\nsecond_line_secret_2222\n\"\"\"\n",
        "password='ab\\'SUPERSECRET1234'\n",
        r#"{\"password\":\"ab\\\"SUPERSECRET5678\"}"#,
        "\n",
        r#"{\\"api_key\\":\\"double_bs_secret_1234\\"}"#,
        "\n",
        r#"{\\\"api_key\\\":\\\"triple_bs_secret_5678\\\"}"#,
        "\n",
        "\"api_key\":\n  \"multiline_json_secret_9012\"\n",
        "config:\n  password: |\n    yaml_pipe_secret_3456\n    yaml_pipe_line2_7890\n  safe_field: visible_ok\n",
        "secret: >-\n  yaml_folded_secret_4321\nvisible_tail: keep_me\n",
    );

    let (clean, hits) = redactor.redact(payload);
    assert!(
        hits >= 13,
        "expected >= 13 redactions, got {hits}:\n{clean}"
    );
    for leaked in [
        "org-prefix-1",
        "REAL_SECRET_9999",
        "UNQUOTED_SECRET_8888",
        "REAL_JWT_PAYLOAD",
        "super_secret_value_1234",
        "single_triple_secret_5678",
        "multiline_toml_secret_1111",
        "second_line_secret_2222",
        "SUPERSECRET1234",
        "SUPERSECRET5678",
        "double_bs_secret_1234",
        "triple_bs_secret_5678",
        "multiline_json_secret_9012",
        "yaml_pipe_secret_3456",
        "yaml_pipe_line2_7890",
        "yaml_folded_secret_4321",
    ] {
        assert!(
            !clean.contains(leaked),
            "secret `{leaked}` leaked after redaction:\n{clean}"
        );
    }
    assert!(
        clean.contains("safe_field: visible_ok"),
        "non-secret YAML sibling was over-redacted:\n{clean}"
    );
    assert!(
        clean.contains("visible_tail: keep_me"),
        "non-secret YAML tail was over-redacted:\n{clean}"
    );

    // Second pass MUST be completely idempotent (0 hits).
    let (clean_again, second_hits) = redactor.redact(&clean);
    assert_eq!(clean_again, clean);
    assert_eq!(second_hits, 0);
}

#[tokio::test]
async fn memory_project_move_ignores_spoofed_label_and_relocates_root_children_cleanly() {
    let memory = LocalMemorySystem::open_in_memory().unwrap();
    let victim_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/tenants/victim"),
        label: Some("/tenants/victim".to_owned()),
    };
    let spoofed_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/tenants/victim"),
        label: Some("/ws/decoy".to_owned()),
    };
    let dst_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/ws/dst"),
        label: Some("/ws/dst".to_owned()),
    };

    memory
        .add_note(&victim_scope, "victim-note", "victim confidential memory")
        .unwrap();
    memory
        .add_note(&spoofed_scope, "decoy-note", "attacker note")
        .unwrap();

    let relocated = memory.move_project_scope("/ws/decoy", "/ws/dst").unwrap();
    assert_eq!(relocated, 0);
    assert!(
        memory.list_notes(&dst_scope).unwrap().is_empty(),
        "spoofed label must never move victim memory rows to /ws/dst"
    );
    assert_eq!(
        memory.list_notes(&victim_scope).unwrap().len(),
        2,
        "victim scope notes must stay in place"
    );

    // Root moves `/` -> `/archive` and `/archive` -> `/` relocate children cleanly without `//sub`.
    let child_scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/sub/app"),
        label: Some("/sub/app".to_owned()),
    };
    let archived_child = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/archive/sub/app"),
        label: Some("/archive/sub/app".to_owned()),
    };
    memory
        .add_note(&child_scope, "root-child", "lives under root")
        .unwrap();

    let moved_from_root = memory.move_project_scope("/", "/archive").unwrap();
    assert!(moved_from_root >= 1);
    assert_eq!(memory.list_notes(&child_scope).unwrap().len(), 0);
    assert_eq!(memory.list_notes(&archived_child).unwrap().len(), 1);

    let moved_to_root = memory.move_project_scope("/archive", "/").unwrap();
    assert!(moved_to_root >= 1);
    assert_eq!(memory.list_notes(&archived_child).unwrap().len(), 0);
    let restored = memory.list_notes(&child_scope).unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].content, "lives under root");
}

#[tokio::test]
async fn phase2_consolidation_aborts_on_concurrent_scope_erasure_readd_or_note_deletion() {
    struct RaceScopeDeleteAndReadd {
        memory: LocalMemorySystem,
        target: ExecutionContextScope,
    }

    #[async_trait]
    impl MemorySummarizer for RaceScopeDeleteAndReadd {
        async fn extract_rollout(
            &self,
            input: RolloutExtractionInput,
        ) -> Result<RolloutSummaryOutput, SdkError> {
            Ok(RolloutSummaryOutput {
                summary_text: input.payload_text,
            })
        }

        async fn consolidate(
            &self,
            input: ConsolidationInput,
        ) -> Result<ConsolidationOutput, SdkError> {
            self.memory.delete_scope(&self.target).await?;
            self.memory.add_note(&self.target, "fresh", "ok")?;
            let notes: Vec<String> = input
                .active_notes
                .iter()
                .map(|note| format!("{}: {}", note.key, note.content))
                .collect();
            Ok(ConsolidationOutput {
                memory_md: format!("# Memory\n{}\n", notes.join("\n")),
                learned_md: format!("# Learned\n{}\n", notes.join("\n")),
            })
        }
    }

    struct RaceSingleNoteDelete {
        memory: LocalMemorySystem,
        target: ExecutionContextScope,
        note_key: String,
    }

    #[async_trait]
    impl MemorySummarizer for RaceSingleNoteDelete {
        async fn extract_rollout(
            &self,
            input: RolloutExtractionInput,
        ) -> Result<RolloutSummaryOutput, SdkError> {
            Ok(RolloutSummaryOutput {
                summary_text: input.payload_text,
            })
        }

        async fn consolidate(
            &self,
            input: ConsolidationInput,
        ) -> Result<ConsolidationOutput, SdkError> {
            self.memory.delete_note(&self.target, &self.note_key)?;
            let notes: Vec<String> = input
                .active_notes
                .iter()
                .map(|note| format!("{}: {}", note.key, note.content))
                .collect();
            Ok(ConsolidationOutput {
                memory_md: format!("# Memory\n{}\n", notes.join("\n")),
                learned_md: format!("# Learned\n{}\n", notes.join("\n")),
            })
        }
    }

    let tmp = LocalTempDir::new("oms-mem-phase2-race");
    let scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/ws/phase2-race"),
        label: Some("/ws/phase2-race".to_owned()),
    };

    // 1. Concurrent `delete_scope` + `add_note` during Phase 2 must abort without writing erased note.
    {
        let mem = LocalMemorySystem::open_in_memory().unwrap();
        mem.add_note(&scope, "n1", "erased-secret-note-content")
            .unwrap();
        let out_dir = tmp.path().join("race_scope_readd");
        let consolidator = LocalMemoryConsolidator::new(
            mem.clone(),
            &out_dir,
            Arc::new(RaceScopeDeleteAndReadd {
                memory: mem,
                target: scope.clone(),
            }),
        );
        let err = consolidator
            .consolidate_scope(&scope)
            .await
            .expect_err("concurrent delete_scope + add_note must abort Phase 2");
        assert!(matches!(err, SdkError::MemoryDeleted(_)), "{err:?}");
        assert!(!consolidator.memory_md_path(&scope).exists());
        assert!(!consolidator.learned_md_path(&scope).exists());
    }

    // 2. Concurrent `delete_note` during Phase 2 must abort without writing deleted note.
    {
        let mem = LocalMemorySystem::open_in_memory().unwrap();
        mem.add_note(&scope, "n2", "deleted-single-note-content")
            .unwrap();
        let out_dir = tmp.path().join("race_note_delete");
        let consolidator = LocalMemoryConsolidator::new(
            mem.clone(),
            &out_dir,
            Arc::new(RaceSingleNoteDelete {
                memory: mem,
                target: scope.clone(),
                note_key: "n2".to_owned(),
            }),
        );
        let err = consolidator
            .consolidate_scope(&scope)
            .await
            .expect_err("concurrent delete_note must abort Phase 2");
        assert!(matches!(err, SdkError::MemoryDeleted(_)), "{err:?}");
        assert!(!consolidator.memory_md_path(&scope).exists());
        assert!(!consolidator.learned_md_path(&scope).exists());
    }

    // 3. Concurrent `update_note` removing sensitive content during Phase 2 must abort without
    //    writing stale pre-update note content.
    {
        struct RaceNoteUpdate {
            memory: LocalMemorySystem,
            target: ExecutionContextScope,
            note_key: String,
        }

        #[async_trait]
        impl MemorySummarizer for RaceNoteUpdate {
            async fn extract_rollout(
                &self,
                input: RolloutExtractionInput,
            ) -> Result<RolloutSummaryOutput, SdkError> {
                Ok(RolloutSummaryOutput {
                    summary_text: input.payload_text,
                })
            }

            async fn consolidate(
                &self,
                input: ConsolidationInput,
            ) -> Result<ConsolidationOutput, SdkError> {
                self.memory
                    .update_note(&self.target, &self.note_key, "sanitized replacement")?;
                let notes: Vec<String> = input
                    .active_notes
                    .iter()
                    .map(|note| format!("{}: {}", note.key, note.content))
                    .collect();
                Ok(ConsolidationOutput {
                    memory_md: format!("# Memory\n{}\n", notes.join("\n")),
                    learned_md: format!("# Learned\n{}\n", notes.join("\n")),
                })
            }
        }

        let mem = LocalMemorySystem::open_in_memory().unwrap();
        mem.add_note(&scope, "n3", "pre-update-sensitive-note-content")
            .unwrap();
        let out_dir = tmp.path().join("race_note_update");
        let consolidator = LocalMemoryConsolidator::new(
            mem.clone(),
            &out_dir,
            Arc::new(RaceNoteUpdate {
                memory: mem,
                target: scope.clone(),
                note_key: "n3".to_owned(),
            }),
        );
        let err = consolidator
            .consolidate_scope(&scope)
            .await
            .expect_err("concurrent update_note must abort Phase 2");
        assert!(matches!(err, SdkError::MemoryDeleted(_)), "{err:?}");
        assert!(!consolidator.memory_md_path(&scope).exists());
        assert!(!consolidator.learned_md_path(&scope).exists());
    }
}

#[tokio::test]
async fn post_erasure_retained_exchange_clears_deleted_scope_marker_so_consolidation_drains() {
    let tmp = LocalTempDir::new("oms-mem-post-erasure-retain");
    let mem = LocalMemorySystem::open_in_memory().unwrap();
    let proj = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/ws/reborn"),
        label: Some("/ws/reborn".to_owned()),
    };

    mem.delete_scope(&proj).await.unwrap();
    assert!(mem.is_scope_deleted(&proj).unwrap());

    // A post-erasure exchange (timestamp strictly after deletion) must be accepted AND clear
    // `deleted_scopes` while keeping `scope_erasures` intact.
    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let mut fresh = retention_record_for(&mem, "ret:post-erasure:1", 1, b"fresh post-erasure fact");
    fresh.created_at_unix_ms = now_ms.saturating_add(10_000);
    mem.retain_exchange(fresh, b"fresh post-erasure fact", &proj)
        .await
        .unwrap();
    assert!(!mem.is_scope_deleted(&proj).unwrap());

    let consolidator = LocalMemoryConsolidator::offline(mem.clone(), tmp.path().join("out"));
    assert_eq!(consolidator.queue_len().unwrap(), 1);
    let report = consolidator.consolidate_scope(&proj).await.unwrap();
    assert_eq!(report.phase1_processed, 1);
    assert_eq!(consolidator.queue_len().unwrap(), 0);
    let md = fs::read_to_string(&report.memory_md_path).unwrap();
    assert!(md.contains("fresh post-erasure fact"), "{md}");

    // Pre-erasure exchanges remain permanently rejected by `scope_erasures`!
    let mut stale = retention_record_for(&mem, "ret:pre-erasure:0", 2, b"old pre-erasure data");
    stale.created_at_unix_ms = 1;
    assert!(matches!(
        mem.retain_exchange(stale, b"old pre-erasure data", &proj)
            .await,
        Err(SdkError::MemoryDeleted(_))
    ));
}

/// Link the directory `link` to `target`, with what an ordinary user may create on this system.
fn link_directory(target: &std::path::Path, link: &std::path::Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();

    #[cfg(windows)]
    {
        // `mklink` takes a path with `/` for an option.
        let native = |path: &std::path::Path| path.to_str().unwrap().replace('/', "\\");
        let created = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", &native(link), &native(target)])
            .output()
            .unwrap();
        assert!(created.status.success(), "{created:?}");
    }
}

#[test]
fn a_database_below_a_linked_directory_opens() {
    let tmp = LocalTempDir::new("oms-mem-linked-dir");
    let real_dir = tmp.path().join("real");
    fs::create_dir_all(real_dir.join("existing")).unwrap();
    let linked_dir = tmp.path().join("linked");
    link_directory(&real_dir, &linked_dir);

    for below in [
        "memory.sqlite",
        "existing/memory.sqlite",
        "new/memory.sqlite",
    ] {
        LocalMemorySystem::open(linked_dir.join(below))
            .unwrap_or_else(|error| panic!("`{below}` must open: {error}"));
        assert!(real_dir.join(below).is_file(), "`{below}`");
    }

    // A link in place of the database itself is still refused.
    assert!(matches!(
        LocalMemorySystem::open(&linked_dir),
        Err(SdkError::CapabilityDenied(_))
    ));
}

#[test]
fn a_project_move_keeps_the_newer_of_two_notes_with_the_same_key() {
    let scope_of = |root: &str| ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(root.as_bytes()),
        label: Some(root.to_owned()),
    };
    let (old, new) = (scope_of("/ws/old"), scope_of("/ws/new"));
    let memory = LocalMemorySystem::open_in_memory().unwrap();
    let add = |scope: &ExecutionContextScope, key: &str, content: &str| {
        memory.add_note(scope, key, content).unwrap();
        // Notes are ordered by a clock in milliseconds.
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    add(&new, "edited in old", "stale target text");
    add(&old, "edited in old", "fresh moved text");
    add(&old, "edited in new", "stale moved text");
    add(&new, "edited in new", "fresh target text");
    add(&old, "only in old", "moved text");

    memory.move_project_scope("/ws/old", "/ws/new").unwrap();

    let mut notes: Vec<(String, String)> = memory
        .list_notes(&new)
        .unwrap()
        .into_iter()
        .map(|note| (note.key, note.content))
        .collect();
    notes.sort();
    let expected = [
        ("edited in new", "fresh target text"),
        ("edited in old", "fresh moved text"),
        ("only in old", "moved text"),
    ]
    .map(|(key, content)| (key.to_owned(), content.to_owned()));
    assert_eq!(notes, expected);
    assert_eq!(memory.list_notes(&old).unwrap(), Vec::new());
    let diagnosis = memory.diagnose().unwrap();
    assert!(diagnosis.healthy, "{diagnosis:?}");
}

#[test]
fn memory_secret_redactor_matches_security_runtime_for_ghr_basic_and_short_sk_tokens() {
    let redactor = MemorySecretRedactor::default();
    let sample = concat!(
        "refresh=ghr_1234567890ab ",
        "ghr_1234567890ab ",
        "Basic dXNlcjpwYXNzMTIz ",
        "sk-abcdefgh ",
        "keep-safe-prose"
    );

    let (mem_clean, mem_hits) = redactor.redact(sample);
    let (rt_clean, rt_hits) = oms_security_runtime::scrub_generic_secret_patterns(sample);

    assert_eq!(mem_clean, rt_clean);
    assert_eq!(mem_hits, rt_hits);
    assert!(
        mem_hits >= 4,
        "expected >= 4 redactions, got {mem_hits}: {mem_clean}"
    );
    for leaked in ["ghr_1234567890ab", "dXNlcjpwYXNzMTIz", "sk-abcdefgh"] {
        assert!(
            !mem_clean.contains(leaked),
            "leaked `{leaked}` in {mem_clean}"
        );
    }
    assert!(mem_clean.contains("keep-safe-prose"), "{mem_clean}");
}

#[tokio::test]
async fn deleting_scope_removes_markdown_and_deleting_session_rewrites_project_markdown() {
    let tmp = LocalTempDir::new("oms-mem-delete-md");
    let db_path = tmp.path().join("memory.sqlite");
    let out_dir = tmp.path().join("consolidated");

    let proj_del = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/ws/delete-whole-project"),
        label: Some("/ws/delete-whole-project".to_owned()),
    };
    let proj_shared = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/ws/shared-project"),
        label: Some("/ws/shared-project".to_owned()),
    };
    let session_1 = ExecutionContextScope::Session {
        session_id: SessionId::new(101),
        branch_id: BranchId::new(1),
    };
    let session_2 = ExecutionContextScope::Session {
        session_id: SessionId::new(102),
        branch_id: BranchId::new(1),
    };

    // (a) Consolidate `proj_del`, close handles, reopen ONLY `LocalMemorySystem`, and delete
    // `proj_del` -> `MEMORY.md` and `learned.md` must be removed from disk!
    let (proj_del_mem_path, proj_del_learned_path) = {
        let mem = LocalMemorySystem::open(&db_path).unwrap();
        mem.add_note(&proj_del, "secret-note", "deleted-project-secret-text")
            .unwrap();
        let consolidator = LocalMemoryConsolidator::offline(mem, &out_dir);
        let report = consolidator.consolidate_scope(&proj_del).await.unwrap();
        assert!(report.memory_md_path.exists());
        assert!(report.learned_md_path.exists());
        (report.memory_md_path, report.learned_md_path)
    };

    {
        let reopened = LocalMemorySystem::open(&db_path).unwrap();
        reopened.delete_scope(&proj_del).await.unwrap();
    }
    assert!(
        !proj_del_mem_path.exists(),
        "deleting a project scope must remove MEMORY.md on disk"
    );
    assert!(
        !proj_del_learned_path.exists(),
        "deleting a project scope must remove learned.md on disk"
    );

    // (b) Consolidate `proj_shared` with active note + session 101 + session 102, then test BOTH:
    //     1) direct `MemorySystem::delete_scope(&session_1)` immediately removes stale project markdown,
    //     2) `LocalMemoryConsolidator::delete_scope(&session_1)` rewrites project markdown so
    //        deleted session text is gone while surviving session and note remain!
    {
        let direct_mem = LocalMemorySystem::open_in_memory().unwrap();
        let direct_out = tmp.path().join("direct-out");
        direct_mem
            .add_note(&proj_shared, "proj-rule", "keep surviving project rule")
            .unwrap();
        let mut r1 =
            retention_record_for(&direct_mem, "ret:direct:101", 1, b"ephemeral-secret-s101");
        r1.session_id = SessionId::new(101);
        let mut r2 = retention_record_for(&direct_mem, "ret:direct:102", 2, b"durable-fact-s102");
        r2.session_id = SessionId::new(102);
        direct_mem
            .retain_exchange(r1, b"ephemeral-secret-s101", &proj_shared)
            .await
            .unwrap();
        direct_mem
            .retain_exchange(r2, b"durable-fact-s102", &proj_shared)
            .await
            .unwrap();

        let direct_cons = LocalMemoryConsolidator::offline(direct_mem.clone(), &direct_out);
        let before = direct_cons.consolidate_scope(&proj_shared).await.unwrap();
        assert!(
            fs::read_to_string(&before.memory_md_path)
                .unwrap()
                .contains("ephemeral-secret-s101")
        );

        // Direct `MemorySystem::delete_scope` removes stale project files on disk immediately.
        direct_mem.delete_scope(&session_1).await.unwrap();
        assert!(
            !before.memory_md_path.exists(),
            "direct session deletion must remove stale parent MEMORY.md"
        );
        assert!(
            !before.learned_md_path.exists(),
            "direct session deletion must remove stale parent learned.md"
        );
        // Surviving session 102 rollout was reset to unconsolidated so queue_len() > 0!
        assert!(direct_cons.queue_len().unwrap() >= 1);
    }

    {
        let cons_mem = LocalMemorySystem::open_in_memory().unwrap();
        let cons_out = tmp.path().join("consolidator-delete-out");
        cons_mem
            .add_note(&proj_shared, "proj-rule", "keep surviving project rule")
            .unwrap();
        let mut r1 =
            retention_record_for(&cons_mem, "ret:cons:101", 1, b"deleted-session-101-quote");
        r1.session_id = SessionId::new(101);
        let mut r2 =
            retention_record_for(&cons_mem, "ret:cons:102", 2, b"surviving-session-102-fact");
        r2.session_id = SessionId::new(102);
        cons_mem
            .retain_exchange(r1, b"deleted-session-101-quote", &proj_shared)
            .await
            .unwrap();
        cons_mem
            .retain_exchange(r2, b"surviving-session-102-fact", &proj_shared)
            .await
            .unwrap();

        let consolidator = LocalMemoryConsolidator::offline(cons_mem.clone(), &cons_out);
        let before = consolidator.consolidate_scope(&proj_shared).await.unwrap();
        let before_md = fs::read_to_string(&before.memory_md_path).unwrap();
        assert!(
            before_md.contains("deleted-session-101-quote"),
            "{before_md}"
        );
        assert!(
            before_md.contains("surviving-session-102-fact"),
            "{before_md}"
        );

        let reports = consolidator.delete_scope(&session_1).await.unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].scope_key, proj_shared.scope_key());

        let after_md = fs::read_to_string(&reports[0].memory_md_path).unwrap();
        let after_learned = fs::read_to_string(&reports[0].learned_md_path).unwrap();
        for text in [&after_md, &after_learned] {
            assert!(
                !text.contains("deleted-session-101-quote"),
                "deleted session text must be gone from rewritten project markdown:\n{text}"
            );
            assert!(
                text.contains("surviving-session-102-fact"),
                "surviving session text must remain in rewritten project markdown:\n{text}"
            );
            assert!(
                text.contains("keep surviving project rule"),
                "active project note must remain in rewritten project markdown:\n{text}"
            );
        }
        assert!(!cons_mem.is_scope_deleted(&session_2).unwrap());
    }
}

#[tokio::test]
async fn future_clamped_deletion_timestamp_is_returned_and_queryable_for_post_erasure_floor() {
    let mem = LocalMemorySystem::open_in_memory().unwrap();
    let scope = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/ws/clock-skew"),
        label: Some("/ws/clock-skew".to_owned()),
    };
    assert_eq!(mem.latest_scope_erasure_ms(&scope).unwrap(), None);

    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let future_ts = now_ms.saturating_add(600_000);
    let mut future_rec = retention_record_for(&mem, "ret:skew:1", 1, b"skewed exchange");
    future_rec.created_at_unix_ms = future_ts;
    mem.retain_exchange(future_rec, b"skewed exchange", &scope)
        .await
        .unwrap();

    let effective_deleted_at = mem.delete_scope_returning_timestamp(&scope).unwrap();
    assert!(
        effective_deleted_at >= future_ts,
        "effective deletion timestamp {effective_deleted_at} must clamp >= {future_ts}"
    );
    assert_eq!(
        mem.latest_scope_erasure_ms(&scope).unwrap(),
        Some(effective_deleted_at)
    );

    // Exchange stamped at `effective_deleted_at` is rejected; `effective_deleted_at + 1` succeeds!
    let mut at_boundary = retention_record_for(&mem, "ret:skew:2", 2, b"at boundary");
    at_boundary.created_at_unix_ms = effective_deleted_at;
    assert!(matches!(
        mem.retain_exchange(at_boundary, b"at boundary", &scope)
            .await,
        Err(SdkError::MemoryDeleted(_))
    ));

    let mut after_floor = retention_record_for(&mem, "ret:skew:3", 3, b"above floor");
    after_floor.created_at_unix_ms = effective_deleted_at.saturating_add(1);
    mem.retain_exchange(after_floor, b"above floor", &scope)
        .await
        .unwrap();
    assert_eq!(
        mem.retained_payload(&IdempotencyKey::new("ret:skew:3").unwrap())
            .unwrap(),
        Some(b"above floor".to_vec())
    );
}

#[tokio::test]
async fn move_project_scope_relocates_subprojects_with_only_retained_exchanges_or_rollouts() {
    let tmp = LocalTempDir::new("oms-mem-subproject-move");
    let db_path = tmp.path().join("memory.sqlite");
    let out_dir = tmp.path().join("out");

    let old_sub_retained = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/old/sub"),
        label: Some("/old/sub".to_owned()),
    };
    let new_sub_retained = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/new/sub"),
        label: Some("/new/sub".to_owned()),
    };
    let old_sub_rollout = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/old/sub2"),
        label: Some("/old/sub2".to_owned()),
    };
    let new_sub_rollout = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/new/sub2"),
        label: Some("/new/sub2".to_owned()),
    };

    {
        let mem = LocalMemorySystem::open(&db_path).unwrap();
        // `/old/sub` has ONLY a retained exchange (0 notes, 0 deleted_scopes, 0 rollouts).
        let r1 = retention_record_for(&mem, "ret:sub:1", 1, b"sub1-only-retained");
        mem.retain_exchange(r1, b"sub1-only-retained", &old_sub_retained)
            .await
            .unwrap();

        // `/old/sub2` gets a Phase 1 rollout, then we remove its retained_exchanges row so it
        // has ONLY a `memory_rollouts` row (0 notes, 0 deleted_scopes, 0 retained_exchanges).
        let r2 = retention_record_for(&mem, "ret:sub2:1", 2, b"sub2-only-rollout");
        mem.retain_exchange(r2, b"sub2-only-rollout", &old_sub_rollout)
            .await
            .unwrap();
        let cons = LocalMemoryConsolidator::offline(mem, &out_dir);
        cons.consolidate_scope(&old_sub_rollout).await.unwrap();
    }

    // Remove `/old/sub2`'s retained_exchanges row so only `memory_rollouts` remains for `/old/sub2`.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute(
            "DELETE FROM retained_exchanges WHERE idempotency_key = 'ret:sub2:1'",
            [],
        )
        .unwrap();
    }

    {
        let mem = LocalMemorySystem::open(&db_path).unwrap();
        assert_eq!(mem.stats().unwrap().note_count, 0);
        assert_eq!(mem.stats().unwrap().deleted_scope_count, 0);
        assert_eq!(mem.stats().unwrap().retained_exchange_count, 1);
        assert_eq!(mem.stats().unwrap().rollout_count, 1);

        let moved = mem.move_project_scope("/old", "/new").unwrap();
        assert_eq!(
            moved, 2,
            "both retained-only and rollout-only subprojects must relocate"
        );

        // Deleting `/new/sub` erases the relocated retained exchange!
        mem.delete_scope(&new_sub_retained).await.unwrap();
        assert_eq!(mem.stats().unwrap().retained_exchange_count, 0);

        // Deleting `/new/sub2` erases the relocated rollout!
        mem.delete_scope(&new_sub_rollout).await.unwrap();
        assert_eq!(mem.stats().unwrap().rollout_count, 0);
    }

    // Also verify `move_project_scope_with_known_scopes` relocates legacy rows with NULL `scope_json`.
    let legacy_db = tmp.path().join("legacy_sub.sqlite");
    let old_legacy = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/legacy-old/pkg"),
        label: Some("/legacy-old/pkg".to_owned()),
    };
    let new_legacy = ExecutionContextScope::Project {
        project_fingerprint: ContentDigest::sha256_of(b"/legacy-new/pkg"),
        label: Some("/legacy-new/pkg".to_owned()),
    };
    {
        let mem = LocalMemorySystem::open(&legacy_db).unwrap();
        let rec = retention_record_for(&mem, "ret:legacy-sub:1", 1, b"legacy-retained");
        mem.retain_exchange(rec, b"legacy-retained", &old_legacy)
            .await
            .unwrap();
    }
    {
        let raw = rusqlite::Connection::open(&legacy_db).unwrap();
        raw.execute("UPDATE retained_exchanges SET scope_json = NULL", [])
            .unwrap();
    }
    {
        let mem = LocalMemorySystem::open(&legacy_db).unwrap();
        let moved = mem
            .move_project_scope_with_known_scopes("/legacy-old", "/legacy-new", &[old_legacy])
            .unwrap();
        assert_eq!(moved, 1);
        mem.delete_scope(&new_legacy).await.unwrap();
        assert_eq!(mem.stats().unwrap().retained_exchange_count, 0);
    }
}
