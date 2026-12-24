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
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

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
