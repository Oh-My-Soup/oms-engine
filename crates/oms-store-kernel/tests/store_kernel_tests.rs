use oms_store_kernel::{
    ArchiveBudget, CandidateOrigin, Digest256, GrantAdmissionRequest, HostGrant, MAX_DEPTH,
    ModuleCandidate, ProjectModuleState, RootMeta, ScopeDecision, ScopeDenyReason, SnapshotMeta,
    StoreCapFlags, StoreKernelError, TargetsMeta, TimestampMeta, TufVerifierState,
    component_norm_id, evaluate_grant_admission, evaluate_grant_store_admission,
    normalized_path_hash, resolve_project_shadowing, validate_relative_components,
};

#[test]
fn tuf_full_lifecycle_and_attack_rejections() {
    // Reject malformed bootstrap root (duplicate keys, threshold 0, version 0, expired)
    assert_eq!(
        TufVerifierState::bootstrap(
            RootMeta {
                version: 0,
                threshold: 1,
                key_ids: vec![1],
                expires_at: 1000,
            },
            10,
        )
        .err(),
        Some(StoreKernelError::InvalidBootstrapRoot)
    );
    assert_eq!(
        TufVerifierState::bootstrap(
            RootMeta {
                version: 1,
                threshold: 2,
                key_ids: vec![7, 7],
                expires_at: 1000,
            },
            10,
        )
        .err(),
        Some(StoreKernelError::InvalidBootstrapRoot)
    );
    assert_eq!(
        TufVerifierState::bootstrap(
            RootMeta {
                version: 1,
                threshold: 1,
                key_ids: vec![1],
                expires_at: 10,
            },
            10,
        )
        .err(),
        Some(StoreKernelError::MetadataExpired)
    );

    // Bootstrap valid root v1 (threshold 2 of 3)
    let mut st = TufVerifierState::bootstrap(
        RootMeta {
            version: 1,
            threshold: 2,
            key_ids: vec![1, 2, 3],
            expires_at: 1000,
        },
        100,
    )
    .unwrap();

    // Cannot verify snapshot or targets before timestamp
    assert_eq!(
        st.verify_snapshot(
            SnapshotMeta {
                version: 1,
                targets_version: 1,
                expires_at: 500,
            },
            2,
            100,
        ),
        Err(StoreKernelError::MissingVerifiedTimestamp)
    );

    // Root rotation rejects version skip (1 -> 3), insufficient old/new sigs, expiry
    assert_eq!(
        st.apply_root_rotation(
            RootMeta {
                version: 3,
                threshold: 2,
                key_ids: vec![4, 5],
                expires_at: 2000,
            },
            2,
            2,
            150,
        ),
        Err(StoreKernelError::RootVersionMismatch)
    );
    assert_eq!(
        st.apply_root_rotation(
            RootMeta {
                version: 2,
                threshold: 2,
                key_ids: vec![4, 5],
                expires_at: 2000,
            },
            1,
            2,
            150,
        ),
        Err(StoreKernelError::InsufficientOldRootSignatures)
    );
    assert_eq!(
        st.apply_root_rotation(
            RootMeta {
                version: 2,
                threshold: 2,
                key_ids: vec![4, 5],
                expires_at: 150,
            },
            2,
            2,
            150,
        ),
        Err(StoreKernelError::MetadataExpired)
    );

    // Valid Root rotation v1 -> v2
    st.apply_root_rotation(
        RootMeta {
            version: 2,
            threshold: 2,
            key_ids: vec![4, 5, 6],
            expires_at: 2000,
        },
        2,
        2,
        150,
    )
    .unwrap();
    assert_eq!(st.high_water_root(), 2);

    // Verify Timestamp v5 -> Snapshot v10 -> Targets v20 -> Activate
    st.verify_timestamp(
        TimestampMeta {
            version: 5,
            snapshot_version: 10,
            expires_at: 500,
        },
        2,
        200,
    )
    .unwrap();

    // Timestamp rollback (v4 < 5) rejected!
    assert_eq!(
        st.verify_timestamp(
            TimestampMeta {
                version: 4,
                snapshot_version: 10,
                expires_at: 600,
            },
            2,
            200,
        ),
        Err(StoreKernelError::TimestampRollback)
    );

    // Snapshot mix-and-match (v11 != 10) rejected!
    assert_eq!(
        st.verify_snapshot(
            SnapshotMeta {
                version: 11,
                targets_version: 20,
                expires_at: 600,
            },
            2,
            200,
        ),
        Err(StoreKernelError::SnapshotVersionMismatch)
    );

    // Matching Snapshot v10 succeeds
    st.verify_snapshot(
        SnapshotMeta {
            version: 10,
            targets_version: 20,
            expires_at: 600,
        },
        2,
        200,
    )
    .unwrap();

    let expected_digest = Digest256::from_bytes(&[0xAB; 32]);
    let wrong_digest = Digest256::from_bytes(&[0xCD; 32]);

    // Wrong digest rejected!
    assert_eq!(
        st.verify_targets_and_activate(
            TargetsMeta {
                version: 20,
                expires_at: 700,
                target_digest: expected_digest,
            },
            wrong_digest,
            2,
            200,
        ),
        Err(StoreKernelError::ArtifactDigestMismatch)
    );

    // Freeze / expired targets rejected!
    assert_eq!(
        st.verify_targets_and_activate(
            TargetsMeta {
                version: 20,
                expires_at: 200,
                target_digest: expected_digest,
            },
            expected_digest,
            2,
            200,
        ),
        Err(StoreKernelError::MetadataExpired)
    );

    // Matching digest + fresh chain activates cleanly!
    let activated = st
        .verify_targets_and_activate(
            TargetsMeta {
                version: 20,
                expires_at: 700,
                target_digest: expected_digest,
            },
            expected_digest,
            2,
            200,
        )
        .unwrap();
    assert_eq!(activated.root_version, 2);
    assert_eq!(activated.timestamp_version, 5);
    assert_eq!(activated.snapshot_version, 10);
    assert_eq!(activated.targets_version, 20);
    assert_eq!(activated.target_digest, expected_digest);
    assert_eq!(st.high_water_targets(), 20);
}

#[test]
fn archive_lexical_containment_and_budget_limits() {
    let custom_reserved = vec![component_norm_id(b"custom-host-meta")];

    // Valid path accepted
    let valid_path = vec![b"bin".to_vec(), b"oms-tool-files".to_vec()];
    assert!(validate_relative_components(&valid_path, &custom_reserved).is_ok());

    // Empty path rejected
    assert_eq!(
        validate_relative_components(&[], &custom_reserved),
        Err(StoreKernelError::EmptyPath)
    );

    // Over-deep path rejected
    let too_deep: Vec<Vec<u8>> = (0..=MAX_DEPTH).map(|_| b"a".to_vec()).collect();
    assert_eq!(
        validate_relative_components(&too_deep, &custom_reserved),
        Err(StoreKernelError::PathDepthExceeded)
    );

    // Traversal, empty component, separator, NUL, leading slash, reserved names rejected
    assert_eq!(
        validate_relative_components(&[b"".to_vec()], &custom_reserved),
        Err(StoreKernelError::EmptyComponent)
    );
    assert_eq!(
        validate_relative_components(&[b".".to_vec()], &custom_reserved),
        Err(StoreKernelError::DotComponent)
    );
    assert_eq!(
        validate_relative_components(&[b"bin".to_vec(), b"..".to_vec()], &custom_reserved),
        Err(StoreKernelError::DotComponent)
    );
    assert_eq!(
        validate_relative_components(&[b"/etc".to_vec()], &custom_reserved),
        Err(StoreKernelError::ForbiddenPathByte)
    );
    assert_eq!(
        validate_relative_components(&[b"a\\b".to_vec()], &custom_reserved),
        Err(StoreKernelError::ForbiddenPathByte)
    );
    assert_eq!(
        validate_relative_components(&[b"a\0b".to_vec()], &custom_reserved),
        Err(StoreKernelError::ForbiddenPathByte)
    );
    assert_eq!(
        validate_relative_components(&[b".GiT".to_vec(), b"config".to_vec()], &custom_reserved),
        Err(StoreKernelError::ReservedPathName)
    );
    assert_eq!(
        validate_relative_components(&[b".OMS-receipt.json".to_vec()], &custom_reserved),
        Err(StoreKernelError::ReservedPathName)
    );
    assert_eq!(
        validate_relative_components(&[b"CUSTOM-HOST-META".to_vec()], &custom_reserved),
        Err(StoreKernelError::ReservedPathName)
    );

    // Budget checked accumulation & normalized case-collision duplicate rejection
    let mut budget = ArchiveBudget::new(2, 1000);
    let p_lower = vec![b"bin".to_vec(), b"tool".to_vec()];
    let p_upper = vec![b"BIN".to_vec(), b"TOOL".to_vec()];
    let h_lower = normalized_path_hash(&p_lower);
    let h_upper = normalized_path_hash(&p_upper);
    assert_eq!(h_lower, h_upper);

    budget
        .admit_entry(&p_lower, &custom_reserved, 600, h_lower)
        .unwrap();
    assert_eq!(
        budget.admit_entry(&p_upper, &custom_reserved, 10, h_upper),
        Err(StoreKernelError::DuplicateNormalizedPath)
    );
    assert_eq!(
        budget.record_entry(u64::MAX, 12345),
        Err(StoreKernelError::ArchiveByteBudgetExceeded)
    );
    budget.record_entry(400, 12345).unwrap();
    assert_eq!(budget.seen_entries, 2);
    assert_eq!(budget.seen_bytes, 1000);
    assert_eq!(
        budget.record_entry(0, 99999),
        Err(StoreKernelError::ArchiveEntryLimitExceeded)
    );
}

#[test]
fn context_bound_grants_and_project_shadowing_policy() {
    let root = Digest256::from_u64(1);
    let publisher = Digest256::from_u64(2);
    let module = Digest256::from_u64(3);
    let digest = Digest256::from_u64(42);
    let ctx_a = Digest256::from_u64(100);
    let ctx_b = Digest256::from_u64(200);

    let ro = StoreCapFlags {
        fs_read: true,
        ..StoreCapFlags::empty()
    };
    let priv_caps = StoreCapFlags {
        fs_read: true,
        fs_write: true,
        network_connect: true,
        ..StoreCapFlags::empty()
    };

    let grant_a = HostGrant {
        store_trust_root_id: root,
        publisher_id: publisher,
        module_id: module,
        artifact_digest: digest,
        execution_context_id: ctx_a,
        policy_epoch: 7,
        granted_caps: ro,
        revoked: false,
    };

    let req_b = GrantAdmissionRequest {
        store_trust_root_id: root,
        publisher_id: publisher,
        module_id: module,
        artifact_digest: digest,
        execution_context_id: ctx_b,
        policy_epoch: 7,
        requested_caps: ro,
    };

    // Context A grant NEVER admits Context B!
    assert_eq!(
        evaluate_grant_admission(&grant_a, &req_b, CandidateOrigin::ProjectScope),
        ScopeDecision::Denied {
            reason: ScopeDenyReason::CrossContextDenied
        }
    );
    assert_eq!(
        evaluate_grant_store_admission(&[grant_a], &req_b, CandidateOrigin::ProjectScope),
        ScopeDecision::Denied {
            reason: ScopeDenyReason::CrossContextDenied
        }
    );

    // Disabled project module NEVER falls back to privileged user module
    let user_req = GrantAdmissionRequest {
        store_trust_root_id: root,
        publisher_id: publisher,
        module_id: module,
        artifact_digest: Digest256::from_u64(99),
        execution_context_id: ctx_a,
        policy_epoch: 7,
        requested_caps: priv_caps,
    };
    let user_grant = HostGrant {
        store_trust_root_id: root,
        publisher_id: publisher,
        module_id: module,
        artifact_digest: Digest256::from_u64(99),
        execution_context_id: ctx_a,
        policy_epoch: 7,
        granted_caps: priv_caps,
        revoked: false,
    };
    let user_cand = ModuleCandidate {
        trust_verified: true,
        request: user_req,
        allowed_policy_caps: priv_caps,
    };

    assert_eq!(
        resolve_project_shadowing(
            ctx_a,
            ProjectModuleState::Disabled,
            None,
            &[],
            ro,
            Some(user_cand),
            &[user_grant],
            true,
        ),
        ScopeDecision::Denied {
            reason: ScopeDenyReason::DisabledProjectBlocksPrivilegedFallback
        }
    );
}

#[test]
fn verified_non_vacuity_proof_witnesses_execute_cleanly() {
    oms_store_kernel::proof::tuf::verified_tuf_full_activation_trace_non_vacuity();
    oms_store_kernel::proof::archive::verified_archive_policy_non_vacuity_witness();
    oms_store_kernel::proof::shadowing::verified_shadowing_and_grants_non_vacuity_witness();
}
