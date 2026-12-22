use oms_kernel::{
    authority::{
        ApprovalBinding, ApprovalChannel, ApprovalContext, ApprovalMode, AuthorityLayers, CapFlags,
        CapabilitySet, DenyReason, InternalEvent, PolicyDecision, PolicyEvalInput, PublicEventKind,
        ResourceScope, admit_capability, delegate_capabilities, delegate_strict_attenuate,
        evaluate_policy, project_public_event, project_unprivileged_public_event,
    },
    ids::{
        AttemptId, BatchId, BranchId, CandidateId, CapabilityEpoch, CheckedIdCounter,
        ConnectionEpoch, ContributionId, Digest256, EffectId, EngineId, EngineIdAllocator,
        InvocationId, KernelError, LeaseEpoch, LogicalCallId, LogicalCallIdAllocator,
        ModuleInstanceId, PolicyEpoch, ResourceId, Revision, RunId, SecretHandleId, SessionId,
        ToolId, TurnId, WriterId,
    },
    queue::{ContinuationStatus, QueueItemState, QueueKind, SteeringQueue},
    retry::{RetryController, RetryStatus},
    schedule::{
        FrontierScheduler, OpStatus, ProgressClassification, SchedulingClass, effect_waits_for_exec,
    },
    session::{
        EntryKind, FencedWriteGuard, LeaseState, MoveState, SessionArena, check_fenced_cas,
        plan_compaction,
    },
    turn::{
        CallProposal, ContributionRecord, ContributionState, EffectCall, EffectState, ErrorPayload,
        ExecutionOwner, LateEvidenceDisposition, NativeCorrelationPolicy, NonExecutionProof,
        TerminalOutcome, TurnBatch, validate_native_correlation,
    },
};

fn valid_err(code: u32) -> ErrorPayload {
    ErrorPayload::from_slices(
        code,
        b"ERR_CODE",
        b"non-empty diagnostic message",
        Digest256::from_u64(code as u64),
    )
    .expect("valid error payload")
}

// ---------------------------------------------------------------------------
// 1. Checked Non-Wrapping IDs & Allocators
// ---------------------------------------------------------------------------

#[test]
fn ids_monotonic_non_wrapping_and_exhaustion_at_u64_max() {
    let mut counter = CheckedIdCounter::new(u64::MAX - 2);
    assert_eq!(counter.allocate(), Ok(u64::MAX - 2));
    assert_eq!(counter.allocate(), Ok(u64::MAX - 1));
    assert_eq!(counter.peek_next(), u64::MAX);
    // At u64::MAX, allocation MUST fail with IdExhausted and never wrap!
    assert_eq!(counter.allocate(), Err(KernelError::IdExhausted));
    assert_eq!(counter.peek_next(), u64::MAX);
    assert_eq!(counter.allocate(), Err(KernelError::IdExhausted));

    let mut eng_alloc = EngineIdAllocator::starting_at_one();
    assert_eq!(eng_alloc.allocate(), Ok(EngineId::new(1)));
    assert_eq!(eng_alloc.allocate(), Ok(EngineId::new(2)));

    assert_eq!(
        LeaseEpoch::new(u64::MAX).checked_next(),
        Err(KernelError::IdExhausted)
    );
    assert_eq!(PolicyEpoch::new(5).checked_next(), Ok(PolicyEpoch::new(6)));
    assert_eq!(
        CapabilityEpoch::new(u64::MAX).checked_next(),
        Err(KernelError::IdExhausted)
    );
    assert_eq!(
        ConnectionEpoch::new(9).checked_next(),
        Ok(ConnectionEpoch::new(10))
    );
    assert_eq!(
        Revision::new(u64::MAX).checked_next(),
        Err(KernelError::IdExhausted)
    );

    // Verify all 15 RFC typed IDs are distinct nominal types.
    let _ = (
        EngineId::new(1),
        SessionId::new(1),
        BranchId::new(1),
        RunId::new(1),
        TurnId::new(1),
        AttemptId::new(1),
        BatchId::new(1),
        LogicalCallId::new(1),
        EffectId::new(1),
        LeaseEpoch::new(1),
        PolicyEpoch::new(1),
        CapabilityEpoch::new(1),
        ModuleInstanceId::new(1),
        ConnectionEpoch::new(1),
        Revision::new(1),
    );

    let bytes = [0x11u8; 32];
    let d = Digest256::from_bytes(&bytes);
    assert_eq!(d.w0, 0x1111_1111_1111_1111);
    assert_eq!(d.w3, 0x1111_1111_1111_1111);
}

// ---------------------------------------------------------------------------
// 2. Effect Lifecycle, Multi-Call Reverse-Order Flush, Late Reply, Contributions
// ---------------------------------------------------------------------------

#[test]
fn single_call_lifecycle_crash_recovery_cancel_and_late_reply() {
    // Reject empty error payload.
    assert_eq!(
        ErrorPayload::from_slices(1, b"", b"msg", Digest256::zero()),
        Err(KernelError::EmptyErrorPayload)
    );
    assert_eq!(
        ErrorPayload::from_slices(1, b"CODE", b"", Digest256::zero()),
        Err(KernelError::EmptyErrorPayload)
    );

    // Crash recovery from DispatchCommitted (MayHaveDispatched) -> OutcomeUnknown -> Recorded.
    let mut c = EffectCall::propose(
        LogicalCallId::new(1),
        EffectId::new(10),
        ToolId::new(1),
        Digest256::from_u64(100),
        ExecutionOwner::Host,
        true,
    );
    c.prepare(Digest256::from_u64(101)).unwrap();
    c.authorize().unwrap();
    c.commit_dispatch().unwrap();

    // Post-commit broker rejection WITHOUT non-execution proof MUST fail.
    assert_eq!(
        c.reject_post_commit(NonExecutionProof::NoNonExecutionProof, valid_err(403)),
        Err(KernelError::MissingNonExecutionProof)
    );
    assert_eq!(c.state, EffectState::DispatchCommitted);

    // Conservative crash recovery -> OutcomeUnknown -> Recorded.
    c.recover_uncertain(valid_err(504)).unwrap();
    assert_eq!(c.state, EffectState::OutcomeUnknown);
    let adopted = c.adopt_recorded().unwrap();
    assert!(matches!(adopted, TerminalOutcome::OutcomeUnknown { .. }));
    assert_eq!(c.state, EffectState::Recorded);
    assert_eq!(c.adopted_count, 1);

    // Late reply after Recorded is rejected and never creates a second outcome.
    assert_eq!(
        c.complete(Digest256::from_u64(999)),
        Err(KernelError::AlreadyRecorded)
    );
    assert_eq!(c.adopt_recorded(), Err(KernelError::AlreadyRecorded));
    assert_eq!(
        c.observe_late_evidence(Digest256::from_u64(999)),
        Ok(LateEvidenceDisposition::JournalOnlyIgnored)
    );

    // CancelAck WITHOUT non-execution proof on Dispatched MUST become OutcomeUnknown (never Cancelled).
    let mut c2 = EffectCall::propose(
        LogicalCallId::new(2),
        EffectId::new(20),
        ToolId::new(1),
        Digest256::from_u64(200),
        ExecutionOwner::Host,
        true,
    );
    c2.prepare(Digest256::from_u64(200)).unwrap();
    c2.authorize().unwrap();
    c2.commit_dispatch().unwrap();
    c2.begin_dispatch().unwrap();
    let res = c2
        .resolve_cancel_ack(NonExecutionProof::NoNonExecutionProof, valid_err(499))
        .unwrap();
    assert_eq!(res, EffectState::OutcomeUnknown);
    assert_eq!(c2.state, EffectState::OutcomeUnknown);

    // Post-commit broker rejection WITH ProvenNotStarted -> Denied -> Recorded.
    let mut c3 = EffectCall::propose(
        LogicalCallId::new(3),
        EffectId::new(30),
        ToolId::new(1),
        Digest256::from_u64(300),
        ExecutionOwner::Host,
        true,
    );
    c3.prepare(Digest256::from_u64(300)).unwrap();
    c3.authorize().unwrap();
    c3.commit_dispatch().unwrap();
    c3.reject_post_commit(NonExecutionProof::ProvenNotStarted, valid_err(409))
        .unwrap();
    assert_eq!(c3.state, EffectState::Denied);
    assert!(matches!(
        c3.adopt_recorded().unwrap(),
        TerminalOutcome::Denied { .. }
    ));
}

#[test]
fn turn_batch_reverse_order_flush_mixed_outcomes_and_b4_correlation() {
    // Scenario 2 (B4): Duplicate or missing native call IDs rejected before execution.
    let dup_props = [
        CallProposal {
            effect_id: EffectId::new(1),
            tool_id: ToolId::new(1),
            op_digest: Digest256::from_u64(1),
            execution_owner: ExecutionOwner::Host,
            requires_response: true,
            native_call_id: Some(77),
        },
        CallProposal {
            effect_id: EffectId::new(2),
            tool_id: ToolId::new(1),
            op_digest: Digest256::from_u64(2),
            execution_owner: ExecutionOwner::Host,
            requires_response: true,
            native_call_id: Some(77),
        },
    ];
    assert_eq!(
        validate_native_correlation(&dup_props),
        Err(KernelError::MalformedNativeCorrelation)
    );
    let mut alloc = LogicalCallIdAllocator::starting_at_one();
    assert_eq!(
        TurnBatch::propose_batch(
            BatchId::new(1),
            TurnId::new(1),
            &dup_props,
            NativeCorrelationPolicy::RequireUniqueNonEmpty,
            &mut alloc,
        )
        .err(),
        Some(KernelError::MalformedNativeCorrelation)
    );

    // Missing native call ID also rejected under RequireUniqueNonEmpty.
    let missing_props = [CallProposal {
        effect_id: EffectId::new(1),
        tool_id: ToolId::new(1),
        op_digest: Digest256::from_u64(1),
        execution_owner: ExecutionOwner::Host,
        requires_response: true,
        native_call_id: None,
    }];
    assert_eq!(
        validate_native_correlation(&missing_props),
        Err(KernelError::MalformedNativeCorrelation)
    );

    // Scenario 1: 4-call batch (3 host calls + 1 provider-owned call) completing in reverse order
    // with Completed, Denied, OutcomeUnknown outcomes.
    let props = [
        CallProposal {
            effect_id: EffectId::new(10),
            tool_id: ToolId::new(1),
            op_digest: Digest256::from_u64(10),
            execution_owner: ExecutionOwner::Host,
            requires_response: true,
            native_call_id: Some(100),
        },
        CallProposal {
            effect_id: EffectId::new(11),
            tool_id: ToolId::new(2),
            op_digest: Digest256::from_u64(11),
            execution_owner: ExecutionOwner::Provider,
            requires_response: false,
            native_call_id: Some(101),
        },
        CallProposal {
            effect_id: EffectId::new(12),
            tool_id: ToolId::new(3),
            op_digest: Digest256::from_u64(12),
            execution_owner: ExecutionOwner::Host,
            requires_response: true,
            native_call_id: Some(102),
        },
        CallProposal {
            effect_id: EffectId::new(13),
            tool_id: ToolId::new(4),
            op_digest: Digest256::from_u64(13),
            execution_owner: ExecutionOwner::Host,
            requires_response: true,
            native_call_id: Some(103),
        },
    ];
    let mut batch = TurnBatch::propose_batch(
        BatchId::new(2),
        TurnId::new(1),
        &props,
        NativeCorrelationPolicy::RequireUniqueNonEmpty,
        &mut alloc,
    )
    .unwrap();

    // Finish call 3 FIRST (Completed).
    batch.prepare_call(3, Digest256::from_u64(13)).unwrap();
    batch.authorize_call(3).unwrap();
    batch.commit_dispatch_call(3).unwrap();
    batch.begin_dispatch_call(3).unwrap();
    batch.complete_call(3, Digest256::from_u64(9003)).unwrap();
    assert_eq!(batch.flush_canonical_publications(), 0);
    assert!(batch.published_outcomes().is_empty());

    // Finish call 2 SECOND (Denied).
    batch.prepare_call(2, Digest256::from_u64(12)).unwrap();
    batch.deny_prepared_call(2, valid_err(403)).unwrap();
    assert_eq!(batch.flush_canonical_publications(), 0);

    // Finish call 0 LAST (OutcomeUnknown) -> flush publishes [0, 2, 3] in strict canonical order,
    // skipping provider-owned call 1 without fabricating a synthetic host response!
    batch.prepare_call(0, Digest256::from_u64(10)).unwrap();
    batch.authorize_call(0).unwrap();
    batch.commit_dispatch_call(0).unwrap();
    batch.recover_uncertain_call(0, valid_err(504)).unwrap();

    assert_eq!(batch.flush_canonical_publications(), 3);
    assert!(batch.is_batch_complete());
    let pub_out = batch.published_outcomes();
    assert_eq!(pub_out.len(), 3);
    assert_eq!(pub_out[0].canonical_index, 0);
    assert!(matches!(
        pub_out[0].outcome,
        TerminalOutcome::OutcomeUnknown { .. }
    ));
    assert_eq!(pub_out[1].canonical_index, 2);
    assert!(matches!(pub_out[1].outcome, TerminalOutcome::Denied { .. }));
    assert_eq!(pub_out[2].canonical_index, 3);
    assert!(matches!(
        pub_out[2].outcome,
        TerminalOutcome::Completed { .. }
    ));
    assert!(pub_out[0].logical_call_id.0 < pub_out[1].logical_call_id.0);
    assert!(pub_out[1].logical_call_id.0 < pub_out[2].logical_call_id.0);

    // Late reply to call 0 or call 3 cannot append a second outcome!
    assert_eq!(
        batch.complete_call(0, Digest256::from_u64(1234)),
        Err(KernelError::AlreadyRecorded)
    );
    assert_eq!(batch.published_outcomes().len(), 3);
}

#[test]
fn contribution_lifecycle_acknowledged_not_delivered_and_delivery_unknown() {
    let digest = Digest256::from_u64(0xCAFE_BABE);

    // Path 1: Frozen -> Submitted (delivered_at STILL None!) -> Acknowledged -> CanonicallyAdopted.
    let mut c1 = ContributionRecord::freeze(ContributionId::new(1), digest);
    assert_eq!(c1.delivered_at, None);
    c1.submit(EffectId::new(10)).unwrap();
    assert_eq!(c1.state, ContributionState::Submitted);
    assert_eq!(c1.delivered_at, None);
    assert_eq!(c1.frozen_content_digest, digest);
    c1.acknowledge(1_700_000_000).unwrap();
    assert_eq!(c1.delivered_at, Some(1_700_000_000));
    c1.adopt_canonically().unwrap();
    assert_eq!(c1.state, ContributionState::CanonicallyAdopted);
    assert_eq!(c1.delivered_at, Some(1_700_000_000));
    assert_eq!(c1.frozen_content_digest, digest);

    // Path 2: Proven post-commit non-execution -> NotDelivered (delivered_at == None, digest preserved).
    let mut c2 = ContributionRecord::freeze(ContributionId::new(2), digest);
    c2.submit(EffectId::new(11)).unwrap();
    assert_eq!(
        c2.resolve_non_delivery(NonExecutionProof::ProvenNotStarted),
        Ok(ContributionState::NotDelivered)
    );
    assert_eq!(c2.delivered_at, None);
    assert_eq!(c2.frozen_content_digest, digest);

    // Path 3: Crash/disconnect prior to ack -> DeliveryUnknown (delivered_at == None, digest preserved).
    let mut c3 = ContributionRecord::freeze(ContributionId::new(3), digest);
    c3.submit(EffectId::new(12)).unwrap();
    c3.mark_delivery_unknown().unwrap();
    assert_eq!(c3.state, ContributionState::DeliveryUnknown);
    assert_eq!(c3.delivered_at, None);
    assert_eq!(c3.frozen_content_digest, digest);
}

// ---------------------------------------------------------------------------
// 3. Steering Queue Ownership, Continuation Invalidation & FIFO Freeze
// ---------------------------------------------------------------------------

#[test]
fn steering_queue_ownership_continuation_invalidation_and_fifo_freeze() {
    let mut q = SteeringQueue::new();
    let ep1 = ConnectionEpoch::new(1);
    let ep2 = ConnectionEpoch::new(2);
    q.establish_continuation(ep1).unwrap();

    let i0 = q
        .enqueue(QueueKind::Steering, Digest256::from_u64(1))
        .unwrap();
    let i1 = q
        .enqueue(QueueKind::FollowUp, Digest256::from_u64(2))
        .unwrap();
    assert_eq!((i0, i1), (0, 1));

    assert_eq!(q.claim_next_queued(), Ok(0));
    q.submit_active(Some(ep1)).unwrap();
    q.mark_active_uncertain().unwrap();
    assert_eq!(
        q.continuation_status(),
        ContinuationStatus::Invalidated { epoch: ep1 }
    );
    assert_eq!(q.restore_active(), Ok(0));
    assert!(q.is_fifo_frozen());

    // Item 1 MUST NOT leapfrog restored item 0!
    assert_eq!(q.claim_next_queued(), Err(KernelError::FifoOrderFrozen));

    // Reclaim item 0 in FIFO order; stale epoch 1 rejected; fresh epoch 2 accepted!
    assert_eq!(q.reclaim_next_restored(), Ok(0));
    assert!(!q.is_fifo_frozen());
    assert_eq!(
        q.submit_active(Some(ep1)),
        Err(KernelError::ContinuationInvalidated)
    );
    assert_eq!(
        q.establish_continuation(ep1),
        Err(KernelError::ContinuationInvalidated)
    );
    q.establish_continuation(ep2).unwrap();
    q.submit_active(Some(ep2)).unwrap();
    q.accept_active().unwrap();
    assert_eq!(q.record_active(), Ok(0));

    // Now item 1 runs cleanly.
    assert_eq!(q.claim_next_queued(), Ok(1));
    q.submit_active(None).unwrap();
    q.accept_active().unwrap();
    assert_eq!(q.record_active(), Ok(1));
    assert_eq!(q.items()[0].state, QueueItemState::Recorded);
    assert_eq!(q.items()[1].state, QueueItemState::Recorded);
}

// ---------------------------------------------------------------------------
// 4. Compact Frontier Scheduler Equivalence & Conditional Progress (B2)
// ---------------------------------------------------------------------------

#[test]
fn frontier_scheduler_matches_pairwise_spec_and_b2_progress() {
    let classes = [
        SchedulingClass::Read,
        SchedulingClass::Read,
        SchedulingClass::Exec,
        SchedulingClass::Exec,
        SchedulingClass::Read,
        SchedulingClass::Write,
        SchedulingClass::Read,
    ];
    let mut sched = FrontierScheduler::new();
    for (idx, &cls) in classes.iter().enumerate() {
        sched
            .enqueue(LogicalCallId::new((idx + 1) as u64), cls)
            .unwrap();
    }

    // Helper: brute-force pairwise eligibility check matching RFC-0001 spec.
    let brute_eligible = |s: &FrontierScheduler, i: usize| -> bool {
        let ops = s.ops();
        if ops[i].status != OpStatus::Pending {
            return false;
        }
        (0..i).all(|j| {
            ops[j].status == OpStatus::Done || !effect_waits_for_exec(ops[i].class, ops[j].class)
        })
    };

    // Initially: 0(Read), 1(Read), 2(Exec), 3(Exec) are ALL eligible; 4(Read) blocked by Exec; 5(Write) & 6(Read) blocked!
    for i in 0..classes.len() {
        assert_eq!(sched.is_eligible(i), brute_eligible(&sched, i));
    }
    assert!(sched.is_eligible(0));
    assert!(sched.is_eligible(1));
    assert!(sched.is_eligible(2));
    assert!(sched.is_eligible(3));
    assert!(!sched.is_eligible(4));
    assert!(!sched.is_eligible(5));
    assert!(!sched.is_eligible(6));

    // Launch 0, 1, 2, 3 concurrently and complete them out of order.
    for i in [0, 1, 2, 3] {
        sched.start_op(i).unwrap();
    }
    assert_eq!(
        sched.classify_progress(),
        ProgressClassification::HasRunning { idx: 0 }
    );
    for i in [3, 2, 1, 0] {
        sched.complete_op(i).unwrap();
        for k in 0..classes.len() {
            assert_eq!(sched.is_eligible(k), brute_eligible(&sched, k));
        }
    }

    // Now 4(Read) is eligible; mark ExternalBlocked and verify B2 classification.
    assert_eq!(
        sched.classify_progress(),
        ProgressClassification::HasEligible { idx: 4 }
    );
    sched.mark_external_blocked(4).unwrap();
    assert_eq!(
        sched.classify_progress(),
        ProgressClassification::ExternalDependencyBlocked { idx: 4 }
    );
    sched.unblock_external(4).unwrap();
    sched.start_op(4).unwrap();
    sched.complete_op(4).unwrap();

    // Now 5(Write) is eligible; 6(Read) waits for 5(Write).
    assert!(sched.is_eligible(5));
    assert!(!sched.is_eligible(6));
    sched.start_op(5).unwrap();
    sched.complete_op(5).unwrap();

    assert!(sched.is_eligible(6));
    sched.start_op(6).unwrap();
    sched.complete_op(6).unwrap();
    assert_eq!(sched.classify_progress(), ProgressClassification::AllDone);
}

// ---------------------------------------------------------------------------
// 5. Authority: Intersection, Non-Amplification, Precedence, TOCTOU, Secret Projection
// ---------------------------------------------------------------------------

#[test]
fn authority_intersection_non_amplification_precedence_toctou_and_secrets() {
    let mut read_delegate_flags = CapFlags::empty();
    read_delegate_flags.fs_read = true;
    read_delegate_flags.delegate = true;
    assert_eq!(
        CapFlags::from_bitmask(read_delegate_flags.to_bitmask()),
        read_delegate_flags
    );

    let parent = CapabilitySet {
        flags: read_delegate_flags,
        resource_scope: ResourceScope::Single(42),
        secret_scope: ResourceScope::Empty,
    };

    // Scenario 6: Child requesting broader permissions (fs_write or wrong resource_scope) MUST be denied!
    let mut broader_flags = read_delegate_flags;
    broader_flags.fs_write = true;
    let broader_child = CapabilitySet {
        flags: broader_flags,
        resource_scope: ResourceScope::Single(42),
        secret_scope: ResourceScope::Empty,
    };
    assert_eq!(
        delegate_capabilities(&parent, &broader_child),
        Err(KernelError::AuthorityAmplification)
    );

    let wrong_scope_child = CapabilitySet {
        flags: read_delegate_flags,
        resource_scope: ResourceScope::Single(99),
        secret_scope: ResourceScope::Empty,
    };
    assert_eq!(
        delegate_capabilities(&parent, &wrong_scope_child),
        Err(KernelError::AuthorityAmplification)
    );

    // Strict attenuation stripping `delegate` succeeds and produces strict subset!
    let mut strip_del = CapFlags::empty();
    strip_del.delegate = true;
    let child = delegate_strict_attenuate(&parent, &strip_del).unwrap();
    assert!(child.strict_subset_of(&parent));
    assert!(!child.flags.delegate);
    // Child without Delegate cannot further delegate.
    assert_eq!(
        delegate_capabilities(&child, &child),
        Err(KernelError::DelegationDenied)
    );

    // 6-layer intersection + policy precedence (hard denials > RestrictedFolder > Yolo).
    let layers = AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: parent,
        module: CapabilitySet::unbounded(),
        session: parent,
        parent,
        invocation: child,
    };
    assert_eq!(admit_capability(&layers, &child), Ok(child));
    assert_eq!(
        admit_capability(&layers, &broader_child),
        Err(KernelError::CapabilityDenied)
    );

    assert_eq!(
        evaluate_policy(&PolicyEvalInput {
            layers,
            requested: child,
            tool_deny: true,
            user_deny: false,
            restricted_folder: true,
            requires_prompt: false,
            approval_mode: ApprovalMode::Yolo,
        }),
        PolicyDecision::Deny {
            reason: DenyReason::ToolDeny
        }
    );
    assert_eq!(
        evaluate_policy(&PolicyEvalInput {
            layers,
            requested: child,
            tool_deny: false,
            user_deny: true,
            restricted_folder: true,
            requires_prompt: false,
            approval_mode: ApprovalMode::Yolo,
        }),
        PolicyDecision::Deny {
            reason: DenyReason::UserDeny
        }
    );
    assert_eq!(
        evaluate_policy(&PolicyEvalInput {
            layers,
            requested: child,
            tool_deny: false,
            user_deny: false,
            restricted_folder: true,
            requires_prompt: false,
            approval_mode: ApprovalMode::Yolo,
        }),
        PolicyDecision::Prompt {
            cacheable: false,
            extension_answerable: false,
        }
    );

    // Scenarios 5 & 10: TOCTOU-free ApprovalBinding (arg mutation & stale lease_epoch).
    let ctx = ApprovalContext {
        module_digest_id: Digest256::from_u64(1),
        tool_id: ToolId::new(7),
        finalized_op_digest: Digest256::from_u64(555),
        resolved_resource_id: ResourceId::new(42),
        invocation_id: InvocationId::new(9),
        session_id: SessionId::new(3),
        branch_id: BranchId::new(1),
        lease_epoch: LeaseEpoch::new(10),
        policy_epoch: PolicyEpoch::new(2),
        capability_epoch: CapabilityEpoch::new(4),
    };
    // Untrusted frontend extension cannot mint approvals!
    assert_eq!(
        ApprovalBinding::mint(ApprovalChannel::FrontendExtension, ctx).err(),
        Some(KernelError::UntrustedApprovalChannel)
    );
    let binding = ApprovalBinding::mint(ApprovalChannel::TrustedApprovalUi, ctx).unwrap();
    assert_eq!(binding.revalidate(&ctx), Ok(()));

    // Scenario 5: Middleware mutating arguments changes finalized_op_digest -> ApprovalInvalidated!
    let mut mutated_args = ctx;
    mutated_args.finalized_op_digest = Digest256::from_u64(556);
    assert_eq!(
        binding.revalidate(&mutated_args),
        Err(KernelError::ApprovalInvalidated)
    );

    // Scenario 10: Stale lease_epoch at broker dispatch revalidation -> ApprovalInvalidated!
    let mut stale_lease = ctx;
    stale_lease.lease_epoch = LeaseEpoch::new(11);
    assert_eq!(
        binding.revalidate(&stale_lease),
        Err(KernelError::ApprovalInvalidated)
    );

    // Public event projection strips secrets and unauthorized secret handles.
    let internal = InternalEvent {
        session_id: SessionId::new(1),
        turn_id: TurnId::new(1),
        effect_id: EffectId::new(1),
        kind: PublicEventKind::ToolCompleted,
        public_payload_digest: Digest256::from_u64(123),
        raw_secret_material_present: true,
        secret_handle: Some(SecretHandleId::new(777)),
    };
    let unpriv = project_unprivileged_public_event(&internal);
    assert!(unpriv.secret_redacted);
    assert_eq!(unpriv.authorized_secret_handle, None);

    let mut sec_flags = CapFlags::empty();
    sec_flags.secret_use = true;
    let authorized_viewer = CapabilitySet {
        flags: sec_flags,
        resource_scope: ResourceScope::Empty,
        secret_scope: ResourceScope::Single(777),
    };
    let auth_ev = project_public_event(&internal, &authorized_viewer);
    assert_eq!(
        auth_ev.authorized_secret_handle,
        Some(SecretHandleId::new(777))
    );
    assert!(auth_ev.secret_redacted); // raw secret material was still stripped!
}

// ---------------------------------------------------------------------------
// 6. Session Arena DAG, Fencing CAS, and Widened Integer Compaction Bounds
// ---------------------------------------------------------------------------

#[test]
fn session_arena_acyclicity_fenced_cas_and_compaction() {
    let mut arena = SessionArena::new(Revision::new(0));
    let lease = LeaseState {
        holder: WriterId::new(1),
        epoch: LeaseEpoch::new(5),
        is_valid: true,
    };
    let branch = BranchId::new(1);

    // Stale lease epoch rejected (Scenario 10).
    let stale_guard = FencedWriteGuard {
        expected_rev: Revision::new(0),
        writer_id: WriterId::new(1),
        expected_epoch: LeaseEpoch::new(4),
    };
    assert_eq!(
        check_fenced_cas(Revision::new(0), &lease, MoveState::Active, &stale_guard),
        Err(KernelError::StaleLeaseFence)
    );
    // PreparingMove blocks mutation.
    let ok_guard = FencedWriteGuard {
        expected_rev: Revision::new(0),
        writer_id: WriterId::new(1),
        expected_epoch: LeaseEpoch::new(5),
    };
    assert_eq!(
        check_fenced_cas(
            Revision::new(0),
            &lease,
            MoveState::PreparingMove,
            &ok_guard
        ),
        Err(KernelError::SessionMoveBlocksMutation)
    );

    // Invalid parent >= len rejected.
    assert_eq!(
        arena.append_fenced(
            Some(0),
            branch,
            EntryKind::UserTurn,
            Digest256::from_u64(1),
            10,
            0,
            false,
            &lease,
            MoveState::Active,
            &ok_guard,
        ),
        Err(KernelError::InvalidParentIndex)
    );

    // Append root (protected, cost 20), atomic exchange group 7 (entries 1 & 2, cost 40+40), entry 3 (cost 30).
    let idx0 = arena
        .append_fenced(
            None,
            branch,
            EntryKind::Root,
            Digest256::from_u64(1),
            20,
            0,
            true,
            &lease,
            MoveState::Active,
            &FencedWriteGuard {
                expected_rev: Revision::new(0),
                writer_id: WriterId::new(1),
                expected_epoch: LeaseEpoch::new(5),
            },
        )
        .unwrap();
    let idx1 = arena
        .append_fenced(
            Some(idx0),
            branch,
            EntryKind::UserTurn,
            Digest256::from_u64(2),
            40,
            7,
            false,
            &lease,
            MoveState::Active,
            &FencedWriteGuard {
                expected_rev: Revision::new(1),
                writer_id: WriterId::new(1),
                expected_epoch: LeaseEpoch::new(5),
            },
        )
        .unwrap();
    let idx2 = arena
        .append_fenced(
            Some(idx1),
            branch,
            EntryKind::ToolExchange,
            Digest256::from_u64(3),
            40,
            7, // same atomic group as idx1!
            false,
            &lease,
            MoveState::Active,
            &FencedWriteGuard {
                expected_rev: Revision::new(2),
                writer_id: WriterId::new(1),
                expected_epoch: LeaseEpoch::new(5),
            },
        )
        .unwrap();
    let idx3 = arena
        .append_fenced(
            Some(idx2),
            branch,
            EntryKind::AssistantTurn,
            Digest256::from_u64(4),
            30,
            8,
            false,
            &lease,
            MoveState::Active,
            &FencedWriteGuard {
                expected_rev: Revision::new(3),
                writer_id: WriterId::new(1),
                expected_epoch: LeaseEpoch::new(5),
            },
        )
        .unwrap();
    assert_eq!(
        arena.walk_branch_oldest_first(idx3).unwrap(),
        vec![0, 1, 2, 3]
    );

    // Stale source revision rejected!
    assert_eq!(
        plan_compaction(&arena, idx3, Revision::new(3), 100, 10).err(),
        Some(KernelError::StaleSourceRevision)
    );

    // Budget limit = 100 -> 80% = 80.
    // cut_idx = 2 splits atomic group 7 so it MUST be skipped; cut_idx = 3 compacts [1, 2]
    // keeping protected [0] (cost 20) + [3] (cost 30) + summary (10) = 60 <= 80!
    let plan = plan_compaction(&arena, idx3, Revision::new(4), 100, 10).unwrap();
    assert_eq!(plan.cut_idx, 3);
    assert_eq!(plan.retained_indices, vec![0, 3]);
    assert_eq!(plan.retained_cost, 60);
    assert!(5u128 * (plan.retained_cost as u128) <= 4u128 * (plan.context_limit as u128));

    // Infeasible budget returns CompactionBudgetInfeasible (protected root alone costs 20 > 80% of 20 = 16).
    assert_eq!(
        plan_compaction(&arena, idx3, Revision::new(4), 20, 5).err(),
        Some(KernelError::CompactionBudgetInfeasible)
    );
}

// ---------------------------------------------------------------------------
// 7. Retry Controller Lexicographic Termination & Exhaustion
// ---------------------------------------------------------------------------

#[test]
fn retry_controller_strict_lex_decrease_and_exhaustion() {
    assert_eq!(
        RetryController::new(vec![], 2).err(),
        Some(KernelError::EmptyCandidateUniverse)
    );

    let mut ctrl =
        RetryController::new(vec![CandidateId::new(10), CandidateId::new(20)], 1).unwrap();

    // Round 1: budget=1, unattempted=2 -> (1,1) -> (1,0)
    assert_eq!(ctrl.try_next_candidate(), Ok(CandidateId::new(10)));
    assert_eq!(
        (ctrl.remaining_budget(), ctrl.remaining_unattempted()),
        (1, 1)
    );
    assert_eq!(ctrl.try_next_candidate(), Ok(CandidateId::new(20)));
    assert_eq!(
        (ctrl.remaining_budget(), ctrl.remaining_unattempted()),
        (1, 0)
    );

    // Start round 2: budget=0, unattempted=1
    assert_eq!(
        ctrl.start_next_round_with_budget(),
        Ok(CandidateId::new(10))
    );
    assert_eq!(
        (ctrl.remaining_budget(), ctrl.remaining_unattempted()),
        (0, 1)
    );

    // Remaining candidate in final round: (0, 0)
    assert_eq!(ctrl.try_next_candidate(), Ok(CandidateId::new(20)));
    assert_eq!(
        (ctrl.remaining_budget(), ctrl.remaining_unattempted()),
        (0, 0)
    );

    // Exhausted!
    assert_eq!(
        ctrl.try_next_candidate(),
        Err(KernelError::RetryBudgetExhausted)
    );
    assert_eq!(ctrl.status(), RetryStatus::Exhausted);
    assert_eq!(
        ctrl.retry_current_with_budget(),
        Err(KernelError::RetryBudgetExhausted)
    );
}

// ---------------------------------------------------------------------------
// 8. Execute Verified Proof Witness Traces in Standard Rust Runtime
// ---------------------------------------------------------------------------

#[test]
fn execute_verified_proof_witnesses_in_runtime() {
    let call = oms_kernel::proof::turn::verified_single_call_end_to_end_trace().unwrap();
    assert_eq!(call.state, EffectState::Recorded);

    let (c_ack, c_not, c_unk) = oms_kernel::proof::turn::verified_contribution_lifecycle_trace();
    assert_eq!(c_ack.state, ContributionState::CanonicallyAdopted);
    assert_eq!(c_not.state, ContributionState::NotDelivered);
    assert_eq!(c_unk.state, ContributionState::DeliveryUnknown);

    let q1 = oms_kernel::proof::queue::verified_queue_happy_path_trace().unwrap();
    assert_eq!(q1.len(), 1);

    let q2 = oms_kernel::proof::queue::verified_queue_uncertain_and_fifo_freeze_trace().unwrap();
    assert!(q2.is_fifo_frozen());

    let sched = oms_kernel::proof::schedule::verified_scheduler_trace();
    assert_eq!(sched.classify_progress(), ProgressClassification::AllDone);

    let arena = oms_kernel::proof::session::verified_session_arena_trace().unwrap();
    assert_eq!(arena.len(), 3);

    let plan = oms_kernel::proof::traces::verified_compaction_success_trace().unwrap();
    assert_eq!(plan.retained_indices, vec![0, 2]);

    let batch = oms_kernel::proof::traces::verified_batch_reverse_order_trace().unwrap();
    let published: Vec<usize> = batch
        .published_outcomes()
        .iter()
        .map(|outcome| outcome.canonical_index)
        .collect();
    assert_eq!(published, vec![0, 1]);

    let retry = oms_kernel::proof::retry::verified_retry_controller_trace().unwrap();
    assert_eq!(retry.status(), RetryStatus::Exhausted);
}

#[test]
fn ghost_state_is_erased_from_production_builds() {
    // The ghost list of allocated IDs must leave only the `u64` counter.
    assert_eq!(size_of::<CheckedIdCounter>(), size_of::<u64>());
    assert_eq!(size_of::<LogicalCallIdAllocator>(), size_of::<u64>());
}
