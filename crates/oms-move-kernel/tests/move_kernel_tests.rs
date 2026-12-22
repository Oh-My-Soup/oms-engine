use oms_move_kernel::{
    CoordinatorDecision, DestNodeState, LeaseEpoch, Move2pcMachine, MoveKernelError, MoveTxId,
    NodeId, NodeMoveMode, PayloadDigest256, SessionRev, SourceNodeState, WriterId, init_move,
    proof::invariants::{
        MoveTransitionStep, theorem_1_init_establishes_inv_and_mutual_exclusion,
        theorem_1_step_preserves_inv_and_mutual_exclusion,
        verified_theorem_3_monotonic_fencing_commit_dest,
        verified_theorem_3_monotonic_fencing_decide_and_abort,
        verified_theorem_3_monotonic_fencing_prepare_source,
        verified_theorem_4_idempotency_commit_dest,
        verified_theorem_4_idempotency_decide_and_abort,
        verified_theorem_4_idempotency_decide_commit,
        verified_theorem_4_idempotency_finalize_source_moved_out,
        verified_theorem_4_idempotency_prepare_dest, verified_theorem_4_idempotency_prepare_source,
        verified_theorem_5_non_vacuity_complete_2pc_move,
        verified_theorem_5_non_vacuity_conservative_2pc_abort,
    },
    validate_fenced_write_on_node,
};

fn sample_digest(seed: u8) -> PayloadDigest256 {
    let mut bytes = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        bytes[i] = seed.wrapping_add((i as u8).wrapping_mul(17));
        i += 1;
    }
    PayloadDigest256::new(bytes)
}

fn assert_no_split_brain(m: &Move2pcMachine) {
    assert!(m.check_inv(), "machine invariant must hold: {m:?}");
    assert!(
        !(m.source.mode.permits_mutation() && m.dest.mode.permits_mutation()),
        "split-brain detected: both source and dest permit mutation: {m:?}"
    );
    assert!(
        !(m.source.lease_valid && m.dest.lease_valid),
        "dual valid leases detected: {m:?}"
    );
}

#[test]
fn test_checked_u64_wrappers_and_counter_overflow() {
    assert_eq!(MoveTxId::new(1).checked_next(), Ok(MoveTxId::new(2)));
    assert_eq!(
        MoveTxId::new(u64::MAX).checked_next(),
        Err(MoveKernelError::CounterOverflow)
    );
    assert_eq!(NodeId::new(7).as_u64(), 7);
    assert_eq!(NodeId::new(7).checked_next(), Ok(NodeId::new(8)));
    assert_eq!(
        NodeId::new(u64::MAX).checked_next(),
        Err(MoveKernelError::CounterOverflow)
    );
    assert_eq!(SessionRev::new(0).checked_next(), Ok(SessionRev::new(1)));
    assert_eq!(
        SessionRev::new(u64::MAX).checked_next(),
        Err(MoveKernelError::CounterOverflow)
    );
    assert_eq!(
        LeaseEpoch::new(u64::MAX - 1).checked_next(),
        Ok(LeaseEpoch::new(u64::MAX))
    );
    assert_eq!(
        LeaseEpoch::new(u64::MAX).checked_next(),
        Err(MoveKernelError::CounterOverflow)
    );
    assert_eq!(WriterId::new(41).checked_next(), Ok(WriterId::new(42)));
    assert_eq!(
        WriterId::new(u64::MAX).checked_next(),
        Err(MoveKernelError::CounterOverflow)
    );

    let d1 = sample_digest(0x11);
    let d2 = sample_digest(0x11);
    assert_eq!(d1, d2);
    assert_eq!(d1.as_bytes(), &d2.0);
    assert_eq!(PayloadDigest256::zero(), PayloadDigest256::from_fill(0));
    for pos in 0..32 {
        let mut flipped = d1.0;
        flipped[pos] ^= 0x01;
        assert_ne!(d1, PayloadDigest256::new(flipped));
    }
}

#[test]
fn test_node_move_mode_permits_mutation_strictly_active_only() {
    assert!(NodeMoveMode::Active.permits_mutation());
    assert!(!NodeMoveMode::PreparingMove.permits_mutation());
    assert!(!NodeMoveMode::MovedOut.permits_mutation());
    assert!(!NodeMoveMode::Unallocated.permits_mutation());
    assert!(!NodeMoveMode::PreparedInbound.permits_mutation());
    assert!(!NodeMoveMode::AbortedInbound.permits_mutation());
}

#[test]
fn test_init_move_validation_rejects_invalid_inputs() {
    let digest = sample_digest(0x33);
    let active_src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(12),
        digest,
        WriterId::new(5),
        LeaseEpoch::new(2),
    );

    // Zero tx_id rejected
    assert_eq!(
        init_move(
            MoveTxId::new(0),
            active_src,
            NodeId::new(2),
            LeaseEpoch::new(0)
        ),
        Err(MoveKernelError::TxMismatch)
    );

    // Identical source and destination nodes rejected
    assert_eq!(
        init_move(
            MoveTxId::new(1),
            active_src,
            NodeId::new(1),
            LeaseEpoch::new(0)
        ),
        Err(MoveKernelError::DistinctNodesRequired)
    );

    // Non-Active source modes rejected
    for non_active in [
        NodeMoveMode::PreparingMove,
        NodeMoveMode::MovedOut,
        NodeMoveMode::Unallocated,
        NodeMoveMode::PreparedInbound,
        NodeMoveMode::AbortedInbound,
    ] {
        let mut bad_src = active_src;
        bad_src.mode = non_active;
        bad_src.lease_valid = false;
        assert_eq!(
            init_move(
                MoveTxId::new(1),
                bad_src,
                NodeId::new(2),
                LeaseEpoch::new(0)
            ),
            Err(MoveKernelError::SourceNotActive)
        );
    }

    // Active source with existing active_tx rejected
    let mut locked_src = active_src;
    locked_src.active_tx = Some(MoveTxId::new(99));
    assert_eq!(
        init_move(
            MoveTxId::new(1),
            locked_src,
            NodeId::new(2),
            LeaseEpoch::new(0)
        ),
        Err(MoveKernelError::TxMismatch)
    );
}

#[test]
fn test_happy_path_2pc_move_end_to_end_and_multi_hop_chaining() {
    let digest = sample_digest(0x7A);
    let src_writer = WriterId::new(101);
    let dst_writer = WriterId::new(202);
    let hop3_writer = WriterId::new(303);

    let src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(55),
        digest,
        src_writer,
        LeaseEpoch::new(10),
    );

    let mut m = theorem_1_init_establishes_inv_and_mutual_exclusion(
        MoveTxId::new(1001),
        src,
        NodeId::new(2),
        LeaseEpoch::new(30),
    )
    .expect("init_move must succeed");
    assert_no_split_brain(&m);
    assert_eq!(m.decision, CoordinatorDecision::Pending);
    assert_eq!(m.source.mode, NodeMoveMode::Active);
    assert_eq!(m.dest.mode, NodeMoveMode::Unallocated);

    let src_prep_ep = verified_theorem_3_monotonic_fencing_prepare_source(&mut m)
        .expect("prepare_source must succeed");
    assert_eq!(src_prep_ep, LeaseEpoch::new(11));
    assert_no_split_brain(&m);
    assert_eq!(m.source.mode, NodeMoveMode::PreparingMove);
    assert!(!m.source.lease_valid);
    assert_eq!(m.source.active_tx, Some(MoveTxId::new(1001)));
    assert_eq!(m.source.target_dest, Some(NodeId::new(2)));

    let dst_prep_ep = m
        .prepare_dest(SessionRev::new(55), digest)
        .expect("prepare_dest must succeed");
    assert_eq!(dst_prep_ep, LeaseEpoch::new(31));
    assert_no_split_brain(&m);
    assert_eq!(m.dest.mode, NodeMoveMode::PreparedInbound);
    assert!(!m.dest.lease_valid);
    assert!(!m.dest.mode.permits_mutation());

    m.decide_commit(dst_writer)
        .expect("decide_commit must succeed");
    assert_no_split_brain(&m);
    assert_eq!(m.decision, CoordinatorDecision::Commit);

    let dst_commit_ep = verified_theorem_3_monotonic_fencing_commit_dest(&mut m, dst_writer)
        .expect("commit_dest must succeed");
    assert_eq!(dst_commit_ep, LeaseEpoch::new(32));
    assert_no_split_brain(&m);
    assert_eq!(m.dest.mode, NodeMoveMode::Active);
    assert!(m.dest.lease_valid);
    assert_eq!(m.dest.lease_holder, dst_writer);
    assert_eq!(m.dest.rev, SessionRev::new(55));
    assert_eq!(m.dest.snapshot_digest, digest);
    assert!(!m.source.mode.permits_mutation());

    m.finalize_source_moved_out()
        .expect("finalize_source_moved_out must succeed");
    assert_no_split_brain(&m);
    assert_eq!(m.source.mode, NodeMoveMode::MovedOut);
    assert!(!m.source.lease_valid);
    assert_eq!(m.dest.mode, NodeMoveMode::Active);

    // Promote Node 2 into SourceNodeState and chain a second 2PC move Node 2 -> Node 3
    let hop2_src = m
        .dest
        .into_active_source()
        .expect("committed destination must promote cleanly to active source");
    let mut m2 = init_move(
        MoveTxId::new(1002),
        hop2_src,
        NodeId::new(3),
        LeaseEpoch::new(0),
    )
    .expect("second hop init_move must succeed");
    assert_eq!(
        theorem_1_step_preserves_inv_and_mutual_exclusion(
            &mut m2,
            MoveTransitionStep::PrepareSource,
        ),
        Ok(())
    );
    assert_eq!(
        theorem_1_step_preserves_inv_and_mutual_exclusion(
            &mut m2,
            MoveTransitionStep::PrepareDest {
                staged_rev: SessionRev::new(55),
                staged_digest: digest,
            },
        ),
        Ok(())
    );
    assert_eq!(
        theorem_1_step_preserves_inv_and_mutual_exclusion(
            &mut m2,
            MoveTransitionStep::DecideCommit {
                new_dest_writer: hop3_writer,
            },
        ),
        Ok(())
    );
    assert_eq!(
        theorem_1_step_preserves_inv_and_mutual_exclusion(
            &mut m2,
            MoveTransitionStep::CommitDest {
                new_dest_writer: hop3_writer,
            },
        ),
        Ok(())
    );
    assert_eq!(
        theorem_1_step_preserves_inv_and_mutual_exclusion(
            &mut m2,
            MoveTransitionStep::FinalizeSourceMovedOut,
        ),
        Ok(())
    );
    assert_no_split_brain(&m2);
    assert_eq!(m2.source.mode, NodeMoveMode::MovedOut);
    assert_eq!(m2.dest.mode, NodeMoveMode::Active);
    assert_eq!(m2.dest.rev, SessionRev::new(55));
    assert_eq!(m2.dest.snapshot_digest, digest);
}

#[test]
fn test_duplicate_idempotent_retries_at_every_stage() {
    let digest = sample_digest(0x42);
    let src_writer = WriterId::new(1);
    let dst_writer = WriterId::new(2);
    let src = SourceNodeState::new_active(
        NodeId::new(10),
        SessionRev::new(99),
        digest,
        src_writer,
        LeaseEpoch::new(4),
    );

    let mut m = init_move(MoveTxId::new(77), src, NodeId::new(20), LeaseEpoch::new(8)).unwrap();

    // Stage 1: prepare_source idempotency (via verified theorem helper + extra retry)
    let ep_s = verified_theorem_4_idempotency_prepare_source(&mut m).unwrap();
    assert_eq!(ep_s, LeaseEpoch::new(5));
    let snap_s = m;
    assert_eq!(m.prepare_source(), Ok(LeaseEpoch::new(5)));
    assert_eq!(m, snap_s);

    // Stage 2: prepare_dest idempotency
    let ep_d =
        verified_theorem_4_idempotency_prepare_dest(&mut m, SessionRev::new(99), digest).unwrap();
    assert_eq!(ep_d, LeaseEpoch::new(9));
    let snap_d = m;
    assert_eq!(
        m.prepare_dest(SessionRev::new(99), digest),
        Ok(LeaseEpoch::new(9))
    );
    assert_eq!(m, snap_d);
    // Retrying prepare_source after prepare_dest is also idempotent
    assert_eq!(m.prepare_source(), Ok(LeaseEpoch::new(5)));
    assert_eq!(m, snap_d);

    // Stage 3: decide_commit idempotency
    verified_theorem_4_idempotency_decide_commit(&mut m, dst_writer).unwrap();
    let snap_dc = m;
    assert_eq!(m.decide_commit(dst_writer), Ok(()));
    assert_eq!(m, snap_dc);

    // Stage 4: commit_dest idempotency
    let ep_cd = verified_theorem_4_idempotency_commit_dest(&mut m, dst_writer).unwrap();
    assert_eq!(ep_cd, LeaseEpoch::new(10));
    let snap_cd = m;
    assert_eq!(m.commit_dest(dst_writer), Ok(LeaseEpoch::new(10)));
    assert_eq!(m, snap_cd);
    // Delayed decide_commit retry after commit_dest is also idempotent
    assert_eq!(m.decide_commit(dst_writer), Ok(()));
    assert_eq!(m, snap_cd);

    // Stage 5: finalize_source_moved_out idempotency
    verified_theorem_4_idempotency_finalize_source_moved_out(&mut m).unwrap();
    let snap_fin = m;
    assert_eq!(m.finalize_source_moved_out(), Ok(()));
    assert_eq!(m, snap_fin);
    // Delayed commit_dest retry after finalize_source_moved_out is also idempotent
    assert_eq!(m.commit_dest(dst_writer), Ok(LeaseEpoch::new(10)));
    assert_eq!(m, snap_fin);
}

#[test]
fn test_stale_writer_fencing_during_preparing_move_and_after_moved_out() {
    let digest = sample_digest(0x9E);
    let src_writer = WriterId::new(7);
    let dst_writer = WriterId::new(8);
    let rogue_writer = WriterId::new(9);

    let src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(20),
        digest,
        src_writer,
        LeaseEpoch::new(3),
    );
    let mut m = init_move(MoveTxId::new(50), src, NodeId::new(2), LeaseEpoch::new(10)).unwrap();

    // Before prepare_source: fenced write succeeds for active source writer, fails for stale/wrong inputs
    assert_eq!(
        validate_fenced_write_on_node(
            m.source.mode,
            m.source.rev,
            m.source.lease_holder,
            m.source.lease_epoch,
            m.source.lease_valid,
            SessionRev::new(20),
            src_writer,
            LeaseEpoch::new(3),
        ),
        Ok(SessionRev::new(21))
    );
    assert_eq!(
        m.source
            .validate_fenced_write(SessionRev::new(20), rogue_writer, LeaseEpoch::new(3)),
        Err(MoveKernelError::StaleSourceFence)
    );
    assert_eq!(
        m.source
            .validate_fenced_write(SessionRev::new(20), src_writer, LeaseEpoch::new(2)),
        Err(MoveKernelError::StaleSourceFence)
    );
    assert_eq!(
        m.source
            .validate_fenced_write(SessionRev::new(19), src_writer, LeaseEpoch::new(3)),
        Err(MoveKernelError::RevisionMismatch)
    );

    // During PreparingMove: source blocks all mutations regardless of epoch/writer
    let prep_src_epoch = m.prepare_source().unwrap();
    assert_eq!(prep_src_epoch, LeaseEpoch::new(4));
    assert_eq!(
        m.source
            .validate_fenced_write(SessionRev::new(20), src_writer, LeaseEpoch::new(3)),
        Err(MoveKernelError::SplitBrainBlocked)
    );
    assert_eq!(
        m.source
            .validate_fenced_write(SessionRev::new(20), src_writer, prep_src_epoch),
        Err(MoveKernelError::SplitBrainBlocked)
    );

    // During PreparedInbound: destination also blocks all mutations
    let prep_dst_epoch = m.prepare_dest(SessionRev::new(20), digest).unwrap();
    assert_eq!(
        m.dest
            .validate_fenced_write(SessionRev::new(20), dst_writer, prep_dst_epoch),
        Err(MoveKernelError::SplitBrainBlocked)
    );

    // Commit destination: destination admits writes ONLY with bumped epoch, dst_writer, and rev 20
    m.decide_commit(dst_writer).unwrap();
    let commit_dst_epoch = m.commit_dest(dst_writer).unwrap();
    assert_eq!(commit_dst_epoch, LeaseEpoch::new(12));
    assert_eq!(
        m.dest
            .validate_fenced_write(SessionRev::new(20), dst_writer, prep_dst_epoch),
        Err(MoveKernelError::StaleDestFence)
    );
    assert_eq!(
        m.dest
            .validate_fenced_write(SessionRev::new(20), rogue_writer, commit_dst_epoch),
        Err(MoveKernelError::StaleDestFence)
    );
    assert_eq!(
        m.dest
            .validate_fenced_write(SessionRev::new(19), dst_writer, commit_dst_epoch),
        Err(MoveKernelError::RevisionMismatch)
    );
    assert_eq!(
        m.dest
            .validate_fenced_write(SessionRev::new(20), dst_writer, commit_dst_epoch),
        Ok(SessionRev::new(21))
    );

    // After MovedOut: source permanently rejects writes
    m.finalize_source_moved_out().unwrap();
    assert_eq!(
        validate_fenced_write_on_node(
            m.source.mode,
            m.source.rev,
            m.source.lease_holder,
            m.source.lease_epoch,
            m.source.lease_valid,
            SessionRev::new(20),
            src_writer,
            prep_src_epoch,
        ),
        Err(MoveKernelError::SplitBrainBlocked)
    );
}

#[test]
fn test_split_brain_and_out_of_order_phase_rejections() {
    let digest = sample_digest(0x55);
    let wrong_digest = sample_digest(0x56);
    let src_writer = WriterId::new(1);
    let dst_writer = WriterId::new(2);

    let src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(10),
        digest,
        src_writer,
        LeaseEpoch::new(1),
    );
    let mut m = init_move(MoveTxId::new(88), src, NodeId::new(2), LeaseEpoch::new(1)).unwrap();
    let initial = m;

    // Out-of-order calls before prepare_source must fail without mutating state
    assert_eq!(
        m.prepare_dest(SessionRev::new(10), digest),
        Err(MoveKernelError::InvalidPhaseTransition)
    );
    assert_eq!(
        m.decide_commit(dst_writer),
        Err(MoveKernelError::InvalidPhaseTransition)
    );
    assert_eq!(
        m.commit_dest(dst_writer),
        Err(MoveKernelError::InvalidPhaseTransition)
    );
    assert_eq!(
        m.finalize_source_moved_out(),
        Err(MoveKernelError::InvalidPhaseTransition)
    );
    assert_eq!(m, initial);

    // After prepare_source, prepare_dest validates revision and digest
    m.prepare_source().unwrap();
    let after_prep_src = m;
    assert_eq!(
        m.prepare_dest(SessionRev::new(11), digest),
        Err(MoveKernelError::RevisionMismatch)
    );
    assert_eq!(
        m.prepare_dest(SessionRev::new(10), wrong_digest),
        Err(MoveKernelError::DigestMismatch)
    );
    assert_eq!(
        m.decide_commit(dst_writer),
        Err(MoveKernelError::InvalidPhaseTransition)
    );
    assert_eq!(m, after_prep_src);

    // After prepare_dest, commit_dest and finalize_source_moved_out still require decide_commit
    m.prepare_dest(SessionRev::new(10), digest).unwrap();
    let after_prep_dst = m;
    assert_eq!(
        m.commit_dest(dst_writer),
        Err(MoveKernelError::InvalidPhaseTransition)
    );
    assert_eq!(
        m.finalize_source_moved_out(),
        Err(MoveKernelError::InvalidPhaseTransition)
    );
    assert_eq!(m, after_prep_dst);

    // After decide_commit, finalize_source_moved_out still requires dest.mode == Active
    m.decide_commit(dst_writer).unwrap();
    assert_eq!(
        m.finalize_source_moved_out(),
        Err(MoveKernelError::InvalidPhaseTransition)
    );

    // Defense-in-depth split-brain check: manually corrupted unverified struct with Active source
    // is still blocked from activating destination by runtime SplitBrainBlocked guard
    let mut forged = Move2pcMachine {
        tx_id: MoveTxId::new(88),
        expected_rev: SessionRev::new(10),
        expected_digest: digest,
        decision: CoordinatorDecision::Commit,
        source: src,
        dest: DestNodeState {
            node_id: NodeId::new(2),
            mode: NodeMoveMode::PreparedInbound,
            rev: SessionRev::new(10),
            snapshot_digest: digest,
            lease_holder: dst_writer,
            lease_epoch: LeaseEpoch::new(2),
            lease_valid: false,
            active_tx: Some(MoveTxId::new(88)),
            source_node: Some(NodeId::new(1)),
        },
    };
    assert!(!forged.check_inv());
    assert_eq!(
        forged.commit_dest(dst_writer),
        Err(MoveKernelError::SplitBrainBlocked)
    );
}

#[test]
fn test_conservative_abort_recovery_before_commit_and_stale_epoch_fencing() {
    let digest = sample_digest(0xC3);
    let old_writer = WriterId::new(10);
    let restored_writer = WriterId::new(11);
    let src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(33),
        digest,
        old_writer,
        LeaseEpoch::new(100),
    );

    // Case A: Abort from Phase 0 (before prepare_source)
    let mut m0 = init_move(MoveTxId::new(301), src, NodeId::new(2), LeaseEpoch::new(0)).unwrap();
    let ep0 = verified_theorem_3_monotonic_fencing_decide_and_abort(
        &mut m0,
        restored_writer,
        old_writer,
        LeaseEpoch::new(100),
    )
    .unwrap();
    assert_eq!(ep0, LeaseEpoch::new(101));
    assert_no_split_brain(&m0);
    assert_eq!(m0.decision, CoordinatorDecision::Abort);
    assert_eq!(m0.source.mode, NodeMoveMode::Active);
    assert_eq!(m0.dest.mode, NodeMoveMode::AbortedInbound);

    // Case B: Abort from Phase 2 (after both prepare_source and prepare_dest) + idempotent retry
    let mut m2 = init_move(MoveTxId::new(302), src, NodeId::new(2), LeaseEpoch::new(0)).unwrap();
    assert_eq!(m2.prepare_source(), Ok(LeaseEpoch::new(101)));
    assert_eq!(
        m2.prepare_dest(SessionRev::new(33), digest),
        Ok(LeaseEpoch::new(1))
    );

    let ep2 = verified_theorem_4_idempotency_decide_and_abort(&mut m2, restored_writer).unwrap();
    assert_eq!(ep2, LeaseEpoch::new(102));
    assert_no_split_brain(&m2);
    assert_eq!(m2.decision, CoordinatorDecision::Abort);
    assert_eq!(m2.source.mode, NodeMoveMode::Active);
    assert!(m2.source.lease_valid);
    assert_eq!(m2.source.lease_holder, restored_writer);
    assert_eq!(m2.source.active_tx, None);
    assert_eq!(m2.source.target_dest, None);
    assert_eq!(m2.dest.mode, NodeMoveMode::AbortedInbound);
    assert!(!m2.dest.lease_valid);

    // Pre-move writer at epoch 100 AND prepare-phase epoch 101 are strictly fenced out
    assert_eq!(
        m2.source
            .validate_fenced_write(SessionRev::new(33), old_writer, LeaseEpoch::new(100)),
        Err(MoveKernelError::StaleSourceFence)
    );
    assert_eq!(
        m2.source
            .validate_fenced_write(SessionRev::new(33), restored_writer, LeaseEpoch::new(101)),
        Err(MoveKernelError::StaleSourceFence)
    );
    // Restored writer at epoch 102 succeeds
    assert_eq!(
        m2.source
            .validate_fenced_write(SessionRev::new(33), restored_writer, LeaseEpoch::new(102)),
        Ok(SessionRev::new(34))
    );
    // AbortedInbound destination rejects mutations
    assert_eq!(
        m2.dest
            .validate_fenced_write(SessionRev::new(33), restored_writer, LeaseEpoch::new(1)),
        Err(MoveKernelError::SplitBrainBlocked)
    );

    // All forward transitions on the aborted machine are permanently rejected
    assert_eq!(
        m2.prepare_source(),
        Err(MoveKernelError::AbortAlreadyDecided)
    );
    assert_eq!(
        m2.prepare_dest(SessionRev::new(33), digest),
        Err(MoveKernelError::AbortAlreadyDecided)
    );
    assert_eq!(
        m2.decide_commit(restored_writer),
        Err(MoveKernelError::AbortAlreadyDecided)
    );
    assert_eq!(
        m2.commit_dest(restored_writer),
        Err(MoveKernelError::AbortAlreadyDecided)
    );
    assert_eq!(
        m2.finalize_source_moved_out(),
        Err(MoveKernelError::AbortAlreadyDecided)
    );

    // Recovered source can cleanly initiate a brand-new move transaction
    let m_next = init_move(
        MoveTxId::new(303),
        m2.source,
        NodeId::new(3),
        LeaseEpoch::new(0),
    )
    .unwrap();
    assert_no_split_brain(&m_next);
}

#[test]
fn test_refusal_to_abort_after_commit_is_decided() {
    let digest = sample_digest(0xEE);
    let src_writer = WriterId::new(1);
    let dst_writer = WriterId::new(2);
    let src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(8),
        digest,
        src_writer,
        LeaseEpoch::new(1),
    );

    let mut m = init_move(MoveTxId::new(400), src, NodeId::new(2), LeaseEpoch::new(1)).unwrap();
    m.prepare_source().unwrap();
    m.prepare_dest(SessionRev::new(8), digest).unwrap();
    m.decide_commit(dst_writer).unwrap();

    // 1. Right after decide_commit (before commit_dest): abort MUST fail
    let snap1 = m;
    assert_eq!(
        m.decide_and_abort(src_writer),
        Err(MoveKernelError::CommitAlreadyDecided)
    );
    assert_eq!(m, snap1);

    // 2. After commit_dest (dest is Active, source is PreparingMove): abort MUST fail
    m.commit_dest(dst_writer).unwrap();
    let snap2 = m;
    assert_eq!(
        m.decide_and_abort(src_writer),
        Err(MoveKernelError::CommitAlreadyDecided)
    );
    assert_eq!(m, snap2);

    // 3. After finalize_source_moved_out (source is MovedOut, dest is Active): abort MUST fail
    m.finalize_source_moved_out().unwrap();
    let snap3 = m;
    assert_eq!(
        m.decide_and_abort(src_writer),
        Err(MoveKernelError::CommitAlreadyDecided)
    );
    assert_eq!(m, snap3);
}

#[test]
fn test_counter_overflow_fail_closed_at_u64_max() {
    let digest = sample_digest(0xF0);
    let w = WriterId::new(1);

    // 1. prepare_source & decide_and_abort overflow when source.lease_epoch == u64::MAX
    let max_epoch_src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(1),
        digest,
        w,
        LeaseEpoch::new(u64::MAX),
    );
    let mut m_src_max = init_move(
        MoveTxId::new(501),
        max_epoch_src,
        NodeId::new(2),
        LeaseEpoch::new(0),
    )
    .unwrap();
    let snap_src_max = m_src_max;
    assert_eq!(
        m_src_max.prepare_source(),
        Err(MoveKernelError::CounterOverflow)
    );
    assert_eq!(m_src_max, snap_src_max);
    assert_eq!(
        m_src_max.decide_and_abort(w),
        Err(MoveKernelError::CounterOverflow)
    );
    assert_eq!(m_src_max, snap_src_max);

    // 2. prepare_dest overflow when initial_dest_epoch == u64::MAX
    let normal_src = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(1),
        digest,
        w,
        LeaseEpoch::new(1),
    );
    let mut m_dst_max = init_move(
        MoveTxId::new(502),
        normal_src,
        NodeId::new(2),
        LeaseEpoch::new(u64::MAX),
    )
    .unwrap();
    m_dst_max.prepare_source().unwrap();
    let snap_dst_max = m_dst_max;
    assert_eq!(
        m_dst_max.prepare_dest(SessionRev::new(1), digest),
        Err(MoveKernelError::CounterOverflow)
    );
    assert_eq!(m_dst_max, snap_dst_max);

    // 3. commit_dest overflow when dest.lease_epoch reaches u64::MAX after prepare_dest
    let mut m_commit_max = init_move(
        MoveTxId::new(503),
        normal_src,
        NodeId::new(2),
        LeaseEpoch::new(u64::MAX - 1),
    )
    .unwrap();
    m_commit_max.prepare_source().unwrap();
    assert_eq!(
        m_commit_max.prepare_dest(SessionRev::new(1), digest),
        Ok(LeaseEpoch::new(u64::MAX))
    );
    m_commit_max.decide_commit(w).unwrap();
    let snap_commit_max = m_commit_max;
    assert_eq!(
        m_commit_max.commit_dest(w),
        Err(MoveKernelError::CounterOverflow)
    );
    assert_eq!(m_commit_max, snap_commit_max);

    // 4. validate_fenced_write_on_node overflow when node_rev == u64::MAX
    assert_eq!(
        validate_fenced_write_on_node(
            NodeMoveMode::Active,
            SessionRev::new(u64::MAX),
            w,
            LeaseEpoch::new(1),
            true,
            SessionRev::new(u64::MAX),
            w,
            LeaseEpoch::new(1),
        ),
        Err(MoveKernelError::CounterOverflow)
    );
}

#[test]
fn test_verified_non_vacuity_proof_witnesses_execute_cleanly() {
    verified_theorem_5_non_vacuity_complete_2pc_move();
    verified_theorem_5_non_vacuity_conservative_2pc_abort();
}
