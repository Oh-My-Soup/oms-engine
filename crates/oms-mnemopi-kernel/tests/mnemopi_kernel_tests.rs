use oms_mnemopi_kernel::{
    BeliefEpoch, BeliefId, BeliefLedgerState, BeliefStatus, DEFAULT_RRF_K, MAX_CONFIDENCE_BP,
    MAX_VOICE_WEIGHT_BP, MnemopiKernelError, RRF_SCALE, RewardCounter, SCORE_SCALE,
    SubjectSlotHash, fuse_five_voices,
    proof::invariants::{
        BeliefTransitionStep, theorem_1_init_establishes_inv,
        theorem_1_step_preserves_inv_and_monotonicity,
        verified_theorem_2_supersession_replaces_prior_active,
        verified_theorem_3_recall_suppression_sound_and_complete,
        verified_theorem_4_exec_helpful_monotonicity,
        verified_theorem_5_exec_rrf_rank_monotonicity,
        verified_theorem_5_exec_voice_inclusion_monotonicity,
        verified_theorem_6_non_vacuity_mnemopi_end_to_end,
    },
    rrf_term,
};

#[test]
fn test_checked_wrappers_and_overflow_rejection() {
    assert_eq!(BeliefId::new(41).as_u64(), 41);
    assert_eq!(BeliefId::new(41).checked_next(), Ok(BeliefId::new(42)));
    assert_eq!(
        BeliefId::new(u64::MAX).checked_next(),
        Err(MnemopiKernelError::CounterOverflow)
    );
    assert_eq!(BeliefEpoch::new(0).checked_next(), Ok(BeliefEpoch::new(1)));
    assert_eq!(
        BeliefEpoch::new(u64::MAX).checked_next(),
        Err(MnemopiKernelError::CounterOverflow)
    );
    assert_eq!(
        SubjectSlotHash::new(99).checked_next(),
        Ok(SubjectSlotHash::new(100))
    );

    let mut max_epoch_ledger = BeliefLedgerState::new(BeliefEpoch::new(u64::MAX));
    assert!(max_epoch_ledger.check_inv());
    assert_eq!(
        max_epoch_ledger.advance_epoch(),
        Err(MnemopiKernelError::CounterOverflow)
    );
    assert_eq!(
        max_epoch_ledger.assert_superseding_belief(SubjectSlotHash::new(1), 5_000),
        Err(MnemopiKernelError::CounterOverflow)
    );
    assert!(max_epoch_ledger.check_inv());
}

#[test]
fn test_single_active_uncontested_slot_supersession_chain() {
    let mut ledger = theorem_1_init_establishes_inv(BeliefEpoch::new(10));
    assert!(ledger.check_inv());

    let slot_a = SubjectSlotHash::new(0xA11CE);
    let slot_b = SubjectSlotHash::new(0xB0B);

    let id1 = verified_theorem_2_supersession_replaces_prior_active(&mut ledger, slot_a, 6_000)
        .expect("insert 1");
    assert_eq!(id1, BeliefId::new(1));
    assert!(ledger.check_inv());

    let id2 = verified_theorem_2_supersession_replaces_prior_active(&mut ledger, slot_b, 7_500)
        .expect("insert 2");
    assert_eq!(id2, BeliefId::new(2));

    let id3 = verified_theorem_2_supersession_replaces_prior_active(&mut ledger, slot_a, 9_200)
        .expect("supersede slot_a #1");
    assert_eq!(id3, BeliefId::new(3));

    let id4 = verified_theorem_2_supersession_replaces_prior_active(
        &mut ledger,
        slot_a,
        MAX_CONFIDENCE_BP,
    )
    .expect("supersede slot_a #2");
    assert_eq!(id4, BeliefId::new(4));
    assert!(ledger.check_inv());

    // Acyclic forward chain on slot_a: 1 -> 3 -> 4 (Active)
    let e1 = ledger.get_belief(id1).expect("entry 1");
    let e3 = ledger.get_belief(id3).expect("entry 3");
    let e4 = ledger.get_belief(id4).expect("entry 4");
    assert_eq!(e1.status.successor_id(), Some(id3));
    assert!(e1.id.0 < id3.0);
    assert_eq!(e3.status.successor_id(), Some(id4));
    assert!(e3.id.0 < id4.0);
    assert_eq!(e4.status, BeliefStatus::Active);
    assert_eq!(
        ledger.active_belief_for_slot(slot_a).map(|e| e.id),
        Some(id4)
    );
    assert_eq!(
        ledger.active_belief_for_slot(slot_b).map(|e| e.id),
        Some(id2)
    );
}

#[test]
fn test_contradiction_retraction_and_recall_suppression() {
    let mut ledger = BeliefLedgerState::new(BeliefEpoch::new(0));
    let s1 = SubjectSlotHash::new(101);
    let s2 = SubjectSlotHash::new(202);
    let s3 = SubjectSlotHash::new(303);

    let b1 = ledger.assert_superseding_belief(s1, 8_000).unwrap();
    let b2 = ledger.assert_superseding_belief(s2, 8_500).unwrap();
    let b3 = ledger.assert_superseding_belief(s3, 9_000).unwrap();

    // Contradict b1 with a new claim on s1
    let b4 = ledger.assert_contradicting_belief(b1, s1, 9_900).unwrap();
    assert_eq!(
        ledger.get_belief(b1).unwrap().status,
        BeliefStatus::Contradicted {
            by_belief: b4,
            at_epoch: BeliefEpoch::new(4),
        }
    );
    assert!(ledger.get_belief(b1).unwrap().status.is_suppressed());

    // Retract b2 outright
    let ret_ep = ledger.retract_belief(b2).unwrap();
    assert_eq!(ret_ep, BeliefEpoch::new(5));
    assert_eq!(
        ledger.get_belief(b2).unwrap().status,
        BeliefStatus::Retracted {
            at_epoch: BeliefEpoch::new(5),
        }
    );
    assert_eq!(ledger.active_belief_for_slot(s2), None);

    // Supersede b3
    let b5 = ledger.assert_superseding_belief(s3, 9_950).unwrap();
    assert_eq!(
        ledger.get_belief(b3).unwrap().status,
        BeliefStatus::Superseded {
            by_belief: b5,
            at_epoch: BeliefEpoch::new(6),
        }
    );

    // Double-contradict or double-retract on inactive beliefs must fail cleanly
    assert_eq!(
        ledger.assert_contradicting_belief(b1, s1, 5_000),
        Err(MnemopiKernelError::BeliefNotActive)
    );
    assert_eq!(
        ledger.retract_belief(b2),
        Err(MnemopiKernelError::BeliefNotActive)
    );
    assert_eq!(
        ledger.retract_belief(BeliefId::new(0)),
        Err(MnemopiKernelError::BeliefNotFound)
    );
    assert_eq!(
        ledger.assert_superseding_belief(s1, MAX_CONFIDENCE_BP + 1),
        Err(MnemopiKernelError::InvalidConfidenceBp)
    );

    assert!(ledger.check_inv());
    let recallable = verified_theorem_3_recall_suppression_sound_and_complete(&ledger);
    assert_eq!(recallable, vec![b4, b5]);
}

#[test]
fn test_cross_slot_contradiction_preserves_single_active_per_slot() {
    let mut ledger = BeliefLedgerState::new(BeliefEpoch::new(50));
    let old_slot = SubjectSlotHash::new(1);
    let target_slot = SubjectSlotHash::new(2);

    let b1 = ledger.assert_superseding_belief(old_slot, 7_000).unwrap();
    let b2 = ledger
        .assert_superseding_belief(target_slot, 7_500)
        .unwrap();

    // Contradict b1 while placing the replacement claim onto target_slot (which already has active b2!)
    let b3 = ledger
        .assert_contradicting_belief(b1, target_slot, 9_500)
        .unwrap();
    assert!(ledger.check_inv());
    assert_eq!(
        ledger.get_belief(b1).unwrap().status,
        BeliefStatus::Contradicted {
            by_belief: b3,
            at_epoch: BeliefEpoch::new(53),
        }
    );
    assert_eq!(
        ledger.get_belief(b2).unwrap().status,
        BeliefStatus::Superseded {
            by_belief: b3,
            at_epoch: BeliefEpoch::new(53),
        }
    );
    assert_eq!(ledger.filter_recallable_belief_ids(), vec![b3]);
}

#[test]
fn test_universal_transition_step_runner_preserves_invariant() {
    let mut ledger = BeliefLedgerState::new(BeliefEpoch::new(1));
    let steps = [
        BeliefTransitionStep::AdvanceEpoch,
        BeliefTransitionStep::AssertSuperseding {
            subject_slot: SubjectSlotHash::new(10),
            confidence_bp: 8_000,
        },
        BeliefTransitionStep::AssertSuperseding {
            subject_slot: SubjectSlotHash::new(20),
            confidence_bp: 8_200,
        },
        BeliefTransitionStep::AssertContradicting {
            contradicted_id: BeliefId::new(1),
            subject_slot: SubjectSlotHash::new(10),
            confidence_bp: 9_100,
        },
        BeliefTransitionStep::Retract {
            target_id: BeliefId::new(2),
        },
    ];

    for step in steps {
        let prev_epoch = ledger.current_epoch.0;
        theorem_1_step_preserves_inv_and_monotonicity(&mut ledger, step).unwrap();
        assert!(ledger.check_inv());
        assert!(ledger.current_epoch.0 >= prev_epoch);
    }
    assert_eq!(
        ledger.filter_recallable_belief_ids(),
        vec![BeliefId::new(3)]
    );
}

#[test]
fn test_reward_counter_bounds_and_helpful_monotonicity() {
    let mut counter = RewardCounter::new();
    let prior_helpful = 1u64;
    let prior_total = 2u64;
    let margin_bp = 2_000u64;

    let mut last_rate = counter
        .smoothed_empirical_rate_bp(prior_helpful, prior_total)
        .unwrap();
    let mut last_score = counter
        .conservative_reward_score_bp(prior_helpful, prior_total, margin_bp)
        .unwrap();
    assert_eq!(last_rate, 5_000);
    assert_eq!(last_score, 3_000);

    for _ in 0..25 {
        let (r_before, r_after, s_before, s_after) = verified_theorem_4_exec_helpful_monotonicity(
            &mut counter,
            prior_helpful,
            prior_total,
            margin_bp,
        )
        .unwrap();
        assert_eq!(r_before, last_rate);
        assert_eq!(s_before, last_score);
        assert!(r_after >= r_before && r_after <= SCORE_SCALE);
        assert!(s_after >= s_before && s_after <= SCORE_SCALE);
        last_rate = r_after;
        last_score = s_after;
    }

    // Recording harmful observations lowers smoothed rate without underflow
    for _ in 0..10 {
        counter.record_harmful().unwrap();
        let score = counter
            .conservative_reward_score_bp(prior_helpful, prior_total, margin_bp)
            .unwrap();
        assert!(score <= SCORE_SCALE);
    }
}

#[test]
fn test_reward_counter_widened_u128_extremes_and_error_cases() {
    let extreme = RewardCounter::from_counts(u64::MAX - 1, u64::MAX - 1);
    let score = extreme
        .conservative_reward_score_bp(u64::MAX / 2, u64::MAX, 1_000)
        .expect("widened u128 arithmetic must never overflow at u64::MAX");
    assert!(score <= SCORE_SCALE);

    // Invalid parameters rejected cleanly
    let zero = RewardCounter::new();
    assert_eq!(
        zero.conservative_reward_score_bp(0, 0, 500),
        Err(MnemopiKernelError::InvalidPriorParameters)
    );
    assert_eq!(
        zero.conservative_reward_score_bp(3, 2, 500),
        Err(MnemopiKernelError::InvalidPriorParameters)
    );
    assert_eq!(
        zero.conservative_reward_score_bp(1, 2, SCORE_SCALE + 1),
        Err(MnemopiKernelError::InvalidPriorParameters)
    );

    let mut max_helpful = RewardCounter::from_counts(u64::MAX, 0);
    assert_eq!(
        max_helpful.record_helpful(),
        Err(MnemopiKernelError::CounterOverflow)
    );
    let mut max_harmful = RewardCounter::from_counts(0, u64::MAX);
    assert_eq!(
        max_harmful.record_harmful(),
        Err(MnemopiKernelError::CounterOverflow)
    );
}

#[test]
fn test_five_voice_polyphonic_rrf_rank_and_inclusion_monotonicity() {
    // Rank monotonicity across ranks 1..=32
    for rank in 1..32u64 {
        let (t_better, t_worse) = verified_theorem_5_exec_rrf_rank_monotonicity(
            SCORE_SCALE,
            DEFAULT_RRF_K,
            rank,
            rank + 1,
        )
        .unwrap();
        assert!(t_better >= t_worse);
    }

    // At weight_bp = 10_000 (1.0), k = 60, rank = 1: floor(1_000_000 / 61) == 16_393
    assert_eq!(rrf_term(SCORE_SCALE, 60, 1), Ok(16_393));

    // Normalized 5-voice weights summing to 10_000 bp at k = 0, rank = 1 -> exact RRF_SCALE
    let equal_weights = [2_000, 2_000, 2_000, 2_000, 2_000];
    let top_ranks = [Some(1), Some(1), Some(1), Some(1), Some(1)];
    assert_eq!(fuse_five_voices(equal_weights, top_ranks, 0), Ok(RRF_SCALE));

    // Progressively adding voices 0..5 monotonically increases fused score
    let weights = [3_000, 2_500, 2_000, 1_500, 1_000];
    let mut ranks: [Option<u64>; 5] = [None, None, None, None, None];
    let mut prev = fuse_five_voices(weights, ranks, DEFAULT_RRF_K).unwrap();
    assert_eq!(prev, 0);

    let incoming_ranks = [2u64, 5, 1, 12, 4];
    for voice_idx in 0..5usize {
        let (before, after) = verified_theorem_5_exec_voice_inclusion_monotonicity(
            weights,
            ranks,
            voice_idx,
            incoming_ranks[voice_idx],
            DEFAULT_RRF_K,
        )
        .unwrap();
        assert_eq!(before, prev);
        assert!(after > before);
        ranks[voice_idx] = Some(incoming_ranks[voice_idx]);
        prev = after;
    }

    // Parameter validation
    assert_eq!(
        rrf_term(SCORE_SCALE, DEFAULT_RRF_K, 0),
        Err(MnemopiKernelError::InvalidRrfParameter)
    );
    assert_eq!(
        rrf_term(MAX_VOICE_WEIGHT_BP + 1, DEFAULT_RRF_K, 1),
        Err(MnemopiKernelError::InvalidRrfParameter)
    );
    assert_eq!(
        fuse_five_voices(weights, [Some(0), None, None, None, None], DEFAULT_RRF_K),
        Err(MnemopiKernelError::InvalidRrfParameter)
    );
}

#[test]
fn test_verified_non_vacuity_mnemopi_trace() {
    verified_theorem_6_non_vacuity_mnemopi_end_to_end();
}
