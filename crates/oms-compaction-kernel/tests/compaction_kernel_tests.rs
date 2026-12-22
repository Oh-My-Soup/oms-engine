use oms_compaction_kernel::{
    CompactionKernelError, MAX_CAPTURE_H, MAX_CAPTURE_W, ShakeSpanItem, ShakeStage,
    checked_ring_slot_index, find_valid_middle_cut, fit_capture_dimensions,
    fit_standard_capture_dimensions, fits_hysteresis_budget, is_valid_exchange_cut,
    map_model_point_to_native,
    proof::invariants::{
        verified_theorem_1_compacted_stage_never_retriggers_shake,
        verified_theorem_2_exec_monotonic_cost_chain,
        verified_theorem_2_minimal_stage_maximizes_retained_fidelity,
        verified_theorem_3_atomic_cut_never_splits_exchange_group,
        verified_theorem_4_coordinate_monotonicity,
        verified_theorem_4_standard_capture_and_point_in_bounds,
        verified_theorem_5_ring_slot_in_bounds_and_distinct,
        verified_theorem_6_non_vacuity_compaction_and_scalar_trace,
    },
    ring_slot_index, select_minimal_shake_stage, should_trigger_shake, stage_cost,
    validate_span_items,
};

fn sample_transcript() -> Vec<ShakeSpanItem> {
    vec![
        // Protected system prompt (250 tokens)
        ShakeSpanItem {
            turn_idx: 0,
            exchange_group_id: 0,
            protected: true,
            base_tokens: 250,
            stage1_tokens: 250,
            stage2_tokens: 250,
            stage3_tokens: 250,
        },
        // Old bulky tool call/result pair #1 (group 10)
        ShakeSpanItem {
            turn_idx: 1,
            exchange_group_id: 10,
            protected: false,
            base_tokens: 400,
            stage1_tokens: 350,
            stage2_tokens: 180,
            stage3_tokens: 40,
        },
        ShakeSpanItem {
            turn_idx: 2,
            exchange_group_id: 10,
            protected: false,
            base_tokens: 1_200,
            stage1_tokens: 300,
            stage2_tokens: 220,
            stage3_tokens: 40,
        },
        // Thinking-heavy reasoning turn
        ShakeSpanItem {
            turn_idx: 3,
            exchange_group_id: 0,
            protected: false,
            base_tokens: 800,
            stage1_tokens: 800,
            stage2_tokens: 150,
            stage3_tokens: 60,
        },
        // Protected active tail turn (150 tokens)
        ShakeSpanItem {
            turn_idx: 4,
            exchange_group_id: 0,
            protected: true,
            base_tokens: 150,
            stage1_tokens: 150,
            stage2_tokens: 150,
            stage3_tokens: 150,
        },
    ]
}

#[test]
fn test_four_stage_monotonic_cost_chain_and_protected_preservation() {
    let items = sample_transcript();
    assert!(validate_span_items(&items));

    let (c0, c1, c2, c3, c4) = verified_theorem_2_exec_monotonic_cost_chain(&items).unwrap();
    // Stage0 = 2800, Stage1 = 1850, Stage2 = 950, Stage3 = 540, Stage4 = 400 (protected = 250 + 150)
    assert_eq!(c0, 2_800);
    assert_eq!(c1, 1_850);
    assert_eq!(c2, 950);
    assert_eq!(c3, 540);
    assert_eq!(c4, 400);
    assert!(c4 <= c3 && c3 <= c2 && c2 <= c1 && c1 <= c0);

    // Every protected item retains 100% of base_tokens at every stage
    for stage in [
        ShakeStage::Stage0None,
        ShakeStage::Stage1PruneOldToolOutputs,
        ShakeStage::Stage2FoldThinkingTraces,
        ShakeStage::Stage3SummarizeMiddleSpan,
        ShakeStage::Stage4AggressiveTailOnly,
    ] {
        for item in &items {
            if item.protected {
                assert_eq!(item.cost_at_stage(stage), item.base_tokens);
            }
        }
    }
}

#[test]
fn test_widened_hysteresis_non_oscillation_and_minimal_stage_selection() {
    let items = sample_transcript();

    // Limit = 4000 -> 80% budget = 3200 -> Stage0 (2800) selected
    assert_eq!(
        verified_theorem_2_minimal_stage_maximizes_retained_fidelity(&items, 4_000),
        Ok((ShakeStage::Stage0None, 2_800))
    );

    // Limit = 2500 -> 80% budget = 2000 -> Stage0 (2800 > 2000), Stage1 (1850 <= 2000) selected
    let (s1, r1, retrigger1) =
        verified_theorem_1_compacted_stage_never_retriggers_shake(&items, 2_500).unwrap();
    assert_eq!(s1, ShakeStage::Stage1PruneOldToolOutputs);
    assert_eq!(r1, 1_850);
    assert!(!retrigger1);

    // Limit = 1500 -> 80% budget = 1200 -> Stage2 (950 <= 1200) selected
    let (s2, r2, retrigger2) =
        verified_theorem_1_compacted_stage_never_retriggers_shake(&items, 1_500).unwrap();
    assert_eq!(s2, ShakeStage::Stage2FoldThinkingTraces);
    assert_eq!(r2, 950);
    assert!(!retrigger2);

    // Limit = 800 -> 80% budget = 640 -> Stage3 (540 <= 640) selected
    let (s3, r3, retrigger3) =
        verified_theorem_1_compacted_stage_never_retriggers_shake(&items, 800).unwrap();
    assert_eq!(s3, ShakeStage::Stage3SummarizeMiddleSpan);
    assert_eq!(r3, 540);
    assert!(!retrigger3);

    // Limit = 500 -> 80% budget = 400 -> Stage4 (400 <= 400) selected
    let (s4, r4, retrigger4) =
        verified_theorem_1_compacted_stage_never_retriggers_shake(&items, 500).unwrap();
    assert_eq!(s4, ShakeStage::Stage4AggressiveTailOnly);
    assert_eq!(r4, 400);
    assert!(!retrigger4);

    // Limit = 499 -> 80% budget = 399 < protected 400 -> BudgetInfeasible!
    assert_eq!(
        select_minimal_shake_stage(&items, 499),
        Err(CompactionKernelError::BudgetInfeasible)
    );

    // Widened u128 overflow immunity near u64::MAX
    assert!(fits_hysteresis_budget((u64::MAX / 5) * 4, u64::MAX));
    assert!(!should_trigger_shake((u64::MAX / 5) * 4, u64::MAX));
}

#[test]
fn test_invalid_span_item_hierarchy_and_token_overflow_rejection() {
    let bad_protected = [ShakeSpanItem {
        turn_idx: 0,
        exchange_group_id: 0,
        protected: true,
        base_tokens: 100,
        stage1_tokens: 100,
        stage2_tokens: 100,
        stage3_tokens: 99, // Violates protected ==> stage3 == base
    }];
    assert!(!validate_span_items(&bad_protected));
    assert_eq!(
        select_minimal_shake_stage(&bad_protected, 500),
        Err(CompactionKernelError::InvalidSpanItemHierarchy)
    );

    let bad_monotonicity = [ShakeSpanItem {
        turn_idx: 0,
        exchange_group_id: 0,
        protected: false,
        base_tokens: 100,
        stage1_tokens: 80,
        stage2_tokens: 90, // Violates stage2 <= stage1
        stage3_tokens: 50,
    }];
    assert_eq!(
        select_minimal_shake_stage(&bad_monotonicity, 500),
        Err(CompactionKernelError::InvalidSpanItemHierarchy)
    );

    let overflow_items = [
        ShakeSpanItem {
            turn_idx: 0,
            exchange_group_id: 0,
            protected: false,
            base_tokens: u64::MAX,
            stage1_tokens: 10,
            stage2_tokens: 5,
            stage3_tokens: 1,
        },
        ShakeSpanItem {
            turn_idx: 1,
            exchange_group_id: 0,
            protected: false,
            base_tokens: 1,
            stage1_tokens: 1,
            stage2_tokens: 1,
            stage3_tokens: 1,
        },
    ];
    assert_eq!(
        stage_cost(&overflow_items, ShakeStage::Stage0None),
        Err(CompactionKernelError::TokenOverflow)
    );
    assert_eq!(
        select_minimal_shake_stage(&overflow_items, u64::MAX),
        Err(CompactionKernelError::TokenOverflow)
    );
}

#[test]
fn test_atomic_tool_exchange_cut_preservation_including_interleaved_calls() {
    // Interleaved parallel tool calls: Call A (group 7), Call B (group 8), Result A (group 7), Result B (group 8)
    let mk = |turn_idx: usize, exchange_group_id: u64| ShakeSpanItem {
        turn_idx,
        exchange_group_id,
        protected: false,
        base_tokens: 100,
        stage1_tokens: 80,
        stage2_tokens: 60,
        stage3_tokens: 20,
    };
    let items = vec![
        mk(0, 0), // standalone
        mk(1, 7), // Call A
        mk(2, 8), // Call B
        mk(3, 7), // Result A
        mk(4, 8), // Result B
        mk(5, 0), // standalone
    ];

    // Cuts 2, 3, 4 ALL split either group 7 or group 8! Only cuts 0, 1, 5, 6 are valid atomic cuts!
    assert!(is_valid_exchange_cut(&items, 0));
    assert!(is_valid_exchange_cut(&items, 1));
    assert!(!is_valid_exchange_cut(&items, 2));
    assert!(!is_valid_exchange_cut(&items, 3));
    assert!(!is_valid_exchange_cut(&items, 4));
    assert!(is_valid_exchange_cut(&items, 5));
    assert!(is_valid_exchange_cut(&items, 6));

    // Searching [1, 5] from desired_cut = 3 finds cut = 5 (forward scan)
    let cut_fwd =
        verified_theorem_3_atomic_cut_never_splits_exchange_group(&items, 1, 3, 5).unwrap();
    assert_eq!(cut_fwd, 5);

    // Searching [1, 4] from desired_cut = 3 finds cut = 1 (backward fallback)
    let cut_bwd =
        verified_theorem_3_atomic_cut_never_splits_exchange_group(&items, 1, 3, 4).unwrap();
    assert_eq!(cut_bwd, 1);

    // Searching strictly inside [2, 4] finds no atomic cut -> NoAtomicCutInBounds
    assert_eq!(
        find_valid_middle_cut(&items, 2, 3, 4),
        Err(CompactionKernelError::NoAtomicCutInBounds)
    );
    assert_eq!(
        find_valid_middle_cut(&items, 4, 3, 5),
        Err(CompactionKernelError::InvalidCutBounds)
    );
}

#[test]
fn test_fit_capture_dimensions_and_coordinate_projection_bounds() {
    // 1. Small native display (1024x768 <= 1280x896) is never upscaled
    assert_eq!(fit_standard_capture_dimensions(1024, 768), Ok((1024, 768)));
    assert_eq!(
        map_model_point_to_native(512, 384, 1024, 768, 1024, 768),
        Ok((512, 384))
    );

    // 2. 4K UHD 16:9 (3840x2160) -> 1280x720 (width-constrained)
    assert_eq!(fit_standard_capture_dimensions(3840, 2160), Ok((1280, 720)));
    let ((cw, ch), (nx, ny)) =
        verified_theorem_4_standard_capture_and_point_in_bounds(3840, 2160, 1279, 719).unwrap();
    assert_eq!((cw, ch), (1280, 720));
    assert!(nx < 3840 && ny < 2160);
    assert_eq!((nx, ny), (3837, 2157));

    // 3. Tall portrait display (1200x2400) -> 448x896 (height-constrained)
    assert_eq!(fit_standard_capture_dimensions(1200, 2400), Ok((448, 896)));

    // 4. Extreme u32::MAX display resolution without u64 overflow
    let (max_cw, max_ch) =
        fit_capture_dimensions(u32::MAX, u32::MAX, MAX_CAPTURE_W, MAX_CAPTURE_H).unwrap();
    assert!(1 <= max_cw && max_cw <= MAX_CAPTURE_W);
    assert!(1 <= max_ch && max_ch <= MAX_CAPTURE_H);
    let (ext_x, ext_y) =
        map_model_point_to_native(max_cw - 1, max_ch - 1, max_cw, max_ch, u32::MAX, u32::MAX)
            .unwrap();
    assert!(ext_x < u32::MAX && ext_y < u32::MAX);

    // 5. Monotonicity sweep across capture width/height
    for x in 0..127u32 {
        let (p1, p2) = verified_theorem_4_coordinate_monotonicity(
            x * 10,
            0,
            x * 10 + 9,
            719,
            1280,
            720,
            3840,
            2160,
        )
        .unwrap();
        assert!(p1.0 <= p2.0 && p2.0 < 3840);
        assert!(p1.1 <= p2.1 && p2.1 < 2160);
    }

    // 6. Error cases
    assert_eq!(
        fit_capture_dimensions(0, 1080, 1280, 896),
        Err(CompactionKernelError::ZeroDimension)
    );
    assert_eq!(
        map_model_point_to_native(1280, 100, 1280, 720, 3840, 2160),
        Err(CompactionKernelError::CoordinateOutOfBounds)
    );
    assert_eq!(
        map_model_point_to_native(100, 720, 1280, 720, 3840, 2160),
        Err(CompactionKernelError::CoordinateOutOfBounds)
    );
}

#[test]
fn test_bounded_ring_slot_index_wrap_distinctness_and_usize_max() {
    // Standard ring wraparound: capacity 8, head 6, len 5 -> slots [6, 7, 0, 1, 2]
    let slots: Vec<usize> = (0..5).map(|i| ring_slot_index(6, 5, 8, i)).collect();
    assert_eq!(slots, vec![6, 7, 0, 1, 2]);

    // Pairwise distinctness
    for i in 0..5 {
        for j in (i + 1)..5 {
            let (s1, s2) = verified_theorem_5_ring_slot_in_bounds_and_distinct(6, 5, 8, i, j);
            assert_ne!(s1, s2);
            assert!(s1 < 8 && s2 < 8);
        }
    }

    // Near-usize::MAX capacity where naive `(head + logical_idx) % capacity` would overflow usize!
    let cap = usize::MAX;
    let head = usize::MAX - 3;
    assert_eq!(checked_ring_slot_index(head, 6, cap, 0), Ok(usize::MAX - 3));
    assert_eq!(checked_ring_slot_index(head, 6, cap, 2), Ok(usize::MAX - 1));
    assert_eq!(checked_ring_slot_index(head, 6, cap, 3), Ok(0));
    assert_eq!(checked_ring_slot_index(head, 6, cap, 5), Ok(2));

    // Checked error cases
    assert_eq!(
        checked_ring_slot_index(0, 0, 0, 0),
        Err(CompactionKernelError::ZeroDimension)
    );
    assert_eq!(
        checked_ring_slot_index(8, 1, 8, 0),
        Err(CompactionKernelError::RingIndexOutOfBounds)
    );
    assert_eq!(
        checked_ring_slot_index(0, 5, 8, 5),
        Err(CompactionKernelError::RingIndexOutOfBounds)
    );
}

#[test]
fn test_verified_non_vacuity_compaction_and_scalar_trace() {
    verified_theorem_6_non_vacuity_compaction_and_scalar_trace();
}
