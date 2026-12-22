use oms_board_kernel::{
    AgentId, BeadPriority, BeadRecord, BeadStatus, BoardGovernanceState, BoardKernelError, DepEdge,
    DibsLease, FileHash, MAX_BEAD_PRIORITY, RollupCitation, ScopeHash, SymbolHash, TurfScope,
    Watermark, WatermarkClock, WriteGateDecision, admit_dep_edge_preserving_ranks,
    atomic_claim_bead, can_add_edge_bounded_acyclic, can_add_edge_preserving_ranks, close_bead,
    collect_ready_frontier, is_bead_ready, is_reachable_within_steps, opt_agent_eq,
    promote_blocker_priority,
    proof::invariants::{
        BoardGovernanceStep, theorem_beads_atomic_claim_mutual_exclusion,
        theorem_dibs_hierarchical_mutual_exclusion,
        theorem_governance_step_preserves_inv_and_monotonic_clock,
        theorem_halt_soundness_and_moderator_only_unhalt,
        verified_trace_beads_claim_ready_and_dag_cycle_rejection,
        verified_trace_dibs_path_vs_symbol_overlap_and_ttl_expiry,
        verified_trace_halt_and_moderator_unhalt, verified_trace_watermark_and_rollup_provenance,
    },
    scopes_overlap, theorem_1_halt_blocks_non_moderator_writes,
    theorem_2_dibs_turf_mutual_exclusion, validate_rollup_provenance, validate_strict_dag_order,
};

#[test]
fn test_watermark_clock_monotonicity_and_u64_max_overflow() {
    assert_eq!(AgentId::new(7).as_u64(), 7);
    assert_eq!(ScopeHash::new(11).as_u64(), 11);
    assert_eq!(FileHash::new(13).as_u64(), 13);
    assert_eq!(SymbolHash::new(17).as_u64(), 17);
    assert!(opt_agent_eq(Some(AgentId::new(3)), Some(AgentId::new(3))));
    assert!(!opt_agent_eq(Some(AgentId::new(3)), Some(AgentId::new(4))));
    assert!(!opt_agent_eq(Some(AgentId::new(3)), None));

    let mut clock = WatermarkClock::new(Watermark::new(0));
    assert_eq!(clock.current(), Watermark::new(0));
    for expected in 1..=32u64 {
        let prev = clock.current();
        let next = clock
            .advance()
            .expect("clock should advance below u64::MAX");
        assert_eq!(next.as_u64(), expected);
        assert!(next.0 > prev.0);
        assert_eq!(clock.current(), next);
    }

    assert_eq!(Watermark::new(10).checked_add(25), Ok(Watermark::new(35)));
    assert_eq!(
        Watermark::new(u64::MAX - 4).checked_add(5),
        Err(BoardKernelError::ClockOverflow)
    );

    let mut near_max = WatermarkClock::new(Watermark::new(u64::MAX - 1));
    assert_eq!(near_max.advance(), Ok(Watermark::new(u64::MAX)));
    assert_eq!(near_max.advance(), Err(BoardKernelError::ClockOverflow));
    assert_eq!(near_max.current(), Watermark::new(u64::MAX));
}

#[test]
fn test_rollup_provenance_iff_validation_and_rejection_modes() {
    let current = Watermark::new(50);
    let citations = [
        RollupCitation::new(1, Watermark::new(10), true),
        RollupCitation::new(2, Watermark::new(35), true),
        RollupCitation::new(3, Watermark::new(40), true),
    ];

    // Valid at exact boundary rollup_watermark == max(item_watermark) <= current
    assert_eq!(
        validate_rollup_provenance(current, Watermark::new(40), &citations),
        Ok(())
    );
    assert_eq!(
        validate_rollup_provenance(current, Watermark::new(50), &citations),
        Ok(())
    );

    // Future rollup watermark rejected
    assert_eq!(
        validate_rollup_provenance(current, Watermark::new(51), &citations),
        Err(BoardKernelError::FutureRollupWatermark)
    );

    // Empty citation slice rejected
    assert_eq!(
        validate_rollup_provenance(current, Watermark::new(40), &[]),
        Err(BoardKernelError::EmptyRollupCitations)
    );

    // Citation newer than rollup watermark rejected
    assert_eq!(
        validate_rollup_provenance(current, Watermark::new(39), &citations),
        Err(BoardKernelError::CitationExceedsRollupWatermark)
    );

    // Missing cited source item rejected
    let with_missing = [
        RollupCitation::new(1, Watermark::new(10), true),
        RollupCitation::new(99, Watermark::new(20), false),
    ];
    assert_eq!(
        validate_rollup_provenance(current, Watermark::new(40), &with_missing),
        Err(BoardKernelError::MissingRollupCitation)
    );
}

#[test]
fn test_turf_scope_hierarchy_and_exhaustive_symmetry() {
    let samples = [
        TurfScope::WholeBoard { board_id: 1 },
        TurfScope::WholeBoard { board_id: 2 },
        TurfScope::FilePath {
            board_id: 1,
            file_hash: FileHash::new(100),
        },
        TurfScope::FilePath {
            board_id: 1,
            file_hash: FileHash::new(200),
        },
        TurfScope::FilePath {
            board_id: 2,
            file_hash: FileHash::new(100),
        },
        TurfScope::FileSymbol {
            board_id: 1,
            file_hash: FileHash::new(100),
            sym_hash: SymbolHash::new(1),
        },
        TurfScope::FileSymbol {
            board_id: 1,
            file_hash: FileHash::new(100),
            sym_hash: SymbolHash::new(2),
        },
        TurfScope::FileSymbol {
            board_id: 1,
            file_hash: FileHash::new(200),
            sym_hash: SymbolHash::new(1),
        },
        TurfScope::FileSymbol {
            board_id: 2,
            file_hash: FileHash::new(100),
            sym_hash: SymbolHash::new(1),
        },
    ];

    for a in samples {
        assert!(scopes_overlap(a, a), "reflexivity failed for {a:?}");
        for b in samples {
            assert_eq!(
                scopes_overlap(a, b),
                scopes_overlap(b, a),
                "symmetry failed for ({a:?}, {b:?})"
            );
            if a.board_id() != b.board_id() {
                assert!(
                    !scopes_overlap(a, b),
                    "cross-board scopes must never overlap: ({a:?}, {b:?})"
                );
            }
        }
    }

    // WholeBoard(1) overlaps every file and symbol on board 1
    let wb1 = TurfScope::WholeBoard { board_id: 1 };
    let fp1 = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(100),
    };
    let sym1 = TurfScope::FileSymbol {
        board_id: 1,
        file_hash: FileHash::new(100),
        sym_hash: SymbolHash::new(1),
    };
    let sym2 = TurfScope::FileSymbol {
        board_id: 1,
        file_hash: FileHash::new(100),
        sym_hash: SymbolHash::new(2),
    };
    assert!(scopes_overlap(wb1, fp1));
    assert!(scopes_overlap(wb1, sym1));
    // FilePath(100) overlaps FileSymbol(100, 1) and FileSymbol(100, 2)
    assert!(scopes_overlap(fp1, sym1));
    assert!(scopes_overlap(fp1, sym2));
    // Sibling symbols in the same file do NOT overlap each other
    assert!(!scopes_overlap(sym1, sym2));
}

#[test]
fn test_dibs_turf_mutual_exclusion_path_vs_symbol_and_whole_board() {
    let agent_a = AgentId::new(1);
    let agent_b = AgentId::new(2);
    let wb = TurfScope::WholeBoard { board_id: 1 };
    let file_f = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(10),
    };
    let sym_f1 = TurfScope::FileSymbol {
        board_id: 1,
        file_hash: FileHash::new(10),
        sym_hash: SymbolHash::new(501),
    };
    let file_g = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(20),
    };
    let sym_g1 = TurfScope::FileSymbol {
        board_id: 1,
        file_hash: FileHash::new(20),
        sym_hash: SymbolHash::new(601),
    };
    let sym_g2 = TurfScope::FileSymbol {
        board_id: 1,
        file_hash: FileHash::new(20),
        sym_hash: SymbolHash::new(602),
    };

    let mut state = BoardGovernanceState::new(Watermark::new(100));
    assert!(state.check_inv());

    // Agent A locks `file_f` -> blocks Agent B on `file_f`, `sym_f1`, and `wb`
    assert_eq!(
        state.acquire_dibs(agent_a, false, file_f, 10),
        Ok(Watermark::new(101))
    );
    assert!(state.check_inv());
    assert!(
        state
            .evaluate_may_write(agent_a, false, sym_f1)
            .is_allowed()
    );
    assert_eq!(
        theorem_2_dibs_turf_mutual_exclusion(&state, agent_a, agent_b, file_f, sym_f1, 0),
        WriteGateDecision::BlockedByDibs { holder: agent_a }
    );
    assert_eq!(
        state.evaluate_may_write(agent_b, false, wb),
        WriteGateDecision::BlockedByDibs { holder: agent_a }
    );
    assert_eq!(
        state.acquire_dibs(agent_b, false, sym_f1, 5),
        Err(BoardKernelError::DibsConflict { holder: agent_a })
    );

    // Agent B locks symbol `sym_g1` in `file_g` -> blocks Agent A on `file_g` and `sym_g1`,
    // while allowing Agent A to lock sibling symbol `sym_g2` in the same file!
    assert_eq!(
        state.acquire_dibs(agent_b, false, sym_g1, 10),
        Ok(Watermark::new(102))
    );
    assert_eq!(
        state.evaluate_may_write(agent_a, false, file_g),
        WriteGateDecision::BlockedByDibs { holder: agent_b }
    );
    assert_eq!(
        state.acquire_dibs(agent_a, false, file_g, 5),
        Err(BoardKernelError::DibsConflict { holder: agent_b })
    );
    assert_eq!(
        state.acquire_dibs(agent_a, false, sym_g2, 10),
        Ok(Watermark::new(103))
    );
    assert!(state.check_inv());
}

#[test]
fn test_dibs_drop_authorization_moderator_override_and_ttl_expiry() {
    let owner = AgentId::new(11);
    let stranger = AgentId::new(22);
    let moderator = AgentId::new(99);
    let scope_a = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(1),
    };
    let scope_b = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(2),
    };

    let mut state = BoardGovernanceState::new(Watermark::new(0));
    assert_eq!(
        state.acquire_dibs(owner, false, scope_a, 0),
        Err(BoardKernelError::InvalidDibsTtl)
    );
    assert_eq!(
        state.drop_dibs(owner, false, scope_a),
        Err(BoardKernelError::DibsNotFound)
    );

    // Owner acquires scope_a (clock 0 -> 1, expires @ 3) and scope_b (clock 1 -> 2, expires @ 10)
    assert_eq!(
        state.acquire_dibs(owner, false, scope_a, 2),
        Ok(Watermark::new(1))
    );
    assert_eq!(
        state.acquire_dibs(owner, false, scope_b, 8),
        Ok(Watermark::new(2))
    );
    assert_eq!(
        state.active_dibs[0],
        DibsLease::new(owner, scope_a, Watermark::new(3))
    );
    assert!(state.active_dibs[0].is_live_at(Watermark::new(2)));

    // Stranger cannot drop owner's live DIBS on scope_b
    assert_eq!(
        state.drop_dibs(stranger, false, scope_b),
        Err(BoardKernelError::DibsPermissionDenied { holder: owner })
    );

    // Advance clock 2 -> 3: lease on scope_a naturally expires (`3 < 3` is false)
    assert_eq!(state.advance_clock(), Ok(Watermark::new(3)));
    assert!(!state.active_dibs[0].is_live_at(state.clock));
    assert_eq!(
        state.evaluate_may_write(stranger, false, scope_a),
        WriteGateDecision::Allowed
    );

    // Moderator forcibly drops owner's live DIBS on scope_b (clock 3 -> 4)
    assert_eq!(
        state.drop_dibs(moderator, true, scope_b),
        Ok(Watermark::new(4))
    );
    assert_eq!(
        state.evaluate_may_write(stranger, false, scope_b),
        WriteGateDecision::Allowed
    );
    assert!(state.check_inv());
}

#[test]
fn test_halt_emergency_freeze_and_moderator_only_unhalt() {
    let worker_a = AgentId::new(1);
    let worker_b = AgentId::new(2);
    let moderator = AgentId::new(77);
    let scope = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(88),
    };

    let mut state = BoardGovernanceState::new(Watermark::new(5));
    assert_eq!(
        state.acquire_dibs(worker_a, false, scope, 20),
        Ok(Watermark::new(6))
    );

    // Worker B pulls emergency HALT (clock 6 -> 7)
    assert_eq!(state.set_halt(false, true), Ok(Watermark::new(7)));
    assert!(state.halted);

    // Theorem 1: even the active DIBS holder `worker_a` is blocked while HALT is active!
    assert_eq!(
        theorem_1_halt_blocks_non_moderator_writes(&state, worker_a, false, scope),
        WriteGateDecision::BlockedByHalt
    );
    assert_eq!(
        state.acquire_dibs(worker_a, false, scope, 5),
        Err(BoardKernelError::BoardHalted)
    );
    assert_eq!(
        state.drop_dibs(worker_a, false, scope),
        Err(BoardKernelError::BoardHalted)
    );

    // Non-moderator UNHALT fails closed with ModeratorRequired
    assert_eq!(
        state.set_halt(false, false),
        Err(BoardKernelError::ModeratorRequired)
    );
    assert!(state.halted);

    // Moderator can drop DIBS during HALT and then UNHALT
    assert_eq!(
        state.drop_dibs(moderator, true, scope),
        Ok(Watermark::new(8))
    );
    assert_eq!(
        state.evaluate_may_write(moderator, true, scope),
        WriteGateDecision::Allowed
    );
    assert_eq!(state.set_halt(true, false), Ok(Watermark::new(9)));
    assert!(!state.halted);
    assert_eq!(
        state.evaluate_may_write(worker_b, false, scope),
        WriteGateDecision::Allowed
    );
}

#[test]
fn test_governance_step_universal_invariant_and_monotonic_clock_fuzz() {
    let mut state = BoardGovernanceState::new(Watermark::new(0));
    let scopes = [
        TurfScope::WholeBoard { board_id: 1 },
        TurfScope::FilePath {
            board_id: 1,
            file_hash: FileHash::new(1),
        },
        TurfScope::FileSymbol {
            board_id: 1,
            file_hash: FileHash::new(1),
            sym_hash: SymbolHash::new(10),
        },
        TurfScope::FileSymbol {
            board_id: 1,
            file_hash: FileHash::new(1),
            sym_hash: SymbolHash::new(20),
        },
        TurfScope::FilePath {
            board_id: 1,
            file_hash: FileHash::new(2),
        },
    ];

    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..80 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let agent = AgentId::new((seed % 3) + 1);
        let is_mod = (seed >> 8) % 5 == 0;
        let scope = scopes[((seed >> 16) as usize) % scopes.len()];
        let step = match (seed >> 24) % 4 {
            0 => BoardGovernanceStep::AcquireDibs {
                requester: agent,
                is_moderator: is_mod,
                scope,
                ttl_watermarks: (seed >> 32) % 4,
            },
            1 => BoardGovernanceStep::DropDibs {
                caller: agent,
                is_moderator: is_mod,
                scope,
            },
            2 => BoardGovernanceStep::SetHalt {
                is_moderator: is_mod,
                halted: (seed >> 40) % 2 == 0,
            },
            _ => BoardGovernanceStep::AdvanceClock,
        };

        let prev_clock = state.clock;
        let prev_halted = state.halted;
        let prev_dibs = state.active_dibs.clone();

        let res = theorem_governance_step_preserves_inv_and_monotonic_clock(&mut state, step);
        assert!(state.check_inv());
        match res {
            Ok(wm) => {
                assert_eq!(wm.0, prev_clock.0 + 1);
                assert_eq!(state.clock, wm);
            }
            Err(_) => {
                assert_eq!(state.clock, prev_clock);
                assert_eq!(state.halted, prev_halted);
                assert_eq!(state.active_dibs, prev_dibs);
            }
        }
    }
}

#[test]
fn test_beads_atomic_claim_mutual_exclusion_idempotency_and_closed_guard() {
    for raw in 0..=MAX_BEAD_PRIORITY {
        let p = BeadPriority::new_checked(raw).expect("0..=4 must be valid");
        assert!(p.is_valid());
    }
    assert_eq!(
        BeadPriority::new_checked(5),
        Err(BoardKernelError::InvalidBeadPriority)
    );
    assert_eq!(
        BeadRecord::new_open(1, BeadPriority(9)),
        Err(BoardKernelError::InvalidBeadPriority)
    );

    let worker_1 = AgentId::new(101);
    let worker_2 = AgentId::new(202);
    let mut bead = BeadRecord::new_open(42, BeadPriority(2)).unwrap();

    // First claim succeeds and transitions Open -> InProgress
    assert_eq!(atomic_claim_bead(&mut bead, worker_1), Ok(()));
    assert_eq!(bead.status, BeadStatus::InProgress);
    assert_eq!(bead.assignee, Some(worker_1));

    // Idempotent re-claim by same worker succeeds
    assert_eq!(atomic_claim_bead(&mut bead, worker_1), Ok(()));

    // Concurrent claim by distinct worker_2 fails closed with AlreadyClaimed
    let before = bead;
    assert_eq!(
        atomic_claim_bead(&mut bead, worker_2),
        Err(BoardKernelError::AlreadyClaimed { holder: worker_1 })
    );
    assert_eq!(bead, before);

    // Once closed, claiming fails closed with BeadClosed even for original assignee
    close_bead(&mut bead);
    assert_eq!(bead.status, BeadStatus::Closed);
    assert_eq!(
        atomic_claim_bead(&mut bead, worker_1),
        Err(BoardKernelError::BeadClosed)
    );
}

#[test]
fn test_beads_ready_frontier_exactness_and_priority_promotion() {
    // Diamond DAG: 0 depends on {1, 2}; both 1 and 2 depend on 3.
    let mut beads = vec![
        BeadRecord::new_open(10, BeadPriority(0)).unwrap(), // P0 urgent child
        BeadRecord::new_open(11, BeadPriority(2)).unwrap(),
        BeadRecord::new_open(12, BeadPriority(3)).unwrap(),
        BeadRecord::new_open(13, BeadPriority(4)).unwrap(), // P4 root blocker
    ];
    let edges = [
        DepEdge::new(0, 1),
        DepEdge::new(0, 2),
        DepEdge::new(1, 3),
        DepEdge::new(2, 3),
    ];

    // Out-of-bounds index is never ready
    assert!(!is_bead_ready(&beads, &edges, 99));

    // Propagate P0 urgency from child 0 down through blockers 1, 2 -> 3
    let child_0 = beads[0];
    assert_eq!(
        promote_blocker_priority(&child_0, &mut beads[1]),
        Ok(BeadPriority(0))
    );
    let child_1 = beads[1];
    assert_eq!(
        promote_blocker_priority(&child_1, &mut beads[3]),
        Ok(BeadPriority(0))
    );
    assert_eq!(beads[3].priority, BeadPriority(0));

    // Initially ONLY root blocker 3 is ready
    assert_eq!(collect_ready_frontier(&beads, &edges), vec![3]);

    // Claiming 3 removes it from ready frontier without prematurely unblocking 1 or 2
    atomic_claim_bead(&mut beads[3], AgentId::new(1)).unwrap();
    assert!(collect_ready_frontier(&beads, &edges).is_empty());

    // Closing 3 promotes BOTH 1 and 2 into the ready frontier; 0 stays blocked
    close_bead(&mut beads[3]);
    assert_eq!(collect_ready_frontier(&beads, &edges), vec![1, 2]);

    // Closing only 1 still keeps 0 blocked behind 2
    close_bead(&mut beads[1]);
    assert_eq!(collect_ready_frontier(&beads, &edges), vec![2]);

    // Closing 2 promotes 0 into the ready frontier!
    close_bead(&mut beads[2]);
    assert_eq!(collect_ready_frontier(&beads, &edges), vec![0]);
}

#[test]
fn test_beads_strict_topological_dag_order_and_dynamic_edge_admission() {
    // Ranks: node 3 = 10, node 2 = 20, node 1 = 20, node 0 = 40
    let ranks = [40u64, 20, 20, 10];
    let mut edges = Vec::new();
    assert!(validate_strict_dag_order(4, &ranks, &edges));

    // Mismatched rank slice length rejected
    assert!(!validate_strict_dag_order(3, &ranks, &edges));
    assert_eq!(
        can_add_edge_preserving_ranks(3, &ranks, &edges, DepEdge::new(0, 1)),
        Err(BoardKernelError::InvalidDagIndex)
    );

    // Valid forward DAG edges admitted
    for edge in [
        DepEdge::new(0, 1),
        DepEdge::new(0, 2),
        DepEdge::new(1, 3),
        DepEdge::new(2, 3),
    ] {
        assert_eq!(
            admit_dep_edge_preserving_ranks(4, &ranks, &mut edges, edge),
            Ok(())
        );
    }
    assert!(validate_strict_dag_order(4, &ranks, &edges));

    // Out-of-bounds index rejected
    assert_eq!(
        admit_dep_edge_preserving_ranks(4, &ranks, &mut edges, DepEdge::new(0, 4)),
        Err(BoardKernelError::InvalidDagIndex)
    );
    // Self-loop rejected
    assert_eq!(
        admit_dep_edge_preserving_ranks(4, &ranks, &mut edges, DepEdge::new(2, 2)),
        Err(BoardKernelError::DependencyCycleDetected)
    );
    // Equal-rank edge (1 -> 2, both rank 20) rejected
    assert_eq!(
        admit_dep_edge_preserving_ranks(4, &ranks, &mut edges, DepEdge::new(1, 2)),
        Err(BoardKernelError::DependencyCycleDetected)
    );
    // Multi-hop back-edge (3 -> 0) rejected
    assert_eq!(
        admit_dep_edge_preserving_ranks(4, &ranks, &mut edges, DepEdge::new(3, 0)),
        Err(BoardKernelError::DependencyCycleDetected)
    );
    assert_eq!(edges.len(), 4);
}

#[test]
fn test_beads_bounded_reachability_cycle_detection_multi_hop() {
    // Chain of 6 nodes: 0 -> 1 -> 2 -> 3 -> 4 -> 5
    let edges = [
        DepEdge::new(0, 1),
        DepEdge::new(1, 2),
        DepEdge::new(2, 3),
        DepEdge::new(3, 4),
        DepEdge::new(4, 5),
    ];

    assert!(is_reachable_within_steps(6, &edges, 0, 5, 5));
    assert!(!is_reachable_within_steps(6, &edges, 0, 5, 4));
    assert!(!is_reachable_within_steps(6, &edges, 5, 0, 6));

    // Forward transitive chord 0 -> 5 creates no cycle and is admitted
    assert_eq!(
        can_add_edge_bounded_acyclic(6, &edges, DepEdge::new(0, 5)),
        Ok(())
    );

    // Self-loop, 2-cycle, 3-cycle, and 6-cycle are all rejected fail-closed
    for cyclic in [
        DepEdge::new(4, 4),
        DepEdge::new(2, 1),
        DepEdge::new(3, 1),
        DepEdge::new(5, 0),
    ] {
        assert_eq!(
            can_add_edge_bounded_acyclic(6, &edges, cyclic),
            Err(BoardKernelError::DependencyCycleDetected),
            "expected cycle rejection for {cyclic:?}"
        );
    }

    // Out-of-bounds candidate rejected with InvalidDagIndex
    assert_eq!(
        can_add_edge_bounded_acyclic(6, &edges, DepEdge::new(0, 6)),
        Err(BoardKernelError::InvalidDagIndex)
    );
}

#[test]
fn test_verified_non_vacuity_proof_witness_traces_execute_cleanly() {
    verified_trace_watermark_and_rollup_provenance();
    verified_trace_dibs_path_vs_symbol_overlap_and_ttl_expiry();
    verified_trace_halt_and_moderator_unhalt();
    verified_trace_beads_claim_ready_and_dag_cycle_rejection();

    let scope_path = TurfScope::FilePath {
        board_id: 1,
        file_hash: FileHash::new(55),
    };
    let scope_sym = TurfScope::FileSymbol {
        board_id: 1,
        file_hash: FileHash::new(55),
        sym_hash: SymbolHash::new(89),
    };
    let mut gov = BoardGovernanceState::new(Watermark::new(0));
    gov.acquire_dibs(AgentId::new(1), false, scope_path, 5)
        .unwrap();
    assert_eq!(
        theorem_dibs_hierarchical_mutual_exclusion(
            &mut gov,
            AgentId::new(1),
            AgentId::new(2),
            scope_path,
            scope_sym,
            0,
            5,
        ),
        WriteGateDecision::BlockedByDibs {
            holder: AgentId::new(1)
        }
    );

    gov.set_halt(false, true).unwrap();
    assert_eq!(
        theorem_halt_soundness_and_moderator_only_unhalt(&mut gov, AgentId::new(2), scope_sym),
        WriteGateDecision::BlockedByHalt
    );

    let mut bead = BeadRecord::new_open(77, BeadPriority(1)).unwrap();
    assert_eq!(
        theorem_beads_atomic_claim_mutual_exclusion(&mut bead, AgentId::new(1), AgentId::new(2)),
        Ok(())
    );
}
