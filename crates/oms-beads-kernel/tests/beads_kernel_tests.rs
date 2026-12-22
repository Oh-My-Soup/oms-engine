use oms_beads_kernel::{
    AgentId, BeadId, BeadIssueType, BeadNode, BeadPriority, BeadRev, BeadStatus, BeadsGraphState,
    BeadsKernelError, DepEdge, DepKind, MAX_BEAD_PRIORITY, PageBounds, atomic_claim_bead,
    check_edge_would_create_cycle, close_bead, compute_page_bounds, effective_priority_step,
    is_reachable_exact,
    proof::invariants::{
        BeadsGraphStep, theorem_1_optimistic_cas_claim_mutual_exclusion,
        theorem_3_open_ready_blocked_exact_partition, theorem_4_blocker_close_auto_promotion,
        theorem_5_critical_path_priority_inheritance, theorem_6_epic_completion_rollup,
        theorem_7_paging_bounds_and_progress, theorem_graph_step_preserves_inv,
        verified_trace_dag_cycles_partition_and_auto_promotion,
        verified_trace_effective_priority_exact_minimum, verified_trace_paging_bounds,
        verified_trace_priority_step_and_epic_rollup, verified_trace_types_and_cas_lifecycle,
    },
    release_claim, reopen_bead,
};

#[test]
fn test_01_checked_id_rev_and_priority_bounds() {
    assert_eq!(MAX_BEAD_PRIORITY, 4);

    assert_eq!(BeadId::new(0).checked_next(), Ok(BeadId::new(1)));
    assert_eq!(
        BeadId::new(u64::MAX - 1).checked_next(),
        Ok(BeadId::new(u64::MAX))
    );
    assert_eq!(
        BeadId::new(u64::MAX).checked_next(),
        Err(BeadsKernelError::CounterOverflow)
    );

    assert_eq!(BeadRev::new(41).checked_next(), Ok(BeadRev::new(42)));
    assert_eq!(
        BeadRev::new(u64::MAX).checked_next(),
        Err(BeadsKernelError::CounterOverflow)
    );

    for raw in 0..=MAX_BEAD_PRIORITY {
        let p = BeadPriority::new_checked(raw).expect("0..=4 must be valid");
        assert!(p.is_valid());
        assert_eq!(p.0, raw);
    }
    for raw in (MAX_BEAD_PRIORITY + 1)..=u8::MAX {
        assert_eq!(
            BeadPriority::new_checked(raw),
            Err(BeadsKernelError::InvalidPriority)
        );
        assert!(!BeadPriority(raw).is_valid());
    }

    assert!(DepKind::Blocks.is_blocking());
    assert!(!DepKind::ParentChild.is_blocking());
    assert!(!DepKind::Related.is_blocking());
}

#[test]
fn test_02_optimistic_cas_claim_mutual_exclusion_and_stale_rev() {
    let alice = AgentId::new(1);
    let bob = AgentId::new(2);
    let p1 = BeadPriority::new_checked(1).unwrap();
    let mut bead = BeadNode::new_open(BeadId::new(10), BeadIssueType::Bug, p1, None).unwrap();

    // Wrong initial rev fails closed leaving bead byte-identical
    let snap0 = bead;
    assert_eq!(
        atomic_claim_bead(&mut bead, alice, BeadRev::new(1)),
        Err(BeadsKernelError::RevisionMismatch)
    );
    assert_eq!(bead, snap0);

    // Valid claim transitions to InProgress, assignee = Some(alice), rev 0 -> 1
    let r1 = atomic_claim_bead(&mut bead, alice, BeadRev::new(0)).unwrap();
    assert_eq!(r1, BeadRev::new(1));
    assert_eq!(bead.status, BeadStatus::InProgress);
    assert_eq!(bead.assignee, Some(alice));
    assert_eq!(bead.rev, r1);

    // Concurrent stale claim by Bob at rev 0 fails with RevisionMismatch
    let snap1 = bead;
    assert_eq!(
        atomic_claim_bead(&mut bead, bob, BeadRev::new(0)),
        Err(BeadsKernelError::RevisionMismatch)
    );
    assert_eq!(bead, snap1);

    // Foreign claim by Bob at current rev 1 fails with AlreadyClaimed { holder: alice }
    assert_eq!(
        atomic_claim_bead(&mut bead, bob, r1),
        Err(BeadsKernelError::AlreadyClaimed { holder: alice })
    );
    assert_eq!(bead, snap1);

    // Idempotent re-claim by Alice at rev 1 succeeds and bumps rev to 2
    let r2 = atomic_claim_bead(&mut bead, alice, r1).unwrap();
    assert_eq!(r2, BeadRev::new(2));
    assert_eq!(bead.assignee, Some(alice));
    assert_eq!(bead.status, BeadStatus::InProgress);

    // Counter overflow at u64::MAX fails closed leaving bead identical
    let mut max_bead = BeadNode::new(
        BeadId::new(11),
        BeadRev::new(u64::MAX),
        BeadIssueType::Task,
        BeadStatus::Open,
        p1,
        None,
        None,
    );
    let snap_max = max_bead;
    assert_eq!(
        atomic_claim_bead(&mut max_bead, alice, BeadRev::new(u64::MAX)),
        Err(BeadsKernelError::CounterOverflow)
    );
    assert_eq!(max_bead, snap_max);
}

#[test]
fn test_03_release_close_and_reopen_lifecycle_invariants() {
    let alice = AgentId::new(10);
    let bob = AgentId::new(20);
    let p2 = BeadPriority::new_checked(2).unwrap();
    let mut bead = BeadNode::new_open(BeadId::new(1), BeadIssueType::Feature, p2, None).unwrap();

    // Unclaimed bead cannot be released
    assert_eq!(
        release_claim(&mut bead, alice, BeadRev::new(0)),
        Err(BeadsKernelError::NotClaimHolder)
    );
    // Open bead cannot be reopened
    assert_eq!(
        reopen_bead(&mut bead, BeadRev::new(0)),
        Err(BeadsKernelError::BeadNotClosed)
    );

    // Claim -> unauthorized release rejected -> stale release rejected -> holder release ok
    let r1 = atomic_claim_bead(&mut bead, alice, BeadRev::new(0)).unwrap();
    assert_eq!(
        release_claim(&mut bead, bob, r1),
        Err(BeadsKernelError::NotClaimHolder)
    );
    assert_eq!(
        release_claim(&mut bead, alice, BeadRev::new(0)),
        Err(BeadsKernelError::RevisionMismatch)
    );
    let r2 = release_claim(&mut bead, alice, r1).unwrap();
    assert_eq!(r2, BeadRev::new(2));
    assert_eq!(bead.status, BeadStatus::Open);
    assert_eq!(bead.assignee, None);

    // Bob claims and closes -> assignee strictly cleared, rev bumped
    let r3 = atomic_claim_bead(&mut bead, bob, r2).unwrap();
    assert_eq!(
        reopen_bead(&mut bead, r3),
        Err(BeadsKernelError::BeadNotClosed)
    );
    let r4 = close_bead(&mut bead, r3).unwrap();
    assert_eq!(r4, BeadRev::new(4));
    assert_eq!(bead.status, BeadStatus::Closed);
    assert_eq!(bead.assignee, None);

    // Closed bead rejects claim and release
    assert_eq!(
        atomic_claim_bead(&mut bead, alice, r4),
        Err(BeadsKernelError::BeadClosed)
    );
    assert_eq!(
        release_claim(&mut bead, bob, r4),
        Err(BeadsKernelError::BeadClosed)
    );

    // Reopen transitions Closed -> Open, assignee = None, rev bumped
    assert_eq!(
        reopen_bead(&mut bead, r3),
        Err(BeadsKernelError::RevisionMismatch)
    );
    let r5 = reopen_bead(&mut bead, r4).unwrap();
    assert_eq!(r5, BeadRev::new(5));
    assert_eq!(bead.status, BeadStatus::Open);
    assert_eq!(bead.assignee, None);
}

#[test]
fn test_04_dag_edge_admission_rejects_self_loops_duplicates_and_cycles() {
    let mut g = BeadsGraphState::new();
    let p = BeadPriority::new_checked(2).unwrap();
    for id in 1..=5 {
        g.add_bead(BeadId::new(id), BeadIssueType::Task, p, None)
            .unwrap();
    }

    // Out of bounds rejected
    assert_eq!(
        g.add_blocking_edge(0, 5),
        Err(BeadsKernelError::InvalidBeadIndex)
    );
    assert_eq!(
        g.add_blocking_edge(5, 0),
        Err(BeadsKernelError::InvalidBeadIndex)
    );

    // Self-loop rejected
    assert_eq!(
        g.add_blocking_edge(2, 2),
        Err(BeadsKernelError::DependencyCycleDetected)
    );

    // Build diamond + chain: 0 -> 1, 0 -> 2, 1 -> 3, 2 -> 3, 3 -> 4
    assert_eq!(g.add_blocking_edge(0, 1), Ok(()));
    assert_eq!(g.add_blocking_edge(0, 2), Ok(()));
    assert_eq!(g.add_blocking_edge(1, 3), Ok(()));
    assert_eq!(g.add_blocking_edge(2, 3), Ok(()));
    assert_eq!(g.add_blocking_edge(3, 4), Ok(()));

    // Duplicate edge rejected
    assert_eq!(
        g.add_blocking_edge(0, 1),
        Err(BeadsKernelError::DuplicateEdge)
    );

    // 2-cycle (1 -> 0), 3-cycle (3 -> 0), and 4-cycle (4 -> 0) all rejected
    assert_eq!(
        g.add_blocking_edge(1, 0),
        Err(BeadsKernelError::DependencyCycleDetected)
    );
    assert_eq!(
        g.add_blocking_edge(3, 0),
        Err(BeadsKernelError::DependencyCycleDetected)
    );
    assert_eq!(
        g.add_blocking_edge(4, 0),
        Err(BeadsKernelError::DependencyCycleDetected)
    );
    assert_eq!(
        g.add_blocking_edge(4, 2),
        Err(BeadsKernelError::DependencyCycleDetected)
    );
    assert_eq!(g.edges.len(), 5);
}

#[test]
fn test_05_stateless_check_edge_would_create_cycle_for_sqlite_tx() {
    let edges = vec![DepEdge::new(0, 1), DepEdge::new(1, 2), DepEdge::new(2, 3)];

    assert!(is_reachable_exact(4, &edges, 0, 3));
    assert!(!is_reachable_exact(4, &edges, 3, 0));
    assert!(!is_reachable_exact(4, &edges, 0, 4));

    // Valid shortcut 0 -> 3 (forms triangle DAG, not a cycle)
    assert_eq!(check_edge_would_create_cycle(4, &edges, 0, 3), Ok(()));
    // Self-loop rejected
    assert_eq!(
        check_edge_would_create_cycle(4, &edges, 1, 1),
        Err(BeadsKernelError::DependencyCycleDetected)
    );
    // 4-cycle 3 -> 0 rejected
    assert_eq!(
        check_edge_would_create_cycle(4, &edges, 3, 0),
        Err(BeadsKernelError::DependencyCycleDetected)
    );
    // Out-of-bounds endpoint rejected
    assert_eq!(
        check_edge_would_create_cycle(4, &edges, 0, 4),
        Err(BeadsKernelError::InvalidBeadIndex)
    );
    // Out-of-bounds existing edge rejected
    let bad_edges = vec![DepEdge::new(0, 99)];
    assert_eq!(
        check_edge_would_create_cycle(4, &bad_edges, 1, 2),
        Err(BeadsKernelError::InvalidBeadIndex)
    );
}

#[test]
fn test_06_exact_ready_and_blocked_partition_of_open_beads() {
    let mut g = BeadsGraphState::new();
    let p = BeadPriority::new_checked(2).unwrap();
    for id in 1..=6 {
        g.add_bead(BeadId::new(id), BeadIssueType::Task, p, None)
            .unwrap();
    }
    // 0: Open, blocked by 1 (Open) -> Blocked
    // 1: Open, no blockers -> Ready
    // 2: InProgress, no blockers -> neither Ready nor Blocked
    // 3: InProgress, blocked by 1 (Open) -> Blocked (not Ready)
    // 4: Closed -> neither Ready nor Blocked
    // 5: Open, blocked by 4 (Closed) -> Ready
    g.add_blocking_edge(0, 1).unwrap();
    g.add_blocking_edge(3, 1).unwrap();
    g.add_blocking_edge(5, 4).unwrap();
    g.claim_bead(2, AgentId::new(1), BeadRev::new(0)).unwrap();
    g.claim_bead(3, AgentId::new(2), BeadRev::new(0)).unwrap();
    g.close_bead_at(4, BeadRev::new(0)).unwrap();

    let (ready, blocked) = g.collect_ready_and_blocked();
    assert_eq!(ready, vec![1, 5]);
    assert_eq!(blocked, vec![0, 3]);

    // Verify exact partition across all Open beads and mutual exclusion everywhere
    for idx in 0..g.beads.len() {
        let r = g.is_bead_ready(idx);
        let b = g.is_bead_blocked(idx);
        assert!(!(r && b), "ready and blocked must always be disjoint");
        if g.beads[idx].status == BeadStatus::Open {
            assert_eq!(r, !b, "open bead {idx} must be in Ready XOR Blocked");
        }
    }
    assert!(!g.is_bead_ready(99));
    assert!(!g.is_bead_blocked(99));
}

#[test]
fn test_07_blocker_close_auto_promotion_chain_and_multi_blocker() {
    let mut g = BeadsGraphState::new();
    let p = BeadPriority::new_checked(1).unwrap();
    // 0 depends on 1 AND 2; 3 is an independent ready bead
    for id in 1..=4 {
        g.add_bead(BeadId::new(id), BeadIssueType::Task, p, None)
            .unwrap();
    }
    g.add_blocking_edge(0, 1).unwrap();
    g.add_blocking_edge(0, 2).unwrap();

    assert!(g.is_bead_blocked(0) && !g.is_bead_ready(0));
    assert!(g.is_bead_ready(1));
    assert!(g.is_bead_ready(2));
    assert!(g.is_bead_ready(3));

    // Close blocker 1: bead 0 STILL blocked by 2; ready beads 2 & 3 remain ready!
    g.close_bead_at(1, BeadRev::new(0)).unwrap();
    assert!(g.is_bead_blocked(0) && !g.is_bead_ready(0));
    assert!(g.is_bead_ready(2));
    assert!(g.is_bead_ready(3));
    assert!(!g.is_bead_blocked(1) && !g.is_bead_ready(1));

    // Close final blocker 2: bead 0 auto-promotes from Blocked to Ready!
    g.close_bead_at(2, BeadRev::new(0)).unwrap();
    assert!(g.is_bead_ready(0) && !g.is_bead_blocked(0));
    assert!(g.is_bead_ready(3));
}

#[test]
fn test_08_critical_path_priority_inheritance_step_and_fixed_point() {
    let mut g = BeadsGraphState::new();
    // Chain 0 (P0) -> 1 (P3) -> 2 (P4) -> 3 (P2), plus isolated 4 (P4)
    g.add_bead(
        BeadId::new(1),
        BeadIssueType::Bug,
        BeadPriority::new_checked(0).unwrap(),
        None,
    )
    .unwrap();
    g.add_bead(
        BeadId::new(2),
        BeadIssueType::Task,
        BeadPriority::new_checked(3).unwrap(),
        None,
    )
    .unwrap();
    g.add_bead(
        BeadId::new(3),
        BeadIssueType::Chore,
        BeadPriority::new_checked(4).unwrap(),
        None,
    )
    .unwrap();
    g.add_bead(
        BeadId::new(4),
        BeadIssueType::Task,
        BeadPriority::new_checked(2).unwrap(),
        None,
    )
    .unwrap();
    g.add_bead(
        BeadId::new(5),
        BeadIssueType::Chore,
        BeadPriority::new_checked(4).unwrap(),
        None,
    )
    .unwrap();

    // Add edges in reverse topological order to force multi-pass propagation
    g.add_blocking_edge(2, 3).unwrap();
    g.add_blocking_edge(1, 2).unwrap();
    g.add_blocking_edge(0, 1).unwrap();

    // Single pass propagates one hop per reverse edge
    let mut step_eff: Vec<BeadPriority> = g.beads.iter().map(|b| b.priority).collect();
    assert!(effective_priority_step(&mut step_eff, &g.edges));
    assert_eq!(step_eff[0], BeadPriority(0));
    assert_eq!(step_eff[1], BeadPriority(0));
    assert_eq!(step_eff[2], BeadPriority(3));
    assert_eq!(step_eff[3], BeadPriority(2));
    assert_eq!(step_eff[4], BeadPriority(4));

    // Full fixed point promotes entire critical chain to P0 while leaving node 4 at P4
    let eff = g.compute_effective_priorities();
    assert_eq!(eff[0], BeadPriority(0));
    assert_eq!(eff[1], BeadPriority(0));
    assert_eq!(eff[2], BeadPriority(0));
    assert_eq!(eff[3], BeadPriority(0));
    assert_eq!(eff[4], BeadPriority(4));
    for (i, p) in eff.iter().enumerate() {
        assert!(p.is_valid());
        assert!(p.0 <= g.beads[i].priority.0);
    }
}

#[test]
fn test_09_parent_epic_completion_rollup_and_progress() {
    let mut g = BeadsGraphState::new();
    let p = BeadPriority::new_checked(2).unwrap();

    // Out-of-bounds epic is never complete
    assert!(!g.is_epic_complete(0));
    assert_eq!(g.epic_child_progress(0), (0, 0));

    let epic = g
        .add_bead(BeadId::new(1), BeadIssueType::Epic, p, None)
        .unwrap();
    // Empty epic is vacuously complete
    assert!(g.is_epic_complete(epic));
    assert_eq!(g.epic_child_progress(epic), (0, 0));

    let c1 = g
        .add_bead(BeadId::new(2), BeadIssueType::Task, p, Some(epic))
        .unwrap();
    let c2 = g
        .add_bead(BeadId::new(3), BeadIssueType::Bug, p, Some(epic))
        .unwrap();
    let c3 = g
        .add_bead(BeadId::new(4), BeadIssueType::Feature, p, Some(epic))
        .unwrap();
    let _unrelated = g
        .add_bead(BeadId::new(5), BeadIssueType::Chore, p, None)
        .unwrap();

    assert!(!g.is_epic_complete(epic));
    assert_eq!(g.epic_child_progress(epic), (0, 3));

    let r1 = g.close_bead_at(c1, BeadRev::new(0)).unwrap();
    assert!(!g.is_epic_complete(epic));
    assert_eq!(g.epic_child_progress(epic), (1, 3));

    g.close_bead_at(c2, BeadRev::new(0)).unwrap();
    assert!(!g.is_epic_complete(epic));
    assert_eq!(g.epic_child_progress(epic), (2, 3));

    g.close_bead_at(c3, BeadRev::new(0)).unwrap();
    assert!(g.is_epic_complete(epic));
    assert_eq!(g.epic_child_progress(epic), (3, 3));

    // Reopening a child makes the epic incomplete again
    g.reopen_bead_at(c1, r1).unwrap();
    assert!(!g.is_epic_complete(epic));
    assert_eq!(g.epic_child_progress(epic), (2, 3));
}

#[test]
fn test_10_graph_monotonic_id_and_parent_validation() {
    let mut g = BeadsGraphState::new();
    let valid_p = BeadPriority::new_checked(2).unwrap();

    // Invalid priority rejected
    assert_eq!(
        g.add_bead(BeadId::new(1), BeadIssueType::Task, BeadPriority(5), None),
        Err(BeadsKernelError::InvalidPriority)
    );
    // Out-of-bounds parent rejected
    assert_eq!(
        g.add_bead(BeadId::new(1), BeadIssueType::Task, valid_p, Some(0)),
        Err(BeadsKernelError::InvalidBeadIndex)
    );
    assert_eq!(g.beads.len(), 0);

    assert_eq!(
        g.add_bead(BeadId::new(10), BeadIssueType::Epic, valid_p, None),
        Ok(0)
    );
    // Non-increasing ID rejected (equal and smaller)
    assert_eq!(
        g.add_bead(BeadId::new(10), BeadIssueType::Task, valid_p, Some(0)),
        Err(BeadsKernelError::NonMonotonicBeadId)
    );
    assert_eq!(
        g.add_bead(BeadId::new(9), BeadIssueType::Task, valid_p, Some(0)),
        Err(BeadsKernelError::NonMonotonicBeadId)
    );
    // Self/out-of-bounds parent rejected
    assert_eq!(
        g.add_bead(BeadId::new(11), BeadIssueType::Task, valid_p, Some(1)),
        Err(BeadsKernelError::InvalidBeadIndex)
    );
    assert_eq!(g.beads.len(), 1);
}

#[test]
fn test_11_paging_bounds_normal_and_multi_page_walk() {
    let total = 250;
    let page_size = 80;
    let mut offset = 0;
    let mut pages = Vec::new();
    loop {
        let bounds = compute_page_bounds(total, offset, page_size);
        assert!(bounds.start <= bounds.end);
        assert!(bounds.end <= total);
        assert!(bounds.page_len() <= page_size);
        assert_eq!(bounds.has_more, bounds.end < total);
        pages.push(bounds);
        match bounds.next_offset() {
            Some(next) => {
                assert!(next > offset);
                offset = next;
            }
            None => break,
        }
    }
    assert_eq!(
        pages,
        vec![
            PageBounds {
                start: 0,
                end: 80,
                has_more: true
            },
            PageBounds {
                start: 80,
                end: 160,
                has_more: true
            },
            PageBounds {
                start: 160,
                end: 240,
                has_more: true
            },
            PageBounds {
                start: 240,
                end: 250,
                has_more: false
            },
        ]
    );
}

#[test]
fn test_12_paging_bounds_edge_cases_and_usize_max_overflow_immunity() {
    // Empty payload
    assert_eq!(
        compute_page_bounds(0, 0, 8_000),
        PageBounds {
            start: 0,
            end: 0,
            has_more: false
        }
    );
    assert_eq!(
        compute_page_bounds(0, 100, 8_000),
        PageBounds {
            start: 0,
            end: 0,
            has_more: false
        }
    );
    // Exact boundary and past-end offset
    assert_eq!(
        compute_page_bounds(100, 100, 8_000),
        PageBounds {
            start: 100,
            end: 100,
            has_more: false
        }
    );
    assert_eq!(
        compute_page_bounds(100, 999, 8_000),
        PageBounds {
            start: 100,
            end: 100,
            has_more: false
        }
    );
    // Zero page size
    let zero_cap = compute_page_bounds(100, 10, 0);
    assert_eq!(
        zero_cap,
        PageBounds {
            start: 10,
            end: 10,
            has_more: true
        }
    );
    assert_eq!(zero_cap.page_len(), 0);
    // Extreme usize::MAX boundary — zero overflow!
    assert_eq!(
        compute_page_bounds(usize::MAX, usize::MAX - 5, 8_000),
        PageBounds {
            start: usize::MAX - 5,
            end: usize::MAX,
            has_more: false
        }
    );
    assert_eq!(
        compute_page_bounds(usize::MAX, usize::MAX - 10_000, 8_000),
        PageBounds {
            start: usize::MAX - 10_000,
            end: usize::MAX - 2_000,
            has_more: true,
        }
    );
    assert_eq!(
        compute_page_bounds(usize::MAX, usize::MAX, usize::MAX),
        PageBounds {
            start: usize::MAX,
            end: usize::MAX,
            has_more: false
        }
    );
}

#[test]
fn test_13_universal_graph_step_end_to_end_workflow() {
    let mut g = BeadsGraphState::new();
    let p1 = BeadPriority::new_checked(1).unwrap();
    let p3 = BeadPriority::new_checked(3).unwrap();
    let alice = AgentId::new(7);

    assert_eq!(
        theorem_graph_step_preserves_inv(
            &mut g,
            BeadsGraphStep::AddBead {
                id: BeadId::new(1),
                issue_type: BeadIssueType::Epic,
                priority: p1,
                parent_idx: None,
            },
        ),
        Ok(())
    );
    assert_eq!(
        theorem_graph_step_preserves_inv(
            &mut g,
            BeadsGraphStep::AddBead {
                id: BeadId::new(2),
                issue_type: BeadIssueType::Task,
                priority: p3,
                parent_idx: Some(0),
            },
        ),
        Ok(())
    );
    assert_eq!(
        theorem_graph_step_preserves_inv(
            &mut g,
            BeadsGraphStep::AddBlockingEdge {
                child_idx: 0,
                blocker_idx: 1,
            },
        ),
        Ok(())
    );
    assert_eq!(
        theorem_graph_step_preserves_inv(
            &mut g,
            BeadsGraphStep::AddBlockingEdge {
                child_idx: 1,
                blocker_idx: 0,
            },
        ),
        Err(BeadsKernelError::DependencyCycleDetected)
    );
    assert_eq!(
        theorem_graph_step_preserves_inv(
            &mut g,
            BeadsGraphStep::ClaimBead {
                idx: 1,
                claimer: alice,
                expected_rev: BeadRev::new(0),
            },
        ),
        Ok(())
    );
    assert_eq!(
        theorem_graph_step_preserves_inv(
            &mut g,
            BeadsGraphStep::ReleaseClaim {
                idx: 1,
                caller: alice,
                expected_rev: BeadRev::new(1),
            },
        ),
        Ok(())
    );
    assert_eq!(
        theorem_graph_step_preserves_inv(
            &mut g,
            BeadsGraphStep::CloseBead {
                idx: 1,
                expected_rev: BeadRev::new(2),
            },
        ),
        Ok(())
    );
    assert!(g.is_bead_ready(0));
    assert!(g.is_epic_complete(0));
    assert_eq!(
        theorem_graph_step_preserves_inv(
            &mut g,
            BeadsGraphStep::ReopenBead {
                idx: 1,
                expected_rev: BeadRev::new(3),
            },
        ),
        Ok(())
    );
    assert!(g.is_bead_blocked(0));
    assert!(!g.is_epic_complete(0));
}

#[test]
fn test_14_verified_proof_theorems_runtime_execution() {
    let p0 = BeadPriority::new_checked(0).unwrap();
    let p3 = BeadPriority::new_checked(3).unwrap();
    let mut node = BeadNode::new_open(BeadId::new(1), BeadIssueType::Bug, p0, None).unwrap();
    assert_eq!(
        theorem_1_optimistic_cas_claim_mutual_exclusion(
            &mut node,
            AgentId::new(1),
            AgentId::new(2),
            BeadRev::new(0),
        ),
        Ok(BeadRev::new(1))
    );

    let mut g = BeadsGraphState::new();
    g.add_bead(BeadId::new(1), BeadIssueType::Epic, p0, None)
        .unwrap();
    g.add_bead(BeadId::new(2), BeadIssueType::Task, p3, Some(0))
        .unwrap();
    g.add_blocking_edge(0, 1).unwrap();

    assert_eq!(
        theorem_3_open_ready_blocked_exact_partition(&g, 0),
        (false, true)
    );
    assert_eq!(
        theorem_3_open_ready_blocked_exact_partition(&g, 1),
        (true, false)
    );

    let eff = theorem_5_critical_path_priority_inheritance(&g);
    assert_eq!(eff, vec![BeadPriority(0), BeadPriority(0)]);

    assert!(!theorem_6_epic_completion_rollup(&g, 0));
    assert_eq!(
        theorem_4_blocker_close_auto_promotion(&mut g, 1, 0, BeadRev::new(0)),
        Ok(BeadRev::new(1))
    );
    assert!(theorem_6_epic_completion_rollup(&g, 0));

    let page = theorem_7_paging_bounds_and_progress(1_000, 200, 300);
    assert_eq!(
        page,
        PageBounds {
            start: 200,
            end: 500,
            has_more: true
        }
    );
}

#[test]
fn test_15_verified_non_vacuity_traces_execute_cleanly() {
    verified_trace_types_and_cas_lifecycle();
    verified_trace_dag_cycles_partition_and_auto_promotion();
    verified_trace_effective_priority_exact_minimum();
    verified_trace_priority_step_and_epic_rollup();
    verified_trace_paging_bounds();
}
