use vstd::prelude::*;

#[cfg(verus_only)]
use crate::protocol::{CoordinatorDecision, fenced_write_admitted_spec};
#[cfg(verus_only)]
use crate::types::NodeMoveMode;
use crate::{
    protocol::{Move2pcMachine, SourceNodeState, init_move, validate_fenced_write_on_node},
    types::{
        LeaseEpoch, MoveKernelError, MoveTxId, NodeId, PayloadDigest256, SessionRev, WriterId,
    },
};

verus! {

/// Sum type enumerating every mutating transition of `Move2pcMachine` for universal
/// inductive step verification (`Inv && Step ==> Inv`).
#[derive(Debug, Clone, Copy)]
pub enum MoveTransitionStep {
    PrepareSource,
    PrepareDest {
        staged_rev: SessionRev,
        staged_digest: PayloadDigest256,
    },
    DecideCommit {
        new_dest_writer: WriterId,
    },
    CommitDest {
        new_dest_writer: WriterId,
    },
    FinalizeSourceMovedOut,
    DecideAndAbort {
        restored_writer: WriterId,
    },
}

// ============================================================================
// Theorem 1 — Mutual Exclusion / Split-Brain Impossibility
// ============================================================================

/// **Theorem 1a (Invariant Implies Mutual Exclusion)**:
/// In any state satisfying `m.inv()`, `source` and `dest` can NEVER simultaneously permit
/// mutation, nor can both hold `lease_valid == true`.
pub proof fn theorem_1_inv_implies_mutual_exclusion(m: &Move2pcMachine)
    requires
        m.inv(),
    ensures
        !(m.source.mode.permits_mutation_spec() && m.dest.mode.permits_mutation_spec()),
        !(m.source.lease_valid && m.dest.lease_valid),
{
}

/// **Theorem 1b (No Simultaneous Fenced Writes Across Nodes)**:
/// Under `m.inv()`, no pair of writer CAS requests can simultaneously pass fenced write
/// validation on `source` and `dest`.
pub proof fn theorem_1_no_dual_fenced_writes(
    m: &Move2pcMachine,
    src_expected_rev: SessionRev,
    src_writer: WriterId,
    src_epoch: LeaseEpoch,
    dst_expected_rev: SessionRev,
    dst_writer: WriterId,
    dst_epoch: LeaseEpoch,
)
    requires
        m.inv(),
    ensures
        !(fenced_write_admitted_spec(
            m.source.mode,
            m.source.rev,
            m.source.lease_holder,
            m.source.lease_epoch,
            m.source.lease_valid,
            src_expected_rev,
            src_writer,
            src_epoch,
        ) && fenced_write_admitted_spec(
            m.dest.mode,
            m.dest.rev,
            m.dest.lease_holder,
            m.dest.lease_epoch,
            m.dest.lease_valid,
            dst_expected_rev,
            dst_writer,
            dst_epoch,
        )),
{
    theorem_1_inv_implies_mutual_exclusion(m);
}

/// **Theorem 1c (`Init ==> Inv` and Mutual Exclusion)**:
/// Every accepted `init_move` establishes `m.inv()` and mutual exclusion.
pub fn theorem_1_init_establishes_inv_and_mutual_exclusion(
    tx_id: MoveTxId,
    source: SourceNodeState,
    dest_node_id: NodeId,
    initial_dest_epoch: LeaseEpoch,
) -> (res: Result<Move2pcMachine, MoveKernelError>)
    ensures
        res.is_ok() ==> (
            res.unwrap().inv()
            && !(res.unwrap().source.mode.permits_mutation_spec()
                && res.unwrap().dest.mode.permits_mutation_spec())
        ),
{
    init_move(tx_id, source, dest_node_id, initial_dest_epoch)
}

/// **Theorem 1d (`Inv && Step ==> Inv` and Mutual Exclusion Across Every Transition)**:
/// Executing ANY transition (`prepare_source`, `prepare_dest`, `decide_commit`, `commit_dest`,
/// `finalize_source_moved_out`, or `decide_and_abort`) from an `inv()` state preserves `inv()`,
/// preserves split-brain impossibility, and never decreases either node's `lease_epoch`.
pub fn theorem_1_step_preserves_inv_and_mutual_exclusion(
    m: &mut Move2pcMachine,
    step: MoveTransitionStep,
) -> (res: Result<(), MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
        !(final(m).source.mode.permits_mutation_spec()
            && final(m).dest.mode.permits_mutation_spec()),
        !(final(m).source.lease_valid && final(m).dest.lease_valid),
        res.is_err() ==> *final(m) == *old(m),
        final(m).source.lease_epoch.0 >= old(m).source.lease_epoch.0,
        final(m).dest.lease_epoch.0 >= old(m).dest.lease_epoch.0,
{
    match step {
        MoveTransitionStep::PrepareSource => match m.prepare_source() {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
        MoveTransitionStep::PrepareDest { staged_rev, staged_digest } => {
            match m.prepare_dest(staged_rev, staged_digest) {
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            }
        }
        MoveTransitionStep::DecideCommit { new_dest_writer } => m.decide_commit(new_dest_writer),
        MoveTransitionStep::CommitDest { new_dest_writer } => match m.commit_dest(new_dest_writer) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        },
        MoveTransitionStep::FinalizeSourceMovedOut => m.finalize_source_moved_out(),
        MoveTransitionStep::DecideAndAbort { restored_writer } => {
            match m.decide_and_abort(restored_writer) {
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            }
        }
    }
}

// ============================================================================
// Theorem 2 — Lossless Snapshot Preservation on Commit
// ============================================================================

/// **Theorem 2 (Lossless Snapshot Preservation on Commit)**:
/// Whenever `m.inv()` holds and `m.dest.mode == NodeMoveMode::Active`, destination holds the
/// exact expected session revision and 256-bit snapshot digest, coordinator decision is
/// `CoordinatorDecision::Commit`, and `source` is strictly barred from mutation.
pub proof fn theorem_2_lossless_snapshot_preservation_on_commit(m: &Move2pcMachine)
    requires
        m.inv(),
        m.dest.mode == NodeMoveMode::Active,
    ensures
        m.dest.rev == m.expected_rev,
        m.dest.snapshot_digest == m.expected_digest,
        m.decision == CoordinatorDecision::Commit,
        !m.source.mode.permits_mutation_spec(),
        !m.source.lease_valid,
        m.source.rev == m.expected_rev,
        m.source.snapshot_digest == m.expected_digest,
{
}

// ============================================================================
// Theorem 3 — Monotonic Lease Fencing
// ============================================================================

/// **Theorem 3a (Monotonic Lease Fencing on `prepare_source`)**:
/// Whenever `prepare_source` succeeds, either `m` took the idempotent no-op retry branch
/// (`*final(m) == *old(m)`) or `source.lease_epoch` strictly increased, immediately rejecting
/// any writer still presenting the pre-prepare epoch.
pub fn verified_theorem_3_monotonic_fencing_prepare_source(
    m: &mut Move2pcMachine,
) -> (res: Result<LeaseEpoch, MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
        res.is_ok() ==> (
            *final(m) == *old(m)
            || (final(m).source.lease_epoch.0 > old(m).source.lease_epoch.0
                && res.unwrap() == final(m).source.lease_epoch)
        ),
        res.is_err() ==> *final(m) == *old(m),
{
    m.prepare_source()
}

/// **Theorem 3b (Monotonic Lease Fencing on `commit_dest`)**:
/// Whenever `commit_dest` succeeds, either `m` took the idempotent no-op retry branch
/// (`*final(m) == *old(m)`) or `dest.lease_epoch` strictly increased.
pub fn verified_theorem_3_monotonic_fencing_commit_dest(
    m: &mut Move2pcMachine,
    new_dest_writer: WriterId,
) -> (res: Result<LeaseEpoch, MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
        res.is_ok() ==> (
            *final(m) == *old(m)
            || (final(m).dest.lease_epoch.0 > old(m).dest.lease_epoch.0
                && res.unwrap() == final(m).dest.lease_epoch)
        ),
        res.is_err() ==> *final(m) == *old(m),
{
    m.commit_dest(new_dest_writer)
}

/// **Theorem 3c (Monotonic Lease Fencing on `decide_and_abort` + Pre-Move Writer Rejection)**:
/// Whenever `decide_and_abort` transitions from `Pending` to `Abort`, `source.lease_epoch`
/// strictly increases so any pre-move writer presenting `stale_epoch <= pre_abort_epoch` is
/// fenced out with `MoveKernelError::StaleSourceFence` even after `source` returns to `Active`.
pub fn verified_theorem_3_monotonic_fencing_decide_and_abort(
    m: &mut Move2pcMachine,
    restored_writer: WriterId,
    stale_writer: WriterId,
    stale_epoch: LeaseEpoch,
) -> (res: Result<LeaseEpoch, MoveKernelError>)
    requires
        old(m).inv(),
        stale_epoch.0 <= old(m).source.lease_epoch.0,
    ensures
        final(m).inv(),
        res.is_ok() ==> (
            *final(m) == *old(m)
            || (final(m).source.lease_epoch.0 > old(m).source.lease_epoch.0
                && res.unwrap() == final(m).source.lease_epoch)
        ),
        (old(m).decision == CoordinatorDecision::Pending && res.is_ok()) ==> (
            final(m).source.lease_epoch.0 > stale_epoch.0
            && !fenced_write_admitted_spec(
                final(m).source.mode,
                final(m).source.rev,
                final(m).source.lease_holder,
                final(m).source.lease_epoch,
                final(m).source.lease_valid,
                final(m).source.rev,
                stale_writer,
                stale_epoch,
            )
        ),
        res.is_err() ==> *final(m) == *old(m),
{
    let pre_decision = m.decision;
    let res = m.decide_and_abort(restored_writer);
    if let Ok(_new_ep) = res {
        if let crate::protocol::CoordinatorDecision::Pending = pre_decision {
            let _fenced_check = validate_fenced_write_on_node(
                m.source.mode,
                m.source.rev,
                m.source.lease_holder,
                m.source.lease_epoch,
                m.source.lease_valid,
                m.source.rev,
                stale_writer,
                stale_epoch,
            );
            assert(_fenced_check == Err::<SessionRev, MoveKernelError>(MoveKernelError::StaleSourceFence));
        }
    }
    res
}

// ============================================================================
// Theorem 4 — Idempotency Across All Six Mutating Transitions
// ============================================================================

/// **Theorem 4a (Idempotency of `prepare_source`)**:
/// Calling `prepare_source` a second time after `Ok(ep1)` returns `Ok(ep1)` and leaves
/// `(mode, rev, snapshot_digest)` (and full machine state) identical.
pub fn verified_theorem_4_idempotency_prepare_source(
    m: &mut Move2pcMachine,
) -> (res: Result<LeaseEpoch, MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
{
    match m.prepare_source() {
        Err(e) => Err(e),
        Ok(_ep1) => {
            let ghost snap = *m;
            let r2 = m.prepare_source();
            assert(r2 == Ok::<LeaseEpoch, MoveKernelError>(_ep1));
            assert(*m == snap);
            assert(m.source.mode == snap.source.mode);
            assert(m.source.rev == snap.source.rev);
            assert(m.source.snapshot_digest == snap.source.snapshot_digest);
            assert(m.dest.mode == snap.dest.mode);
            assert(m.dest.rev == snap.dest.rev);
            assert(m.dest.snapshot_digest == snap.dest.snapshot_digest);
            r2
        }
    }
}

/// **Theorem 4b (Idempotency of `prepare_dest`)**:
/// Calling `prepare_dest` a second time with identical `(staged_rev, staged_digest)` after
/// `Ok(ep1)` returns `Ok(ep1)` and leaves `(mode, rev, snapshot_digest)` identical.
pub fn verified_theorem_4_idempotency_prepare_dest(
    m: &mut Move2pcMachine,
    staged_rev: SessionRev,
    staged_digest: PayloadDigest256,
) -> (res: Result<LeaseEpoch, MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
{
    match m.prepare_dest(staged_rev, staged_digest) {
        Err(e) => Err(e),
        Ok(_ep1) => {
            let ghost snap = *m;
            let r2 = m.prepare_dest(staged_rev, staged_digest);
            assert(r2 == Ok::<LeaseEpoch, MoveKernelError>(_ep1));
            assert(*m == snap);
            assert(m.source.mode == snap.source.mode);
            assert(m.source.rev == snap.source.rev);
            assert(m.source.snapshot_digest == snap.source.snapshot_digest);
            assert(m.dest.mode == snap.dest.mode);
            assert(m.dest.rev == snap.dest.rev);
            assert(m.dest.snapshot_digest == snap.dest.snapshot_digest);
            r2
        }
    }
}

/// **Theorem 4c (Idempotency of `decide_commit`)**:
/// Calling `decide_commit` a second time with identical `new_dest_writer` after `Ok(())`
/// returns `Ok(())` and leaves `(mode, rev, snapshot_digest)` identical.
pub fn verified_theorem_4_idempotency_decide_commit(
    m: &mut Move2pcMachine,
    new_dest_writer: WriterId,
) -> (res: Result<(), MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
{
    match m.decide_commit(new_dest_writer) {
        Err(e) => Err(e),
        Ok(()) => {
            let ghost snap = *m;
            let r2 = m.decide_commit(new_dest_writer);
            assert(r2 == Ok::<(), MoveKernelError>(()));
            assert(*m == snap);
            assert(m.source.mode == snap.source.mode);
            assert(m.source.rev == snap.source.rev);
            assert(m.source.snapshot_digest == snap.source.snapshot_digest);
            assert(m.dest.mode == snap.dest.mode);
            assert(m.dest.rev == snap.dest.rev);
            assert(m.dest.snapshot_digest == snap.dest.snapshot_digest);
            r2
        }
    }
}

/// **Theorem 4d (Idempotency of `commit_dest`)**:
/// Calling `commit_dest` a second time with identical `new_dest_writer` after `Ok(ep1)`
/// returns `Ok(ep1)` and leaves `(mode, rev, snapshot_digest)` identical.
pub fn verified_theorem_4_idempotency_commit_dest(
    m: &mut Move2pcMachine,
    new_dest_writer: WriterId,
) -> (res: Result<LeaseEpoch, MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
{
    match m.commit_dest(new_dest_writer) {
        Err(e) => Err(e),
        Ok(_ep1) => {
            let ghost snap = *m;
            let r2 = m.commit_dest(new_dest_writer);
            assert(r2 == Ok::<LeaseEpoch, MoveKernelError>(_ep1));
            assert(*m == snap);
            assert(m.source.mode == snap.source.mode);
            assert(m.source.rev == snap.source.rev);
            assert(m.source.snapshot_digest == snap.source.snapshot_digest);
            assert(m.dest.mode == snap.dest.mode);
            assert(m.dest.rev == snap.dest.rev);
            assert(m.dest.snapshot_digest == snap.dest.snapshot_digest);
            r2
        }
    }
}

/// **Theorem 4e (Idempotency of `finalize_source_moved_out`)**:
/// Calling `finalize_source_moved_out` a second time after `Ok(())` returns `Ok(())` and leaves
/// `(mode, rev, snapshot_digest)` identical.
pub fn verified_theorem_4_idempotency_finalize_source_moved_out(
    m: &mut Move2pcMachine,
) -> (res: Result<(), MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
{
    match m.finalize_source_moved_out() {
        Err(e) => Err(e),
        Ok(()) => {
            let ghost snap = *m;
            let r2 = m.finalize_source_moved_out();
            assert(r2 == Ok::<(), MoveKernelError>(()));
            assert(*m == snap);
            assert(m.source.mode == snap.source.mode);
            assert(m.source.rev == snap.source.rev);
            assert(m.source.snapshot_digest == snap.source.snapshot_digest);
            assert(m.dest.mode == snap.dest.mode);
            assert(m.dest.rev == snap.dest.rev);
            assert(m.dest.snapshot_digest == snap.dest.snapshot_digest);
            r2
        }
    }
}

/// **Theorem 4f (Idempotency of `decide_and_abort`)**:
/// Calling `decide_and_abort` a second time with identical `restored_writer` after `Ok(ep1)`
/// returns `Ok(ep1)` and leaves `(mode, rev, snapshot_digest)` identical.
pub fn verified_theorem_4_idempotency_decide_and_abort(
    m: &mut Move2pcMachine,
    restored_writer: WriterId,
) -> (res: Result<LeaseEpoch, MoveKernelError>)
    requires
        old(m).inv(),
    ensures
        final(m).inv(),
{
    match m.decide_and_abort(restored_writer) {
        Err(e) => Err(e),
        Ok(_ep1) => {
            let ghost snap = *m;
            let r2 = m.decide_and_abort(restored_writer);
            assert(r2 == Ok::<LeaseEpoch, MoveKernelError>(_ep1));
            assert(*m == snap);
            assert(m.source.mode == snap.source.mode);
            assert(m.source.rev == snap.source.rev);
            assert(m.source.snapshot_digest == snap.source.snapshot_digest);
            assert(m.dest.mode == snap.dest.mode);
            assert(m.dest.rev == snap.dest.rev);
            assert(m.dest.snapshot_digest == snap.dest.snapshot_digest);
            r2
        }
    }
}

// ============================================================================
// Theorem 5 — Non-Vacuity End-to-End Witnesses (Commit & Conservative Abort)
// ============================================================================

/// **Theorem 5a (Non-Vacuity: Complete End-to-End 2PC Move Trace)**:
/// Witnesses `Active/Unallocated -> PreparingMove/PreparedInbound -> Commit -> MovedOut/Active`,
/// verifying mutual exclusion, lossless snapshot preservation, fencing rejection on `source`,
/// refusal to abort after `Commit`, and write admission on `dest`.
pub fn verified_theorem_5_non_vacuity_complete_2pc_move() {
    let digest = PayloadDigest256::from_fill(0xA5);
    let src_writer = WriterId::new(11);
    let dst_writer = WriterId::new(22);
    let source = SourceNodeState::new_active(
        NodeId::new(1),
        SessionRev::new(42),
        digest,
        src_writer,
        LeaseEpoch::new(10),
    );

    // 1. Init: Active / Unallocated
    let init_res = init_move(MoveTxId::new(100), source, NodeId::new(2), LeaseEpoch::new(20));
    assert(init_res.is_ok());
    let mut m = init_res.unwrap();
    assert(m.inv());
    assert(m.source.mode == NodeMoveMode::Active);
    assert(m.dest.mode == NodeMoveMode::Unallocated);

    // Pre-prepare: active source writer succeeds, unallocated dest rejects writes
    let _src_pre_ok = m.source.validate_fenced_write(SessionRev::new(42), src_writer, LeaseEpoch::new(10));
    assert(_src_pre_ok == Ok::<SessionRev, MoveKernelError>(SessionRev(43)));
    let _dst_pre_err = m.dest.validate_fenced_write(SessionRev::new(0), dst_writer, LeaseEpoch::new(20));
    assert(_dst_pre_err == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked));

    // 2. Prepare Source: PreparingMove / Unallocated
    let _ps_res = m.prepare_source();
    assert(_ps_res == Ok::<LeaseEpoch, MoveKernelError>(LeaseEpoch(11)));
    assert(m.inv());
    assert(m.source.mode == NodeMoveMode::PreparingMove);

    // Source writer is immediately fenced out during PreparingMove
    let _src_prep_err = m.source.validate_fenced_write(SessionRev::new(42), src_writer, LeaseEpoch::new(10));
    assert(_src_prep_err == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked));

    // 3. Prepare Destination: PreparingMove / PreparedInbound
    let _pd_res = m.prepare_dest(SessionRev::new(42), digest);
    assert(_pd_res == Ok::<LeaseEpoch, MoveKernelError>(LeaseEpoch(21)));
    assert(m.inv());
    assert(m.dest.mode == NodeMoveMode::PreparedInbound);
    assert(!m.dest.mode.permits_mutation_spec());

    // Both nodes reject mutations during PreparingMove / PreparedInbound
    let _dst_prep_err = m.dest.validate_fenced_write(SessionRev::new(42), dst_writer, LeaseEpoch::new(21));
    assert(_dst_prep_err == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked));

    // 4. Coordinator Decides Commit
    let _dc_res = m.decide_commit(dst_writer);
    assert(_dc_res == Ok::<(), MoveKernelError>(()));
    assert(m.inv());
    assert(m.decision == CoordinatorDecision::Commit);

    // Conservative abort MUST now be refused with CommitAlreadyDecided
    let _abort_refused = m.decide_and_abort(src_writer);
    assert(_abort_refused == Err::<LeaseEpoch, MoveKernelError>(MoveKernelError::CommitAlreadyDecided));

    // 5. Commit Destination: PreparingMove / Active
    let _cd_res = m.commit_dest(dst_writer);
    assert(_cd_res == Ok::<LeaseEpoch, MoveKernelError>(LeaseEpoch(22)));
    assert(m.inv());
    assert(m.dest.mode == NodeMoveMode::Active);
    assert(m.dest.rev == SessionRev(42));
    assert(m.dest.snapshot_digest == digest);
    assert(!m.source.mode.permits_mutation_spec());

    // Destination now admits fenced writes at LeaseEpoch(22); source still blocks writes
    let _dst_active_ok = m.dest.validate_fenced_write(SessionRev::new(42), dst_writer, LeaseEpoch::new(22));
    assert(_dst_active_ok == Ok::<SessionRev, MoveKernelError>(SessionRev(43)));
    let _src_still_blocked = m.source.validate_fenced_write(SessionRev::new(42), src_writer, LeaseEpoch::new(11));
    assert(_src_still_blocked == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked));

    // 6. Finalize Source MovedOut: MovedOut / Active
    let _fin_res = m.finalize_source_moved_out();
    assert(_fin_res == Ok::<(), MoveKernelError>(()));
    assert(m.inv());
    assert(m.source.mode == NodeMoveMode::MovedOut);
    assert(m.dest.mode == NodeMoveMode::Active);
    assert(!m.source.lease_valid);

    // Source permanently blocks writes after MovedOut
    let _src_moved_err = m.source.validate_fenced_write(SessionRev::new(42), src_writer, LeaseEpoch::new(11));
    assert(_src_moved_err == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked));
}

/// **Theorem 5b (Non-Vacuity: Safe Conservative 2PC Abort Trace)**:
/// Witnesses `Active/Unallocated -> PreparingMove/PreparedInbound -> Abort -> Active/AbortedInbound`,
/// verifying that pre-move writer epochs stay fenced out on the restored `source` while the
/// restored writer at the newly bumped `LeaseEpoch` is admitted and `dest` blocks all writes.
pub fn verified_theorem_5_non_vacuity_conservative_2pc_abort() {
    let digest = PayloadDigest256::from_fill(0x5C);
    let old_writer = WriterId::new(1);
    let restored_writer = WriterId::new(2);
    let source = SourceNodeState::new_active(
        NodeId::new(10),
        SessionRev::new(7),
        digest,
        old_writer,
        LeaseEpoch::new(5),
    );

    // 1. Init: Active / Unallocated (source at epoch 5)
    let init_res = init_move(MoveTxId::new(200), source, NodeId::new(20), LeaseEpoch::new(0));
    assert(init_res.is_ok());
    let mut m = init_res.unwrap();
    assert(m.inv());

    // 2. Prepare Source: PreparingMove / Unallocated (source bumped to epoch 6)
    let _ps_res = m.prepare_source();
    assert(_ps_res == Ok::<LeaseEpoch, MoveKernelError>(LeaseEpoch(6)));

    // 3. Prepare Dest: PreparingMove / PreparedInbound (dest bumped to epoch 1)
    let _pd_res = m.prepare_dest(SessionRev::new(7), digest);
    assert(_pd_res == Ok::<LeaseEpoch, MoveKernelError>(LeaseEpoch(1)));
    assert(m.source.mode == NodeMoveMode::PreparingMove);
    assert(m.dest.mode == NodeMoveMode::PreparedInbound);

    // 4. Conservative Abort before Commit: Abort -> Active / AbortedInbound (source bumped to epoch 7)
    let _ab_res = m.decide_and_abort(restored_writer);
    assert(_ab_res == Ok::<LeaseEpoch, MoveKernelError>(LeaseEpoch(7)));
    assert(m.inv());
    assert(m.decision == CoordinatorDecision::Abort);
    assert(m.source.mode == NodeMoveMode::Active);
    assert(m.dest.mode == NodeMoveMode::AbortedInbound);
    assert(m.source.rev == SessionRev(7));
    assert(m.source.snapshot_digest == digest);

    // Pre-move writer at epoch 5 AND mid-prepare epoch 6 are BOTH fenced out!
    let _stale_ep5 = m.source.validate_fenced_write(SessionRev::new(7), old_writer, LeaseEpoch::new(5));
    assert(_stale_ep5 == Err::<SessionRev, MoveKernelError>(MoveKernelError::StaleSourceFence));
    let _stale_ep6 = m.source.validate_fenced_write(SessionRev::new(7), restored_writer, LeaseEpoch::new(6));
    assert(_stale_ep6 == Err::<SessionRev, MoveKernelError>(MoveKernelError::StaleSourceFence));

    // Restored writer at epoch 7 succeeds on source; AbortedInbound dest blocks mutations
    let _restored_ok = m.source.validate_fenced_write(SessionRev::new(7), restored_writer, LeaseEpoch::new(7));
    assert(_restored_ok == Ok::<SessionRev, MoveKernelError>(SessionRev(8)));
    let _aborted_dst_err = m.dest.validate_fenced_write(SessionRev::new(7), restored_writer, LeaseEpoch::new(1));
    assert(_aborted_dst_err == Err::<SessionRev, MoveKernelError>(MoveKernelError::SplitBrainBlocked));
}

} // verus!
