use vstd::prelude::*;

#[cfg(verus_only)]
use crate::queue::{ContinuationStatus, QueueItemState};
use crate::{
    ids::{ConnectionEpoch, Digest256, KernelError},
    queue::{QueueKind, SteeringQueue},
};

verus! {

/// Proves zero duplication across all items in `SteeringQueue`.
pub proof fn lemma_queue_zero_duplication(q: &SteeringQueue, i: int, j: int)
    requires
        q.well_formed(),
        0 <= i < q.items_view().len(),
        0 <= j < q.items_view().len(),
        i != j,
    ensures
        q.items_view()[i].id != q.items_view()[j].id,
        q.items_view()[i].seq_no != q.items_view()[j].seq_no,
{
    if i < j {
        assert(q.items_view()[i].id.0 < q.items_view()[j].id.0);
    } else {
        assert(q.items_view()[j].id.0 < q.items_view()[i].id.0);
    }
}

/// Proves that an active live-steering item in `Uncertain` guarantees the affected
/// continuation epoch is invalidated (never `Valid`).
pub proof fn lemma_uncertain_invalidates_live_steering_continuation(
    q: &SteeringQueue,
    a: usize,
    ep: ConnectionEpoch,
)
    requires
        q.well_formed(),
        q.active_idx_spec() == Some(a),
        q.items_view()[a as int].state == QueueItemState::Uncertain,
        q.items_view()[a as int].submitted_epoch == Some(ep),
    ensures
        !q.is_continuation_valid_for(ep),
        q.continuation_spec() == (ContinuationStatus::Invalidated { epoch: ep }),
{
}

/// Verified executable non-vacuity trace (happy path):
/// `Queued -> Claimed -> Submitted -> Accepted -> Recorded`.
pub fn verified_queue_happy_path_trace() -> (res: Result<SteeringQueue, KernelError>)
    ensures
        res.is_ok(),
        res.unwrap().well_formed(),
        res.unwrap().items_view().len() == 1,
        res.unwrap().items_view()[0].state == QueueItemState::Recorded,
        !res.unwrap().fifo_frozen_spec(),
{
    let mut q = SteeringQueue::new();
    let ep1 = ConnectionEpoch::new(1);
    let _ = q.establish_continuation(ep1)?;
    let _idx = q.enqueue(QueueKind::Steering, Digest256::from_u64(1))?;
    assert(_idx == 0);
    assert(q.items_view()[0].state == QueueItemState::Queued);
    let _c0 = q.claim_next_queued()?;
    assert(_c0 == 0);
    let _ = q.submit_active(Some(ep1))?;
    let _ = q.accept_active()?;
    let _r0 = q.record_active()?;
    assert(_r0 == 0);
    Ok(q)
}

/// Verified executable non-vacuity trace (uncertainty + continuation invalidation + FIFO freeze):
/// `Queued -> Claimed -> Submitted(ep1) -> Uncertain (invalidates ep1) -> Restored (freezes FIFO)`,
/// blocking item 1 from leapfrogging item 0 with `Err(KernelError::FifoOrderFrozen)`.
pub fn verified_queue_uncertain_and_fifo_freeze_trace() -> (res: Result<SteeringQueue, KernelError>)
    ensures
        res.is_ok(),
        res.unwrap().well_formed(),
        res.unwrap().items_view().len() == 2,
        res.unwrap().fifo_frozen_spec(),
        res.unwrap().continuation_spec() == (ContinuationStatus::Invalidated { epoch: ConnectionEpoch(1) }),
        res.unwrap().items_view()[0].state == QueueItemState::Restored,
        res.unwrap().items_view()[1].state == QueueItemState::Queued,
{
    let mut q = SteeringQueue::new();
    let ep1 = ConnectionEpoch::new(1);
    let _ = q.establish_continuation(ep1)?;
    let _ = q.enqueue(QueueKind::Steering, Digest256::from_u64(10))?;
    let _ = q.enqueue(QueueKind::FollowUp, Digest256::from_u64(20))?;
    assert(q.items_view()[0].state == QueueItemState::Queued);

    let _c0 = q.claim_next_queued()?;
    assert(_c0 == 0);
    let _ = q.submit_active(Some(ep1))?;
    let _ = q.mark_active_uncertain()?;
    assert(q.continuation_spec() == (ContinuationStatus::Invalidated { epoch: ep1 }));
    let _rest0 = q.restore_active()?;
    assert(_rest0 == 0);
    assert(q.fifo_frozen_spec());

    // Item 1 MUST NOT leapfrog deferred item 0!
    let _blocked = q.claim_next_queued();
    assert(_blocked == Err::<usize, KernelError>(KernelError::FifoOrderFrozen));
    Ok(q)
}

} // verus!
